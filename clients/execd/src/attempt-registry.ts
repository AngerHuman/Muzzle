import type { AuditSink } from "./audit";
import type { ExecdRuntimeConfig } from "./config";
import { RunnerError } from "./errors";
import { type AttemptKind, ExecAttempt } from "./exec-attempt";
import { FIXED_PATH } from "./invariants";

/**
 * `AttemptRegistry` — the single owner of everything in flight: the attempts
 * themselves, the admission ceilings, the PGIDs and systemd unit names the
 * kill path reads, and every kill/timeout timer. Where v1 scattered these
 * across `Executor.active`, per-entry flags and local `setTimeout`s, the
 * registry is now the one place that can signal a tree, arm an escalation or
 * settle the shutdown — so "who owns this process" has exactly one answer.
 *
 * Admission is UNIFIED across `prepare` and `exec`: both reserve a slot here
 * and count against the same global (`maxConcurrentExecs`) and per-uid
 * (`maxConcurrentPerUid`) ceilings, checked and reserved synchronously before
 * the first await so two connections cannot race for the last slot.
 *
 * Shutdown is bounded: `shutdown()` flags every attempt cancelling BEFORE
 * signalling (an attempt still hashing has no tree to signal — the flag is
 * what its checkpoint reads to settle without spawning, F02), escalates to
 * SIGKILL after the grace window, and waits for the tracked pipelines only
 * until `shutdownBoundMs` elapses — a stuck hash or read can delay the
 * wait, never hang it. Once closing, admission is REFUSED outright
 * (`executor_busy`): a late operation must not take a slot the drain is
 * waiting on.
 *
 * Transport sockets stay with the UDS server (they are not attempt
 * lifecycle); everything per-attempt lives here.
 */

/** SIGTERM -> SIGKILL grace window shared by timeout, cancel and shutdown. */
export const KILL_GRACE_MS = 3_000;

/**
 * The overall bound on the graceful shutdown wait. SIGTERM + the grace window
 * + SIGKILL ends every killable tree well inside this; the bound exists for
 * the unkillable waits (a hash or pipe read that never settles), so the daemon
 * can always exit.
 */
export const SHUTDOWN_BOUND_MS = 10_000;

export interface AttemptRegistryOptions {
  /**
   * The admission ceilings. Concrete, not a closure: the config is compiled
   * in and a SIGHUP reload never widens it (the snapshot's config rides over
   * untouched), so one read at construction is always current.
   */
  config: ExecdRuntimeConfig;
  audit: AuditSink;
  /**
   * `hostId` for the systemctl-failure audit lines. Concrete for the same
   * reason: a reload that changed `hostId` is refused, so it never moves.
   */
  hostId: string;
  /** Test seam: bounds the graceful shutdown wait (production default above). */
  shutdownBoundMs?: number;
}

/** The timers the registry armed for one attempt; cleared on release. */
interface AttemptTimers {
  /** The delayed SIGKILL escalation (cancel, timeout or shutdown). */
  kill?: ReturnType<typeof setTimeout>;
  /** The exec timeout that starts the SIGTERM -> SIGKILL escalation. */
  timeout?: ReturnType<typeof setTimeout>;
}

export class AttemptRegistry {
  private readonly attempts = new Map<string, ExecAttempt>();
  private readonly timers = new Map<ExecAttempt, AttemptTimers>();
  private readonly pending = new Set<Promise<unknown>>();
  private readonly config: ExecdRuntimeConfig;
  private readonly audit: AuditSink;
  private readonly hostId: string;
  private readonly shutdownBoundMs: number;
  private closing = false;
  private shutdownPromise: Promise<void> | null = null;

  constructor(options: AttemptRegistryOptions) {
    this.config = options.config;
    this.audit = options.audit;
    this.hostId = options.hostId;
    this.shutdownBoundMs = options.shutdownBoundMs ?? SHUTDOWN_BOUND_MS;
  }

  /** The live number of reserved slots (prepare + exec); tests and the server read it. */
  get inFlight(): number {
    return this.attempts.size;
  }

  /**
   * Reserves one slot synchronously. Throws the same typed refusals v1 raised
   * inline in the exec pipeline, in the same precedence order: a closing
   * registry (shutdown started — no new operation may take a slot the drain
   * is waiting on), the global ceiling, the per-uid ceiling, then the
   * in-flight replay guard.
   */
  admit(id: string, callerUid: number, kind: AttemptKind): ExecAttempt {
    if (this.closing) {
      throw new RunnerError(
        "executor_busy",
        "The executor is shutting down; no new operations are admitted.",
      );
    }
    const config = this.config;
    if (this.attempts.size >= config.maxConcurrentExecs) {
      throw new RunnerError(
        "executor_busy",
        `All ${config.maxConcurrentExecs} exec slots are busy.`,
      );
    }
    let perUid = 0;
    for (const attempt of this.attempts.values()) {
      if (attempt.callerUid === callerUid) perUid += 1;
    }
    if (perUid >= config.maxConcurrentPerUid) {
      throw new RunnerError(
        "executor_busy",
        `Uid ${callerUid} already runs ${config.maxConcurrentPerUid} command(s).`,
      );
    }
    if (this.attempts.has(id)) {
      // The same jti is still in flight: a second spend of it is a replay
      // even before the SQLite store sees it, and the slot map stays 1:1.
      throw new RunnerError("grant_replayed", "Grant jti is already in flight.", { jti: id });
    }
    const attempt = new ExecAttempt({ id, callerUid, kind });
    this.attempts.set(id, attempt);
    return attempt;
  }

  /**
   * Drops the attempt and clears every timer armed for it. Only the pipeline
   * that admitted the attempt calls this, in its `finally`.
   */
  release(attempt: ExecAttempt): void {
    this.attempts.delete(attempt.id);
    this.clearTimers(attempt);
  }

  /**
   * Registers an in-flight pipeline for the shutdown wait. The set membership
   * ends when the promise settles, whichever way it settles.
   */
  track<T>(promise: Promise<T>): Promise<T> {
    this.pending.add(promise);
    promise.then(
      () => this.pending.delete(promise),
      () => this.pending.delete(promise),
    );
    return promise;
  }

  /**
   * Interrupts one running exec. Only the owning uid may kill its own tree,
   * and only exec attempts are addressable (a prepare id is not a jti).
   * Idempotent: a second call re-signals SIGTERM (belt and braces) but never
   * stacks a second SIGKILL escalation. Never throws on an already-dead tree.
   */
  cancel(jti: string, callerUid: number): boolean {
    const attempt = this.attempts.get(jti);
    if (attempt === undefined || attempt.kind !== "exec" || attempt.callerUid !== callerUid) {
      return false;
    }
    const newlyCancelling = attempt.cancel();
    this.signalTree(attempt, "SIGTERM");
    if (newlyCancelling) this.scheduleSigkill(attempt, KILL_GRACE_MS);
    return true;
  }

  /**
   * Arms the exec timeout: at `timeoutMs` the attempt is marked timed out,
   * SIGTERM goes to the whole tree, and SIGKILL follows after the grace
   * window. The timer is cleared by `release` when the pipeline settles.
   */
  armTimeout(attempt: ExecAttempt, timeoutMs: number): void {
    const timers = this.timersFor(attempt);
    if (timers.timeout !== undefined) clearTimeout(timers.timeout);
    timers.timeout = setTimeout(() => {
      attempt.timedOut = true;
      this.signalTree(attempt, "SIGTERM");
      this.scheduleSigkill(attempt, KILL_GRACE_MS);
    }, timeoutMs);
    timers.timeout.unref();
  }

  /**
   * Signals the whole tree: `systemctl kill --kill-who=all` for a scope unit,
   * the process group for a detached spawn. An already-gone tree (ESRCH) is
   * success, not failure.
   */
  signalTree(attempt: ExecAttempt, signal: "SIGTERM" | "SIGKILL"): void {
    // Belt and braces: the scope unit is the authoritative tree, but the
    // payload also lives in the spawned process's process group. Killing both
    // means a transient `systemctl` failure (or a systemd-run that fell back
    // to a plain spawn mid-flight) can never leave a command running.
    if (attempt.unitName !== null) {
      try {
        const systemctl = Bun.which("systemctl", { PATH: FIXED_PATH }) ?? "/usr/bin/systemctl";
        const proc = Bun.spawn(
          // `systemctl` defaults a bare name to `.service`; the scope suffix is
          // mandatory or every kill silently misses the unit.
          [systemctl, "kill", "--kill-who=all", `--signal=${signal}`, `${attempt.unitName}.scope`],
          { stdin: "ignore", stdout: "ignore", stderr: "pipe", env: { PATH: FIXED_PATH } },
        );
        void proc.exited
          .then(async (code) => {
            if (code === 0) return;
            const stderr = await new Response(proc.stderr).text();
            this.audit.write({
              ts: new Date().toISOString(),
              event: "refused",
              hostId: this.hostId,
              status: "error",
              reason: `systemctl kill ${signal} ${attempt.unitName} exited ${code}: ${stderr.trim()}`,
            });
          })
          .catch(() => {});
      } catch (error) {
        this.audit.write({
          ts: new Date().toISOString(),
          event: "refused",
          hostId: this.hostId,
          status: "error",
          reason: `systemctl kill ${signal} failed to start: ${error instanceof Error ? error.message : String(error)}`,
        });
      }
    }
    if (attempt.pid === null) return;
    try {
      process.kill(-attempt.pid, signal);
    } catch {
      // ESRCH: the group is already gone — cancel/shutdown must not throw.
    }
  }

  /**
   * Bounded graceful shutdown, idempotent. Flags every attempt cancelling
   * BEFORE signalling (F02), escalates to SIGKILL after the grace window, and
   * waits for the tracked pipelines only until the bound elapses. Admission
   * is refused once closing, so no new pipeline can extend the wait past the
   * bound — only the pipelines admitted before the shutdown can delay it.
   */
  shutdown(): Promise<void> {
    this.shutdownPromise ??= this.drain();
    return this.shutdownPromise;
  }

  private async drain(): Promise<void> {
    this.closing = true;
    for (const attempt of this.attempts.values()) {
      attempt.cancel();
      this.signalTree(attempt, "SIGTERM");
    }
    const killer = setTimeout(() => {
      for (const attempt of this.attempts.values()) this.signalTree(attempt, "SIGKILL");
    }, KILL_GRACE_MS);
    killer.unref();
    try {
      const deadline = Date.now() + this.shutdownBoundMs;
      while (this.pending.size > 0) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) break;
        let boundTimer: ReturnType<typeof setTimeout> | undefined;
        await Promise.race([
          Promise.allSettled([...this.pending]),
          new Promise<void>((resolve) => {
            boundTimer = setTimeout(resolve, remaining);
          }),
        ]);
        if (boundTimer !== undefined) clearTimeout(boundTimer);
      }
    } finally {
      clearTimeout(killer);
    }
  }

  private timersFor(attempt: ExecAttempt): AttemptTimers {
    let timers = this.timers.get(attempt);
    if (timers === undefined) {
      timers = {};
      this.timers.set(attempt, timers);
    }
    return timers;
  }

  /** Arms the delayed SIGKILL once per attempt; a second call never stacks. */
  private scheduleSigkill(attempt: ExecAttempt, delayMs: number): void {
    const timers = this.timersFor(attempt);
    if (timers.kill !== undefined) return;
    timers.kill = setTimeout(() => this.signalTree(attempt, "SIGKILL"), delayMs);
    timers.kill.unref();
  }

  private clearTimers(attempt: ExecAttempt): void {
    const timers = this.timers.get(attempt);
    if (timers === undefined) return;
    if (timers.kill !== undefined) clearTimeout(timers.kill);
    if (timers.timeout !== undefined) clearTimeout(timers.timeout);
    this.timers.delete(attempt);
  }
}
