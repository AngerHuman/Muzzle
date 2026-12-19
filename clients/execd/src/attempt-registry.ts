import type { AuditSink } from "./audit";
import type { ExecdRuntimeConfig } from "./config";
import { RunnerError } from "./errors";
import { type AttemptKind, ExecAttempt } from "./exec-attempt";
import { FIXED_PATH } from "./invariants";

/**
 * The single owner of everything in flight. Shutdown flags attempts cancelling
 * BEFORE signalling and waits only until the bound; once closing, admission is
 * refused (`executor_busy`).
 */

/** SIGTERM -> SIGKILL grace window shared by timeout, cancel and shutdown. */
export const KILL_GRACE_MS = 3_000;

export const SHUTDOWN_BOUND_MS = 10_000;

export interface AttemptRegistryOptions {
  config: ExecdRuntimeConfig;
  audit: AuditSink;
  hostId: string;
  /** Test seam: bounds the graceful shutdown wait. */
  shutdownBoundMs?: number;
}

interface AttemptTimers {
  kill?: ReturnType<typeof setTimeout>;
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

  get inFlight(): number {
    return this.attempts.size;
  }

  /** Reserves one slot synchronously. Refusal precedence: closing, global, per-uid, replay. */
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
      throw new RunnerError("grant_replayed", "Grant jti is already in flight.", { jti: id });
    }
    const attempt = new ExecAttempt({ id, callerUid, kind });
    this.attempts.set(id, attempt);
    return attempt;
  }

  release(attempt: ExecAttempt): void {
    this.attempts.delete(attempt.id);
    this.clearTimers(attempt);
  }

  track<T>(promise: Promise<T>): Promise<T> {
    this.pending.add(promise);
    promise.then(
      () => this.pending.delete(promise),
      () => this.pending.delete(promise),
    );
    return promise;
  }

  /** Idempotent: a second cancel re-signals SIGTERM but never stacks a second SIGKILL. */
  cancel(jti: string, callerUid: number): boolean {
    const attempt = this.attempts.get(jti);
    if (attempt === undefined || attempt.kind !== "exec" || attempt.callerUid !== callerUid) {
      return false;
    }
    const newlyCancelling = attempt.cancel();
    this.disarmTimeout(attempt);
    this.signalTree(attempt, "SIGTERM");
    if (newlyCancelling) this.scheduleSigkill(attempt, KILL_GRACE_MS);
    return true;
  }

  /** Arms the exec timeout: SIGTERM at `timeoutMs`, SIGKILL one grace later. */
  armTimeout(attempt: ExecAttempt, timeoutMs: number): void {
    const timers = this.timersFor(attempt);
    if (timers.timeout !== undefined) clearTimeout(timers.timeout);
    timers.timeout = setTimeout(() => {
      // A cancel/shutdown that landed first owns the audit classification.
      if (attempt.wasCancelRequested) return;
      attempt.markTimedOut();
      this.signalTree(attempt, "SIGTERM");
      this.scheduleSigkill(attempt, KILL_GRACE_MS);
    }, timeoutMs);
    timers.timeout.unref();
  }

  /** Signals the scope unit AND the process group; ESRCH is success. */
  signalTree(attempt: ExecAttempt, signal: "SIGTERM" | "SIGKILL"): void {
    if (attempt.unitName !== null) {
      try {
        const systemctl = Bun.which("systemctl", { PATH: FIXED_PATH }) ?? "/usr/bin/systemctl";
        const proc = Bun.spawn(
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
    } catch {}
  }

  /** Bounded graceful shutdown, idempotent; admission is refused once closing. */
  shutdown(): Promise<void> {
    this.shutdownPromise ??= this.drain();
    return this.shutdownPromise;
  }

  private async drain(): Promise<void> {
    this.closing = true;
    for (const attempt of this.attempts.values()) {
      attempt.cancel();
      this.disarmTimeout(attempt);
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

  private scheduleSigkill(attempt: ExecAttempt, delayMs: number): void {
    const timers = this.timersFor(attempt);
    if (timers.kill !== undefined) return;
    timers.kill = setTimeout(() => this.signalTree(attempt, "SIGKILL"), delayMs);
    timers.kill.unref();
  }

  private disarmTimeout(attempt: ExecAttempt): void {
    const timers = this.timers.get(attempt);
    if (timers === undefined || timers.timeout === undefined) return;
    clearTimeout(timers.timeout);
    timers.timeout = undefined;
    if (timers.kill === undefined) this.timers.delete(attempt);
  }

  private clearTimers(attempt: ExecAttempt): void {
    const timers = this.timers.get(attempt);
    if (timers === undefined) return;
    if (timers.kill !== undefined) clearTimeout(timers.kill);
    if (timers.timeout !== undefined) clearTimeout(timers.timeout);
    this.timers.delete(attempt);
  }
}
