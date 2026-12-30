/**
 * Activating a staged binary without the agent noticing
 * (`docs/design/self-update.md`).
 *
 * `process.execve` replaces this process image in place: the pid stays, fds
 * 0/1/2 stay, the parent never sees EOF, and the new binary starts with the MCP
 * session still open. That is the only activation path — a "graceful exit and
 * let the client respawn" fallback would depend on the client restarting a
 * server it believes healthy, which no client promises.
 *
 * The price is that the new binary has to pick up a conversation it never saw.
 * Two pieces make that work:
 *
 * - `MUZZLE_MCP_STATE` carries the MCP handler's era/initialized flags across
 *   the exec, so a legacy client's next `tools/call` is not answered
 *   `-32002 Server not initialized`;
 * - `activate.json` is a crash-loop guard: written just before the swap that
 *   makes the new binary live, and erased once the new binary completes a
 *   handshake. If it is still there on startup, the previous image died
 *   early — after `MAX_ACTIVATION_ATTEMPTS` consecutive early deaths the
 *   `.prev` binary is restored and exec'd. Recovery verifies the marker's
 *   version against the binary actually running; a marker that names another
 *   version is foreign and cleared without counting (0.10.5 T2).
 *
 * Since 0.10.5 T2 the staged update lives at `muzzle-mcp.staged` (pinned by
 * `staged.json`) until activation: `prepareActivation` verifies the pin and
 * swaps it into the live path before the tunnel is closed, so a failed
 * activation never costs the running binary, `.prev` or the staged file.
 */

import { existsSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { swapStagedIntoPlace, type UpdateFs } from "./install";

/** Consecutive early deaths after which this binary prefers the release it replaced. */
export const MAX_ACTIVATION_ATTEMPTS = 3;

/**
 * A start that outlives this window is not a crash loop, whatever happened
 * afterwards: a binary that ran for a minute and never reached the Hub is a
 * network problem, not a bad build, so its attempt counter is reset rather than
 * accumulated into a rollback.
 */
export const HEALTHY_START_MS = 60_000;

/** The marker written before an exec and erased once a handshake succeeds. */
export interface ActivationMarker {
  /** Version the activation tried to run. */
  version: string;
  /** How many times that version has started without reaching the Hub. */
  attempts: number;
  /** When the exec that produced the running image happened (ISO). */
  startedAt: string;
}

export interface ActivationFs {
  exists(path: string): boolean;
  read(path: string): string;
  write(path: string, contents: string): void;
  rename(from: string, to: string): void;
  remove(path: string): void;
}

export const nodeActivationFs: ActivationFs = {
  exists: (path) => existsSync(path),
  read: (path) => readFileSync(path, "utf8"),
  write: (path, contents) => writeFileSync(path, contents, { mode: 0o600 }),
  rename: (from, to) => renameSync(from, to),
  remove: (path) => rmSync(path, { force: true }),
};

/** The subset of `process.execve` this module calls; injected for tests. */
export type ExecveFn = (path: string, argv: string[], env: Record<string, string>) => void;

export const bunExecve: ExecveFn = (path, argv, env) => {
  // Bun 1.4.5 ships `process.execve`; the type is optional because other
  // runtimes do not. Refusing loudly beats silently exiting and hoping the
  // client restarts a server it believes healthy.
  if (typeof process.execve !== "function") {
    throw new Error("this runtime has no process.execve; in-place activation is unsupported");
  }
  process.execve(path, argv, env);
};

/**
 * Reads the marker. A missing, unparseable or foreign marker reads as `null`:
 * the guard must fail open (boot normally), never refuse to start.
 */
export function readMarker(fs: ActivationFs, path: string): ActivationMarker | null {
  if (!fs.exists(path)) return null;
  try {
    const parsed: unknown = JSON.parse(fs.read(path));
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null;
    const value = parsed as Record<string, unknown>;
    if (typeof value.version !== "string" || typeof value.attempts !== "number") return null;
    if (!Number.isInteger(value.attempts) || value.attempts < 0) return null;
    if (typeof value.startedAt !== "string" || Number.isNaN(Date.parse(value.startedAt))) {
      return null;
    }
    return { version: value.version, attempts: value.attempts, startedAt: value.startedAt };
  } catch {
    return null;
  }
}

export function writeMarker(fs: ActivationFs, path: string, marker: ActivationMarker): void {
  fs.write(path, `${JSON.stringify(marker)}\n`);
}

export function clearMarker(fs: ActivationFs, path: string): void {
  if (fs.exists(path)) fs.remove(path);
}

/**
 * What startup should do about a marker left behind:
 *
 * - `none` — no marker: an ordinary start;
 * - `watch` — a previous activation is unproven: keep the counter, and clear the
 *   marker once this image reaches the Hub;
 * - `rollback` — this version died `MAX_ACTIVATION_ATTEMPTS` times in a row:
 *   restore `.prev` and run it instead;
 * - `foreign` — the marker names a version that is NOT the one running (a swap
 *   that never completed, or a leftover from an older release): fail closed —
 *   clear it without counting a start or rolling back (0.10.5 T2).
 */
export type RecoveryPlan = "none" | "watch" | "rollback" | "foreign";

export function planRecovery(
  marker: ActivationMarker | null,
  previousExists: boolean,
  runningVersion: string,
): RecoveryPlan {
  if (marker === null) return "none";
  // Recovery verifies marker.version against the binary actually running: a
  // marker that names another version must never drive a counter or a rollback.
  if (marker.version !== runningVersion) return "foreign";
  if (!previousExists) return "watch";
  return marker.attempts >= MAX_ACTIVATION_ATTEMPTS ? "rollback" : "watch";
}

/**
 * Records one more start of the version the marker names. Called before the
 * updater starts, so a binary that dies during startup still leaves evidence.
 *
 * A previous image that lived past {@link HEALTHY_START_MS} resets the counter:
 * only a *fast* death loop is evidence that the release is bad.
 */
export function bumpMarker(
  fs: ActivationFs,
  path: string,
  marker: ActivationMarker,
  now: number = Date.now(),
): ActivationMarker {
  const startedAt = Date.parse(marker.startedAt);
  const elapsed = Number.isNaN(startedAt) ? 0 : now - startedAt;
  const next: ActivationMarker = {
    version: marker.version,
    attempts: elapsed >= HEALTHY_START_MS ? 1 : marker.attempts + 1,
    // The new image has just started: this timestamp ages from now on.
    startedAt: new Date(now).toISOString(),
  };
  writeMarker(fs, path, next);
  return next;
}

/**
 * Puts the release this binary replaced back in place: `muzzle-mcp.prev`
 * becomes `muzzle-mcp`, and the broken one is kept as `.failed` for inspection
 * instead of being deleted. Returns true when a swap happened.
 *
 * Works even when `paths.binary` is absent (0.10.5 T2): a crash between the
 * two activation renames leaves exactly that state, and the restore is then
 * just the rename that puts `.prev` back — refusing it would leave the host
 * with no binary at all.
 */
export function restorePrevious(
  paths: { binary: string; previous: string },
  fs: ActivationFs,
): boolean {
  if (!fs.exists(paths.previous)) return false;
  if (fs.exists(paths.binary)) {
    try {
      fs.rename(paths.binary, `${paths.binary}.failed`);
    } catch {
      // A failed move must not block the rollback: the rename below replaces the
      // binary anyway (rename over an existing file is atomic on POSIX).
      fs.remove(`${paths.binary}.failed`);
    }
  }
  fs.rename(paths.previous, paths.binary);
  return true;
}

/** How long the fire-and-forget `sudo.report` rows get before the exec. */
export const ACTIVATION_DRAIN_MS = 2_000;

/**
 * How long a `tools/call` that arrived *after* the tunnel was closed gets to
 * settle. It matches the stdin-EOF grace: the executor's SIGTERM→SIGKILL window
 * plus the abort backstop. The call is already cancelled at this point (its
 * tunnel is gone); this wait is only so the exec never replaces a handler that
 * is still running a child process.
 */
export const ACTIVATION_SETTLE_MS = 6_000;

/** The seams behind one activation attempt; injected so the order is testable. */
export interface ActivationDeps {
  /** The staged release, or `null`/`undefined` when nothing waits to run. */
  staged: () => { path: string; version: string; sha256: string } | null | undefined;
  /** Size of the in-flight `tools/call` set. */
  pendingCalls: () => number;
  /**
   * Verifies the staged update and swaps it into the live path (the crash-loop
   * marker plus `swapStagedIntoPlace`). Runs after the last idle check and
   * BEFORE the point of no return, so a failure here keeps the tunnel up and
   * the process serving — no egress manager, no pending call is torn down for
   * an activation that did not happen (0.10.5 T2).
   */
  prepare?: (staged: { path: string; version: string; sha256: string }) => void | Promise<void>;
  /** Fire-and-forget `sudo.report` rows that must leave before the exec. */
  drainReports: () => Promise<unknown>[];
  /** Closes the tunnel. Terminal: the façade never reopens it. */
  stopSession: () => Promise<void>;
  /** Cancels the calls that cannot be served any more. */
  abortPending: (reason: string) => void;
  /** Resolves once the pending set settled, or the deadline passed. */
  settlePending: (timeoutMs: number) => Promise<void>;
  /** Replaces the image with the now-live binary: `activate()`. */
  exec: (staged: { path: string; version: string; sha256: string }) => void;
  sleep?: (ms: number) => Promise<unknown>;
}

/**
 * What one attempt did:
 *
 * - `idle` — nothing staged, or a `tools/call` is running: ask again later;
 * - `activated` — `exec` ran (in production it never returns);
 * - `failed` — the attempt threw. `stopped` says whether the tunnel was already
 *   closed when it did: from that moment this image can never serve a call
 *   again, so the caller has to leave the host runnable instead of continuing
 *   as a process with a dead mTLS session.
 */
export type ActivationResult =
  | { kind: "idle" }
  | { kind: "activated" }
  | { kind: "failed"; error: Error; stopped: boolean };

/**
 * One activation attempt, in the only order that keeps a live call safe:
 *
 * 1. nothing in flight, nothing staged → do nothing;
 * 2. drain the `sudo.report` rows, then look at the call set *again* — the
 *    drain awaits, and stdin keeps reading while it does, so a call that
 *    arrived meanwhile postpones the attempt before anything is torn down;
 * 3. verify and swap the staged update into the live path (`prepare`). This
 *    still happens before the point of no return: a failure here is retryable
 *    and tears nothing down;
 * 4. close the tunnel. This is the point of no return (the façade's `stop()`
 *    is terminal), so it is taken only when the call set is empty;
 * 5. a call that arrived during step 4 cannot be served any more: abort it and
 *    wait for it to settle, so the exec never replaces a running handler;
 * 6. exec.
 *
 * Every failure after step 3 implies the swap completed, which is what makes
 * the caller's rollback-on-exit correct; every failure before it leaves the
 * disk and the tunnel exactly as they were.
 */
export async function runActivation(deps: ActivationDeps): Promise<ActivationResult> {
  const sleep = deps.sleep ?? ((ms: number) => Bun.sleep(ms));
  let stopped = false;
  try {
    const staged = deps.staged();
    if (staged === null || staged === undefined) return { kind: "idle" };
    if (deps.pendingCalls() > 0) return { kind: "idle" };

    const drains = deps.drainReports();
    if (drains.length > 0) {
      await Promise.race([Promise.allSettled(drains), sleep(ACTIVATION_DRAIN_MS)]);
      // Stdin was free during the drain: a call may have arrived, and tearing
      // the tunnel down under it is exactly what this attempt must not do.
      if (deps.pendingCalls() > 0) return { kind: "idle" };
    }

    if (deps.prepare !== undefined) await deps.prepare(staged);

    stopped = true;
    await deps.stopSession();

    if (deps.pendingCalls() > 0) {
      // Arrived after the tunnel closed: it can never be answered, so cancel it
      // and wait for it instead of exec'ing over a running handler.
      deps.abortPending("activation");
      await deps.settlePending(ACTIVATION_SETTLE_MS);
      if (deps.pendingCalls() > 0) {
        return {
          kind: "failed",
          error: new Error("a tools/call did not settle after the tunnel was closed"),
          stopped: true,
        };
      }
    }

    deps.exec(staged);
    return { kind: "activated" };
  } catch (error) {
    return {
      kind: "failed",
      error: error instanceof Error ? error : new Error(String(error)),
      stopped,
    };
  }
}

/**
 * The activation prepare step (0.10.5 T2): writes the crash-loop marker for
 * the version about to run, then swaps the verified staged file into the live
 * path. Both happen BEFORE the tunnel is closed, so a failure here is
 * retryable and leaves the process serving.
 *
 * The marker is written before the swap on purpose: a crash between the swap
 * and the exec must still count as a start of the new version. The reverse
 * leftover — a marker naming a version that never ran — is detected as
 * `foreign` at the next startup ({@link planRecovery}) and cleared without
 * counting.
 */
export async function prepareActivation(options: {
  paths: {
    binary: string;
    previous: string;
    staged: string;
    stagedMarker: string;
    marker: string;
  };
  version: string;
  sha256: string;
  fs: ActivationFs;
  updateFs: UpdateFs;
  now?: () => number;
}): Promise<void> {
  writeMarker(options.fs, options.paths.marker, {
    version: options.version,
    attempts: 0,
    startedAt: new Date(options.now?.() ?? Date.now()).toISOString(),
  });
  await swapStagedIntoPlace({
    fs: options.updateFs,
    paths: options.paths,
    expected: { version: options.version, sha256: options.sha256 },
  });
}

/**
 * Execs the now-live binary. The crash-loop marker was already written by
 * {@link prepareActivation} before the swap, so a crash anywhere after the
 * swap still counts as a start of this version.
 */
export function activate(options: {
  binary: string;
  argv: string[];
  env: Record<string, string>;
  execve: ExecveFn;
}): void {
  options.execve(options.binary, options.argv, options.env);
}

/**
 * The environment the exec'd image inherits, with the two variables this module
 * owns: the MCP handler state (`MUZZLE_MCP_STATE`) and the marker path, so the
 * new image knows which file proves it started.
 */
export function activationEnv(
  env: Record<string, string | undefined>,
  extra: { mcpState?: string; markerPath: string },
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) continue;
    out[key] = value;
  }
  out.MUZZLE_ACTIVATION_MARKER = extra.markerPath;
  if (extra.mcpState !== undefined) out.MUZZLE_MCP_STATE = extra.mcpState;
  return out;
}
