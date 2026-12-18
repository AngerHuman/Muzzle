import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExecdErrorCode } from "@muzzle/protocol/execd";
import { AttemptRegistry, KILL_GRACE_MS } from "./attempt-registry";
import { EXECD_DEFAULTS, type ExecdRuntimeConfig } from "./config";
import { RunnerError } from "./errors";
import type { ExecAttempt } from "./exec-attempt";

/**
 * The registry contract: unified admission across prepare and exec, the
 * in-flight replay guard, cancel ownership and idempotence, tree signalling,
 * and the bounded graceful shutdown that waits for the tracked pipelines.
 */

const registries: AttemptRegistry[] = [];
const children: Bun.Subprocess<"ignore", "ignore", "ignore">[] = [];
const dirs: string[] = [];

afterEach(async () => {
  for (const registry of registries.splice(0)) await registry.shutdown();
  for (const child of children.splice(0)) {
    try {
      process.kill(-child.pid, "SIGKILL");
    } catch {
      // Already gone.
    }
    await child.exited.catch(() => {});
  }
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function config(overrides: Partial<ExecdRuntimeConfig> = {}): ExecdRuntimeConfig {
  return {
    ...EXECD_DEFAULTS,
    maxConcurrentExecs: 2,
    maxConcurrentPerUid: 1,
    ...overrides,
  };
}

function setup(overrides: Partial<ExecdRuntimeConfig> = {}, shutdownBoundMs?: number) {
  const registry = new AttemptRegistry({
    config: config(overrides),
    audit: { write: () => {} },
    hostId: "host_test",
    ...(shutdownBoundMs === undefined ? {} : { shutdownBoundMs }),
  });
  registries.push(registry);
  return { registry };
}

function expectRunnerError(fn: () => unknown, code: ExecdErrorCode): RunnerError {
  try {
    fn();
  } catch (error) {
    if (!(error instanceof RunnerError)) throw error;
    expect(error.code).toBe(code);
    return error;
  }
  throw new Error(`expected a RunnerError with code ${code}`);
}

/**
 * Records every `signalTree` invocation (the registry's public signalling
 * seam) while still performing the real signal. `onCall` runs before the
 * signal, so a test can observe the attempt state at signal time.
 */
function spyOnSignalTree(
  registry: AttemptRegistry,
  onCall?: (attempt: ExecAttempt) => void,
): string[] {
  const signals: string[] = [];
  const original = registry.signalTree.bind(registry);
  registry.signalTree = (attempt, signal) => {
    signals.push(signal);
    onCall?.(attempt);
    original(attempt, signal);
  };
  return signals;
}

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-registry-"));
  dirs.push(dir);
  return dir;
}

/** Polls until `path` exists and returns its content (deadline-bounded). */
async function waitForFile(path: string, timeoutMs = 2_000): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      return readFileSync(path, "utf8");
    } catch {
      if (Date.now() >= deadline) throw new Error(`timed out waiting for ${path}`);
      await Bun.sleep(10);
    }
  }
}

/** True while `pid` still exists (`process.kill(pid, 0)` throws ESRCH once reaped). */
function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/** Polls until `pid` is gone (deadline-bounded). */
async function waitForExit(pid: number, timeoutMs = 2_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (processAlive(pid)) {
    if (Date.now() >= deadline) throw new Error(`pid ${pid} is still alive after ${timeoutMs} ms`);
    await Bun.sleep(10);
  }
}

describe("AttemptRegistry admission", () => {
  test("reserves slots synchronously and releases them", () => {
    const { registry } = setup();
    const attempt = registry.admit("jti-1", 1000, "exec");
    expect(registry.inFlight).toBe(1);
    // Asserted through behavior, not accessors: the admitted attempt is
    // addressable by the cancel path...
    expect(registry.cancel("jti-1", 1000)).toBe(true);
    registry.release(attempt);
    expect(registry.inFlight).toBe(0);
    // ...and once released, the id is gone from the registry again.
    expect(registry.cancel("jti-1", 1000)).toBe(false);
  });

  test("the global ceiling refuses before the per-uid one when both are exceeded", () => {
    // One uid saturates BOTH ceilings, so only the check order decides which
    // message answers — the exact global message is pinned here, and
    // reversing the order fails this test.
    const { registry } = setup({ maxConcurrentExecs: 1, maxConcurrentPerUid: 1 });
    registry.admit("jti-1", 1000, "exec");
    const error = expectRunnerError(() => registry.admit("jti-2", 1000, "exec"), "executor_busy");
    expect(error.message).toBe("All 1 exec slots are busy.");
    // The refused admission took nothing.
    expect(registry.inFlight).toBe(1);
  });

  test("the per-uid ceiling counts prepare and exec attempts together (unified)", () => {
    const { registry } = setup({ maxConcurrentExecs: 4, maxConcurrentPerUid: 1 });
    registry.admit("prepare:1", 1000, "prepare");
    // A prepare holds the uid's one slot: an exec for the same uid is busy.
    const error = expectRunnerError(() => registry.admit("jti-1", 1000, "exec"), "executor_busy");
    expect(error.message).toBe("Uid 1000 already runs 1 command(s).");
    // Another uid is unaffected.
    registry.admit("jti-2", 1001, "exec");
    expect(registry.inFlight).toBe(2);
  });

  test("an in-flight id is a replay even before the jti store sees it", () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    registry.admit("jti-1", 1000, "exec");
    const error = expectRunnerError(() => registry.admit("jti-1", 1000, "exec"), "grant_replayed");
    expect(error.details).toMatchObject({ jti: "jti-1" });
    // The legitimate running entry survives the refused replay.
    expect(registry.inFlight).toBe(1);
  });

  test("an admission that lands while closing is refused with executor_busy", async () => {
    const { registry } = setup();
    const pending = registry.shutdown();
    // No slot is taken and no already-cancelling attempt is created: the
    // refusal is typed, so the pipeline never reaches an illegal transition.
    const error = expectRunnerError(
      () => registry.admit("jti-late", 1000, "exec"),
      "executor_busy",
    );
    expect(error.message).toContain("shutting down");
    expect(registry.inFlight).toBe(0);
    await pending;
  });

  test("an admission after the shutdown has resolved is still refused", async () => {
    const { registry } = setup();
    await registry.shutdown();
    expectRunnerError(() => registry.admit("jti-late", 1000, "exec"), "executor_busy");
    expectRunnerError(() => registry.admit("prepare:1", 1000, "prepare"), "executor_busy");
    expect(registry.inFlight).toBe(0);
  });
});

describe("AttemptRegistry cancel", () => {
  test("refuses an unknown jti, the wrong uid and a prepare attempt", () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    expect(registry.cancel("nope", 1000)).toBe(false);
    const exec = registry.admit("jti-1", 1000, "exec");
    const prepare = registry.admit("prepare:1", 1000, "prepare");
    expect(registry.cancel("jti-1", 1001)).toBe(false);
    // A prepare id is not a jti: the cancel op cannot reach it.
    expect(registry.cancel("prepare:1", 1000)).toBe(false);
    expect(prepare.isCancelling).toBe(false);
    expect(registry.cancel("jti-1", 1000)).toBe(true);
    expect(exec.isCancelling).toBe(true);
  });

  test("a repeated cancel re-signals SIGTERM and arms the SIGKILL escalation exactly once", async () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    const signals = spyOnSignalTree(registry);
    const attempt = registry.admit("jti-1", 1000, "exec");
    expect(registry.cancel("jti-1", 1000)).toBe(true);
    expect(registry.cancel("jti-1", 1000)).toBe(true);
    // The second cancel re-signals SIGTERM (belt and braces) ...
    expect(signals).toEqual(["SIGTERM", "SIGTERM"]);
    // ... but the escalation timer is armed ONCE: past the grace window
    // exactly one SIGKILL follows, never one per cancel call.
    await Bun.sleep(KILL_GRACE_MS + 200);
    expect(signals).toEqual(["SIGTERM", "SIGTERM", "SIGKILL"]);
    registry.release(attempt);
  }, 10_000);

  test("signals the whole process group: the parent and its child both die", async () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    const attempt = registry.admit("jti-1", 1000, "exec");
    const childPidFile = join(tempDir(), "child.pid");
    // A detached sh running a background sleep: both live in the spawned
    // process group. The parent traps TERM into a distinctive exit code, so
    // its death proves the signal arrived; the grandchild's death proves the
    // signal was group-directed, not parent-only.
    const child = Bun.spawn(
      ["/bin/sh", "-c", `trap 'exit 42' TERM; sleep 30 & echo $! > ${childPidFile}; wait`],
      { stdin: "ignore", stdout: "ignore", stderr: "ignore", detached: true },
    );
    children.push(child);
    attempt.pid = child.pid;
    const grandchildPid = Number((await waitForFile(childPidFile)).trim());
    expect(grandchildPid).toBeGreaterThan(0);

    expect(registry.cancel("jti-1", 1000)).toBe(true);
    await child.exited;
    // The parent received the SIGTERM (the trap ran) ...
    expect(child.exitCode).toBe(42);
    // ... and the group-directed signal killed the grandchild as well.
    await waitForExit(grandchildPid);
    expect(processAlive(grandchildPid)).toBe(false);
    expect(attempt.wasCancelRequested).toBe(true);
    registry.release(attempt);
  });
});

describe("AttemptRegistry shutdown", () => {
  test("flags every attempt cancelling BEFORE signalling (F02)", async () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    const cancellingAtSignal: boolean[] = [];
    const signals = spyOnSignalTree(registry, (attempt) =>
      cancellingAtSignal.push(attempt.isCancelling),
    );
    const exec = registry.admit("jti-exec", 1000, "exec");
    const prepare = registry.admit("prepare:1", 1001, "prepare");
    await registry.shutdown();
    // One prepare and one exec, both signalled — and every signal invocation
    // observed an ALREADY-cancelling attempt: the flag is set before the tree
    // is signalled, so an attempt still hashing settles without spawning
    // (F02). The SIGKILL escalation itself is covered end-to-end with real
    // processes in runner.test.ts.
    expect(signals).toEqual(["SIGTERM", "SIGTERM"]);
    expect(cancellingAtSignal).toEqual([true, true]);
    expect(exec.isCancelling).toBe(true);
    expect(prepare.isCancelling).toBe(true);
    // Behaviorally closed: a new admission is refused, not queued.
    expectRunnerError(() => registry.admit("jti-new", 1002, "exec"), "executor_busy");
  });

  test("is bounded: a pipeline that never settles cannot hang the shutdown", async () => {
    const { registry } = setup({}, 300);
    // A tracked pipeline that never resolves — the stuck-hash shape.
    registry.track(new Promise<void>(() => {}));
    const first = registry.shutdown();
    const started = Date.now();
    await first;
    const elapsed = Date.now() - started;
    expect(elapsed).toBeGreaterThanOrEqual(250);
    expect(elapsed).toBeLessThan(2_000);
    // Idempotent: repeated calls return the SAME promise, not a new drain.
    expect(registry.shutdown()).toBe(first);
  });

  test("waits for tracked pipelines that do settle", async () => {
    const { registry } = setup({}, 5_000);
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    registry.track(gate);
    let resolved = false;
    const shutdown = registry.shutdown().then(() => {
      resolved = true;
    });
    // Parked on the tracked pipeline: the shutdown must NOT have resolved.
    await Bun.sleep(20);
    expect(resolved).toBe(false);
    release();
    await shutdown;
    expect(resolved).toBe(true);
  });

  test("release clears the armed timeout and kill timers", async () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    const signals = spyOnSignalTree(registry);
    const attempt = registry.admit("jti-1", 1000, "exec");
    registry.armTimeout(attempt, 20);
    registry.cancel("jti-1", 1000); // one SIGTERM + the 3 s escalation timer
    registry.release(attempt); // must disarm both timers
    // Wait past BOTH the 20 ms timeout and the KILL_GRACE_MS escalation:
    // only the cancel's own SIGTERM may ever have fired.
    await Bun.sleep(KILL_GRACE_MS + 200);
    expect(signals).toEqual(["SIGTERM"]);
    expect(attempt.timedOut).toBe(false);
  }, 10_000);
});
