import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExecdErrorCode } from "@muzzle/protocol/execd";
import { AttemptRegistry, KILL_GRACE_MS } from "./attempt-registry";
import { EXECD_DEFAULTS, type ExecdRuntimeConfig } from "./config";
import { RunnerError } from "./errors";
import type { ExecAttempt } from "./exec-attempt";

const registries: AttemptRegistry[] = [];
const children: Bun.Subprocess<"ignore", "ignore", "ignore">[] = [];
const dirs: string[] = [];

afterEach(async () => {
  for (const registry of registries.splice(0)) await registry.shutdown();
  for (const child of children.splice(0)) {
    try {
      process.kill(-child.pid, "SIGKILL");
    } catch {}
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

/** Records every signalTree invocation while still performing the real signal. */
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

function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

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
    expect(registry.cancel("jti-1", 1000)).toBe(true);
    registry.release(attempt);
    expect(registry.inFlight).toBe(0);
    expect(registry.cancel("jti-1", 1000)).toBe(false);
  });

  test("the global ceiling refuses before the per-uid one when both are exceeded", () => {
    // One uid saturates BOTH ceilings: only the check order decides the message.
    const { registry } = setup({ maxConcurrentExecs: 1, maxConcurrentPerUid: 1 });
    registry.admit("jti-1", 1000, "exec");
    const error = expectRunnerError(() => registry.admit("jti-2", 1000, "exec"), "executor_busy");
    expect(error.message).toBe("All 1 exec slots are busy.");
    expect(registry.inFlight).toBe(1);
  });

  test("the per-uid ceiling counts prepare and exec attempts together (unified)", () => {
    const { registry } = setup({ maxConcurrentExecs: 4, maxConcurrentPerUid: 1 });
    registry.admit("prepare:1", 1000, "prepare");
    const error = expectRunnerError(() => registry.admit("jti-1", 1000, "exec"), "executor_busy");
    expect(error.message).toBe("Uid 1000 already runs 1 command(s).");
    registry.admit("jti-2", 1001, "exec");
    expect(registry.inFlight).toBe(2);
  });

  test("an in-flight id is a replay even before the jti store sees it", () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    registry.admit("jti-1", 1000, "exec");
    const error = expectRunnerError(() => registry.admit("jti-1", 1000, "exec"), "grant_replayed");
    expect(error.details).toMatchObject({ jti: "jti-1" });
    expect(registry.inFlight).toBe(1);
  });

  test("admissions while closing or after shutdown are refused with executor_busy", async () => {
    const { registry } = setup();
    const pending = registry.shutdown();
    const error = expectRunnerError(
      () => registry.admit("jti-late", 1000, "exec"),
      "executor_busy",
    );
    expect(error.message).toContain("shutting down");
    expect(registry.inFlight).toBe(0);
    await pending;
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
    expect(signals).toEqual(["SIGTERM", "SIGTERM"]);
    // The escalation timer is armed ONCE: exactly one SIGKILL follows, never one per cancel.
    await Bun.sleep(KILL_GRACE_MS + 200);
    expect(signals).toEqual(["SIGTERM", "SIGTERM", "SIGKILL"]);
    registry.release(attempt);
  }, 10_000);

  test("signals the whole process group: the parent and its child both die", async () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    const attempt = registry.admit("jti-1", 1000, "exec");
    const childPidFile = join(tempDir(), "child.pid");
    // Detached sh + background sleep share the spawned process group; the parent
    // traps TERM to exit 42 (proves the signal arrived), the grandchild's death
    // proves the signal was group-directed.
    const child = Bun.spawn(
      ["/bin/sh", "-c", `trap 'exit 42' TERM; sleep 30 & echo $! > ${childPidFile}; wait`],
      { stdin: "ignore", stdout: "ignore", stderr: "ignore", detached: true },
    );
    children.push(child);
    attempt.recordSpawn(child.pid, null);
    const grandchildPid = Number((await waitForFile(childPidFile)).trim());
    expect(grandchildPid).toBeGreaterThan(0);

    expect(registry.cancel("jti-1", 1000)).toBe(true);
    await child.exited;
    expect(child.exitCode).toBe(42);
    await waitForExit(grandchildPid);
    expect(processAlive(grandchildPid)).toBe(false);
    expect(attempt.wasCancelRequested).toBe(true);
    registry.release(attempt);
  });

  test("a cancel disarms the armed timeout: no late timedOut, no timeout SIGTERM", async () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    const signals = spyOnSignalTree(registry);
    const attempt = registry.admit("jti-1", 1000, "exec");
    registry.armTimeout(attempt, 25);
    expect(registry.cancel("jti-1", 1000)).toBe(true);
    await Bun.sleep(100); // past the 25 ms timeout
    expect(attempt.timedOut).toBe(false);
    expect(signals).toEqual(["SIGTERM"]); // the cancel's own SIGTERM only
    // A repeated cancel stays idempotent: re-signals SIGTERM, stacks nothing.
    expect(registry.cancel("jti-1", 1000)).toBe(true);
    await Bun.sleep(50);
    expect(attempt.timedOut).toBe(false);
    expect(signals).toEqual(["SIGTERM", "SIGTERM"]);
    registry.release(attempt); // clears the 3 s kill escalation
  });
});

describe("AttemptRegistry timeout classification", () => {
  test("the timeout callback refuses to mark an already-cancelling attempt", async () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    const signals = spyOnSignalTree(registry);
    const attempt = registry.admit("jti-1", 1000, "exec");
    registry.armTimeout(attempt, 25);
    attempt.cancel(); // direct: the registry timer is NOT disarmed
    await Bun.sleep(100);
    expect(attempt.timedOut).toBe(false);
    expect(signals).toEqual([]);
    registry.release(attempt);
  });

  test("a timeout that fires before any cancel still marks timedOut", async () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    const signals = spyOnSignalTree(registry);
    const attempt = registry.admit("jti-1", 1000, "exec");
    registry.armTimeout(attempt, 25);
    await Bun.sleep(100);
    expect(attempt.timedOut).toBe(true);
    expect(signals).toEqual(["SIGTERM"]);
    registry.release(attempt); // clears the armed SIGKILL escalation
  });
});

describe("AttemptRegistry shutdown", () => {
  test("shutdown disarms armed timeouts: no late timedOut flip", async () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    const signals = spyOnSignalTree(registry);
    const attempt = registry.admit("jti-1", 1000, "exec");
    registry.armTimeout(attempt, 25);
    const pending = registry.shutdown();
    await Bun.sleep(100); // past the 25 ms timeout
    expect(attempt.timedOut).toBe(false);
    expect(signals).toEqual(["SIGTERM"]); // shutdown's own SIGTERM only
    registry.release(attempt);
    await pending;
  });

  test("flags every attempt cancelling BEFORE signalling (F02)", async () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    const cancellingAtSignal: boolean[] = [];
    const signals = spyOnSignalTree(registry, (attempt) =>
      cancellingAtSignal.push(attempt.isCancelling),
    );
    const exec = registry.admit("jti-exec", 1000, "exec");
    const prepare = registry.admit("prepare:1", 1001, "prepare");
    await registry.shutdown();
    // Every signal invocation observed an ALREADY-cancelling attempt: the flag
    // is set before the tree is signalled.
    expect(signals).toEqual(["SIGTERM", "SIGTERM"]);
    expect(cancellingAtSignal).toEqual([true, true]);
    expect(exec.isCancelling).toBe(true);
    expect(prepare.isCancelling).toBe(true);
    expectRunnerError(() => registry.admit("jti-new", 1002, "exec"), "executor_busy");
  });

  test("is bounded: a pipeline that never settles cannot hang the shutdown", async () => {
    const { registry } = setup({}, 300);
    registry.track(new Promise<void>(() => {}));
    const first = registry.shutdown();
    const started = Date.now();
    await first;
    const elapsed = Date.now() - started;
    expect(elapsed).toBeGreaterThanOrEqual(250);
    expect(elapsed).toBeLessThan(2_000);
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
    await Bun.sleep(KILL_GRACE_MS + 200);
    expect(signals).toEqual(["SIGTERM"]);
    expect(attempt.timedOut).toBe(false);
  }, 10_000);
});
