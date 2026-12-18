import { afterEach, describe, expect, test } from "bun:test";
import type { ExecdErrorCode } from "@muzzle/protocol/execd";
import { AttemptRegistry, KILL_GRACE_MS } from "./attempt-registry";
import type { AuditEntry } from "./audit";
import { EXECD_DEFAULTS, type ExecdRuntimeConfig } from "./config";
import { RunnerError } from "./errors";

/**
 * The registry contract: unified admission across prepare and exec, the
 * in-flight replay guard, cancel ownership and idempotence, tree signalling,
 * and the bounded graceful shutdown that waits for the tracked pipelines.
 */

const registries: AttemptRegistry[] = [];
const children: Bun.Subprocess<"ignore", "ignore", "ignore">[] = [];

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
  const auditLines: AuditEntry[] = [];
  const cfg = config(overrides);
  const registry = new AttemptRegistry({
    config: cfg,
    audit: { write: (entry) => auditLines.push(entry) },
    hostId: "host_test",
    ...(shutdownBoundMs === undefined ? {} : { shutdownBoundMs }),
  });
  registries.push(registry);
  return { registry, auditLines };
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

  test("the global ceiling refuses with executor_busy before the per-uid one", () => {
    const { registry } = setup({ maxConcurrentExecs: 1, maxConcurrentPerUid: 2 });
    registry.admit("jti-1", 1000, "exec");
    const error = expectRunnerError(() => registry.admit("jti-2", 1001, "exec"), "executor_busy");
    expect(error.message).toContain("slot");
    // The refused admission took nothing.
    expect(registry.inFlight).toBe(1);
  });

  test("the per-uid ceiling counts prepare and exec attempts together (unified)", () => {
    const { registry } = setup({ maxConcurrentExecs: 4, maxConcurrentPerUid: 1 });
    registry.admit("prepare:1", 1000, "prepare");
    // A prepare holds the uid's one slot: an exec for the same uid is busy.
    expectRunnerError(() => registry.admit("jti-1", 1000, "exec"), "executor_busy");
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

  test("is idempotent: a second cancel re-signals but never stacks escalation timers", () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    const attempt = registry.admit("jti-1", 1000, "exec");
    expect(registry.cancel("jti-1", 1000)).toBe(true);
    expect(registry.cancel("jti-1", 1000)).toBe(true);
    expect(attempt.isCancelling).toBe(true);
    registry.release(attempt);
  });

  test("signals the whole process group of a spawned tree", async () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    const attempt = registry.admit("jti-1", 1000, "exec");
    const child = Bun.spawn(["sleep", "30"], {
      stdin: "ignore",
      stdout: "ignore",
      stderr: "ignore",
      detached: true,
    });
    children.push(child);
    attempt.pid = child.pid;
    attempt.transition("verify");
    attempt.transition("claim");
    attempt.transition("spawn");

    expect(registry.cancel("jti-1", 1000)).toBe(true);
    await child.exited;
    // SIGTERM reached the group; the attempt recorded the cancel for the audit.
    expect(attempt.wasCancelRequested).toBe(true);
    expect(child.signalCode === "SIGTERM" || child.exitCode !== 0).toBe(true);
    registry.release(attempt);
  });
});

describe("AttemptRegistry shutdown", () => {
  test("flags every attempt cancelling before signalling (F02)", async () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    const early = registry.admit("jti-early", 1000, "exec");
    const late = registry.admit("jti-late", 1001, "exec");
    await registry.shutdown();
    expect(early.isCancelling).toBe(true);
    expect(late.isCancelling).toBe(true);
    // Behaviorally closed: a new admission is refused, not queued.
    expectRunnerError(() => registry.admit("jti-new", 1002, "exec"), "executor_busy");
  });

  test("is bounded: a pipeline that never settles cannot hang the shutdown", async () => {
    const { registry } = setup({}, 300);
    // A tracked pipeline that never resolves — the stuck-hash shape.
    registry.track(new Promise<void>(() => {}));
    const started = Date.now();
    await registry.shutdown();
    const elapsed = Date.now() - started;
    expect(elapsed).toBeGreaterThanOrEqual(250);
    expect(elapsed).toBeLessThan(5_000);
    // Idempotent: a second shutdown returns the same settled promise.
    await registry.shutdown();
  });

  test("waits for tracked pipelines that do settle", async () => {
    const { registry } = setup({}, 5_000);
    let settled = false;
    registry.track(
      new Promise<void>((resolve) => {
        setTimeout(() => {
          settled = true;
          resolve();
        }, 50);
      }),
    );
    await registry.shutdown();
    expect(settled).toBe(true);
  });

  test("release clears the armed timers so nothing fires after the slot is gone", async () => {
    const { registry } = setup({ maxConcurrentPerUid: 2 });
    const attempt = registry.admit("jti-1", 1000, "exec");
    registry.armTimeout(attempt, 20);
    registry.release(attempt);
    // The timeout would have fired by now if release had not cleared it;
    // surviving this wait without a signal audit line proves the clear.
    await Bun.sleep(100);
    expect(attempt.timedOut).toBe(false);
    expect(KILL_GRACE_MS).toBeGreaterThan(0);
  });
});
