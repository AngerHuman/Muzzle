import { describe, expect, test } from "bun:test";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import type { NavigatorClient } from "./navigator-client";
import {
  CLOSE_RETRY_MAX_ATTEMPTS,
  REVOCATION_CLOSE_TIMEOUT_MS,
  RevocationCoordinator,
} from "./revocation-coordinator";
import { BrowserService } from "./service";

/**
 * T16: the fail-closed revocation coordinator
 * (server/src/features/browser/revocation-coordinator.ts) and its
 * BrowserService integration — the navigator-close tombstones with bounded
 * retry/reconcile, and the parallel close-with-timeout sweep
 * terminateForPolicyChange uses.
 */

function makeLog(): Array<Record<string, unknown>> {
  return [];
}

describe("RevocationCoordinator (T16 unit)", () => {
  test("closeParallel runs every close concurrently and counts the torn-down sessions", async () => {
    const log = makeLog();
    const coordinator = new RevocationCoordinator({
      log: (entry) => log.push(entry),
      closeTimeoutMs: 1_000,
      maxRetryAttempts: 3,
    });
    const started: string[] = [];
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });

    const pending = coordinator.closeParallel(["s1", "s2", "s3"], async (sessionId) => {
      started.push(sessionId);
      await gate;
      return true;
    });
    // All three closes START before any of them is released — a sequential
    // sweep would show exactly one.
    await Bun.sleep(10);
    expect(started.sort()).toEqual(["s1", "s2", "s3"]);
    release();
    await expect(pending).resolves.toBe(3);
    expect(coordinator.pendingCloseCount).toBe(0);
  });

  test("a close that hits the Hub-side timeout is tombstoned for the reconcile pass", async () => {
    const log = makeLog();
    const coordinator = new RevocationCoordinator({
      log: (entry) => log.push(entry),
      closeTimeoutMs: 20,
      maxRetryAttempts: 3,
    });
    // A close that never settles (a hung navigator).
    const closed = await coordinator.closeParallel(["s1"], () => new Promise<boolean>(() => {}));
    // The local teardown is counted (it ran synchronously inside close)…
    expect(closed).toBe(1);
    // …and the navigator side is tombstoned, not silently dropped.
    expect(coordinator.hasPendingClose("s1")).toBe(true);
    expect(log.some((e) => e.event === "session.close_tombstoned")).toBe(true);

    // The reconcile pass retries the tombstone and clears it on success.
    const retried = await coordinator.retryPending(() => Promise.resolve(true));
    expect(retried).toBe(1);
    expect(coordinator.hasPendingClose("s1")).toBe(false);
    expect(log.some((e) => e.event === "session.close_retried")).toBe(true);
  });

  test("an unknown session close is neither counted nor tombstoned", async () => {
    const coordinator = new RevocationCoordinator({
      log: () => {},
      closeTimeoutMs: 1_000,
      maxRetryAttempts: 3,
    });
    const closed = await coordinator.closeParallel(["nope"], () => Promise.resolve(false));
    expect(closed).toBe(0);
    expect(coordinator.pendingCloseCount).toBe(0);
  });

  test("retryPending drops a tombstone after the bounded attempts are exhausted", async () => {
    const log = makeLog();
    const coordinator = new RevocationCoordinator({
      log: (entry) => log.push(entry),
      closeTimeoutMs: 1_000,
      maxRetryAttempts: 2,
    });
    coordinator.recordFailedClose("s1", "test reason");
    coordinator.recordFailedClose("s1", "a second reason does not overwrite");
    expect(coordinator.pendingCloseCount).toBe(1);

    await coordinator.retryPending(() => Promise.resolve(false));
    expect(coordinator.hasPendingClose("s1")).toBe(true);
    await coordinator.retryPending(() => Promise.resolve(false));
    expect(coordinator.hasPendingClose("s1")).toBe(false);
    expect(log.some((e) => e.event === "session.close_retry_exhausted")).toBe(true);
  });

  test("recordFailedClose is idempotent and clear() drops every tombstone", () => {
    const coordinator = new RevocationCoordinator({
      log: () => {},
      closeTimeoutMs: 1_000,
      maxRetryAttempts: 3,
    });
    coordinator.recordFailedClose("s1", "first");
    coordinator.recordFailedClose("s1", "second");
    coordinator.recordFailedClose("s2", "other");
    expect(coordinator.pendingCloseCount).toBe(2);
    coordinator.clear();
    expect(coordinator.pendingCloseCount).toBe(0);
  });

  test("the exported bounds are sane Hub-side values", () => {
    expect(REVOCATION_CLOSE_TIMEOUT_MS).toBeGreaterThan(0);
    expect(REVOCATION_CLOSE_TIMEOUT_MS).toBeLessThanOrEqual(60_000);
    expect(CLOSE_RETRY_MAX_ATTEMPTS).toBeGreaterThanOrEqual(1);
  });
});

// --- BrowserService integration -----------------------------------------------------------------

function makeConfig(overrides: Record<string, unknown> = {}) {
  return loadConfig(
    {
      navigatorUrl: "http://127.0.0.1:1",
      navigatorToken: "test-navigator-token",
      // Dev opt-in: the stub navigator is not a real TLS endpoint.
      browserAllowInsecureNavigator: true,
      browserEgressIngressHost: "navigator.test",
      browserEgressIngressSpkiPins: ["sha256/dGVzdC1pbmdyZXNzLXNwa2ktcGluLWZvci10ZXN0cw=="],
      browserGrantTtlMs: 60_000,
      browserSessionIdleMs: 60_000,
      browserHealthMs: 60_000,
      ...overrides,
    },
    {},
  );
}

interface StubCalls {
  close: string[];
}

interface StubControls {
  failClose: boolean;
  closeGate: Promise<void> | null;
}

function makeNavigatorStub(calls: StubCalls, controls: StubControls): NavigatorClient {
  return {
    openSession: async (input: Record<string, unknown>) => ({
      ok: true,
      sessionId: input.sessionId,
    }),
    closeSession: async (sessionId: string) => {
      calls.close.push(sessionId);
      const gate = controls.closeGate;
      if (gate !== null) await gate;
      if (controls.failClose) throw new Error("stub navigator close failed");
      return { ok: true };
    },
    health: async () => ({ ok: true, sessions: 0, version: "stub" }),
    revokeStale: async () => ({ ok: true, revoked: 0 }),
    gcProfiles: async () => ({ ok: true, removed: 0 }),
    deleteProfile: async () => ({ ok: true, deleted: true }),
  } as unknown as NavigatorClient;
}

/** Polls cond() every 10ms until it holds or the deadline passes. */
async function waitFor(cond: () => boolean, timeoutMs = 5_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error("waitFor timed out");
    await Bun.sleep(10);
  }
}

describe("BrowserService revocation integration (T16)", () => {
  test("a navigator close failure tombstones the close and retryPendingCloses reconciles it", async () => {
    const db = openDatabase(":memory:");
    const calls: StubCalls = { close: [] };
    const controls: StubControls = { failClose: true, closeGate: null };
    const log = makeLog();
    const service = new BrowserService({
      config: makeConfig(),
      navigator: makeNavigatorStub(calls, controls),
      db,
      log: (entry) => log.push(entry),
    });
    try {
      const { session } = await service.open("ex1", "hub1");
      await service.close(session.sessionId, "agent close");
      // The local teardown happened, the navigator close failed — tombstoned.
      expect(service.listSessions()).toHaveLength(0);
      expect(log.some((e) => e.event === "session.close_tombstoned")).toBe(true);
      expect(calls.close).toHaveLength(1);

      // The navigator comes back: the reconcile pass retries the close.
      controls.failClose = false;
      await expect(service.retryPendingCloses()).resolves.toBe(1);
      expect(calls.close).toHaveLength(2);
      expect(calls.close[1]).toBe(session.sessionId);
      expect(log.some((e) => e.event === "session.close_retried")).toBe(true);

      // Nothing left to reconcile.
      await expect(service.retryPendingCloses()).resolves.toBe(0);
      expect(calls.close).toHaveLength(2);
    } finally {
      await service.stop();
      db.close();
    }
  });

  test("terminateForPolicyChange closes the in-scope sessions in parallel", async () => {
    const db = openDatabase(":memory:");
    const calls: StubCalls = { close: [] };
    let release: () => void = () => {};
    const controls: StubControls = {
      failClose: false,
      closeGate: new Promise<void>((resolve) => {
        release = resolve;
      }),
    };
    const service = new BrowserService({
      config: makeConfig(),
      navigator: makeNavigatorStub(calls, controls),
      db,
      log: () => {},
    });
    try {
      const first = await service.open("ex1", "hub1");
      const second = await service.open("ex2", "hub2");

      // The navigator close hangs on the gate: a SEQUENTIAL sweep would
      // start exactly one close; the parallel sweep starts both.
      const terminated = service.terminateForPolicyChange({}, "policy changed");
      await waitFor(() => calls.close.length >= 2);
      expect(calls.close.sort()).toEqual(
        [first.session.sessionId, second.session.sessionId].sort(),
      );
      release();
      await expect(terminated).resolves.toBe(2);
      expect(service.listSessions()).toHaveLength(0);
      // Both closes succeeded within the bound: no tombstones left behind.
      await expect(service.retryPendingCloses()).resolves.toBe(0);
    } finally {
      release();
      await service.stop();
      db.close();
    }
  });

  test("terminateForPolicyChange scoped to one exclave leaves the other exclave's sessions live", async () => {
    const db = openDatabase(":memory:");
    const calls: StubCalls = { close: [] };
    const controls: StubControls = { failClose: false, closeGate: null };
    const service = new BrowserService({
      config: makeConfig(),
      navigator: makeNavigatorStub(calls, controls),
      db,
      log: () => {},
    });
    try {
      const mine = await service.open("ex1", "hub1");
      const other = await service.open("ex2", "hub2");

      await expect(
        service.terminateForPolicyChange({ exclaveId: "ex1" }, "exclave revoked"),
      ).resolves.toBe(1);
      expect(calls.close).toEqual([mine.session.sessionId]);
      const remaining = service.listSessions().map((s) => s.sessionId);
      expect(remaining).toEqual([other.session.sessionId]);
    } finally {
      await service.stop();
      db.close();
    }
  });
});
