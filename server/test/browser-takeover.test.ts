/**
 * HITP Phase 1 PR 3: the BrowserService takeover state machine tests — the
 * request seam (idempotency, operator-initiated attach, grant clamping), the
 * fail-closed operator claim (navigator-first, post-await re-check,
 * concurrent-claim conflict), the release (ready transition via
 * decideOperation), every exit path (request TTL, active idle, active max,
 * disconnect grace, grant expiry, browser.close, operations.cancel hook,
 * navigator crash, tunnel teardown), the idle-sweep pause, the value-free
 * materializer, the approvals-projection exclusion and the metadata-only
 * audit log — all against a stubbed navigator client and an in-memory
 * operations plane.
 */
import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { BROWSER_TAKEOVER_LIMITS } from "@muzzle/protocol/browser-dto";
import { OPERATION_STAMPED_ERROR_CODES } from "@muzzle/protocol/operations";
import { loadConfig } from "../src/core/config";
import { openDatabase } from "../src/core/db";
import { projectOperationForAdmin } from "../src/features/approvals/projection";
import { listPendingApprovals } from "../src/features/approvals/service";
import { BROWSER_ERROR_MESSAGES, BrowserServiceError } from "../src/features/browser/error-catalog";
import type { NavigatorClient } from "../src/features/browser/navigator-client";
import {
  BrowserService,
  type BrowserSession,
  freshBrowserTakeoverState,
} from "../src/features/browser/service";
import { createBrowserTakeoverMaterializer } from "../src/features/browser/takeover-materializer";
import {
  decideOperation,
  getOperationById,
  handleOperationsCancel,
  handleOperationsClaim,
  OperationMaterializerRegistry,
  type OperationRow,
  OperationsError,
  type OperationsServiceDeps,
} from "../src/features/operations";
import { WaiterHub } from "../src/features/operations/waiter";

const EXCLAVE = "ex_takeover_test";
const HUB_SESSION = "hub-sess-1";

function makeConfig(overrides: Record<string, unknown> = {}) {
  return loadConfig(
    {
      navigatorUrl: "http://127.0.0.1:1",
      navigatorToken: "test-navigator-token",
      browserAllowInsecureNavigator: true,
      browserEgressIngressHost: "navigator.test",
      browserEgressIngressSpkiPins: ["sha256/dGVzdC1pbmdyZXNzLXNwa2ktcGluLWZvci10ZXN0cyE="],
      // Long grant by default so the takeover deadlines (not the grant)
      // govern; tests that exercise the grant clamp override it.
      browserGrantTtlMs: 3_600_000,
      browserSessionIdleMs: 60_000,
      browserHealthMs: 60_000,
      ...overrides,
    },
    {},
  );
}

interface NavigatorStubCalls {
  open: Array<Record<string, unknown>>;
  close: string[];
  /** The takeover-state calls in order: { sessionId, active }. */
  takeoverState: Array<{ sessionId: string; active: boolean }>;
}

interface NavigatorStubControls {
  /** Hold the takeover-state call in flight (claim-await race tests). */
  takeoverStateGate: Promise<void> | null;
  /** Fail every takeover-state call (claim fail-closed tests). */
  failTakeoverState: boolean;
  failClose: boolean;
}

function makeNavigatorStub(
  calls: NavigatorStubCalls,
  controls: NavigatorStubControls = {
    takeoverStateGate: null,
    failTakeoverState: false,
    failClose: false,
  },
): NavigatorClient {
  return {
    openSession: async (input: Record<string, unknown>) => {
      calls.open.push(input);
      return { ok: true, sessionId: input.sessionId };
    },
    closeSession: async (sessionId: string) => {
      calls.close.push(sessionId);
      if (controls.failClose) throw new Error("stub navigator close failed");
      return { ok: true };
    },
    setTakeoverState: async (sessionId: string, state: { active: boolean }) => {
      calls.takeoverState.push({ sessionId, active: state.active });
      const gate = controls.takeoverStateGate;
      if (gate !== null) await gate;
      if (controls.failTakeoverState) throw new Error("stub navigator takeover-state failed");
      return { ok: true, active: state.active };
    },
    health: async () => ({ ok: true, sessions: 0, version: "stub" }),
    revokeStale: async () => ({ ok: true, revoked: 0 }),
    gcProfiles: async () => ({ ok: true, removed: 0 }),
    deleteProfile: async () => ({ ok: true, deleted: true }),
  } as unknown as NavigatorClient;
}

interface Harness {
  service: BrowserService;
  db: Database;
  ops: OperationsServiceDeps;
  calls: NavigatorStubCalls;
  controls: NavigatorStubControls;
  logs: Array<Record<string, unknown>>;
  materializers: OperationMaterializerRegistry;
}

function makeHarness(configOverrides: Record<string, unknown> = {}): Harness {
  const db = openDatabase(":memory:");
  const config = makeConfig({ dbPath: ":memory:", ...configOverrides });
  const calls: NavigatorStubCalls = { open: [], close: [], takeoverState: [] };
  const controls: NavigatorStubControls = {
    takeoverStateGate: null,
    failTakeoverState: false,
    failClose: false,
  };
  const logs: Array<Record<string, unknown>> = [];
  const materializers = new OperationMaterializerRegistry();
  materializers.register(createBrowserTakeoverMaterializer());
  const ops: OperationsServiceDeps = {
    db,
    config,
    hub: new WaiterHub(),
    materializers,
  };
  const service = new BrowserService({
    config,
    db,
    operations: ops,
    navigator: makeNavigatorStub(calls, controls),
    log: (entry) => logs.push(entry),
  });
  return { service, db, ops, calls, controls, logs, materializers };
}

async function openSession(h: Harness): Promise<BrowserSession> {
  const { session } = await h.service.open(EXCLAVE, HUB_SESSION);
  return session;
}

/** Polls cond() every 10ms until it holds or the deadline passes. */
async function waitFor(cond: () => boolean, timeoutMs = 2000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond() && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 10));
  }
  expect(cond()).toBe(true);
}

/** Test seam: re-arms the deadline timer after a test backdated a field. */
function rearmTakeoverTimer(service: BrowserService, session: BrowserSession): void {
  (service as unknown as { armTakeoverTimer(s: BrowserSession): void }).armTakeoverTimer(session);
}

/** Test seam: runs one idle-sweep pass synchronously. */
function runIdleSweep(service: BrowserService): void {
  (service as unknown as { sweepIdle(): void }).sweepIdle();
}

function opRow(h: Harness, operationId: string): OperationRow {
  const row = getOperationById(h.db, operationId);
  if (row === undefined) throw new Error(`operation ${operationId} not found`);
  return row;
}

describe("takeover request (the browser.request_takeover seam)", () => {
  test("creates a waiting_human browser.takeover operation clamped to the grant", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const before = Date.now();
    const result = h.service.requestTakeover(session, { reason: "need a human" });
    expect(result.status).toBe("waiting_human");
    expect(result.sessionId).toBe(session.sessionId);
    expect(result.operationId).toMatch(/^op_[0-9a-f]{48}$/);
    const row = opRow(h, result.operationId);
    expect(row.kind).toBe("browser.takeover");
    expect(row.requires_approval).toBe(0);
    expect(row.status).toBe("waiting_human");
    // expires_at = min(now + requestTtl, grantExpiresAt) — the grant is an
    // hour out here, so the 5-minute request TTL governs.
    const expiresMs = Date.parse(row.expires_at as string);
    expect(expiresMs).toBeGreaterThanOrEqual(before + BROWSER_TAKEOVER_LIMITS.requestTtlMs - 1000);
    expect(expiresMs).toBeLessThanOrEqual(Date.now() + BROWSER_TAKEOVER_LIMITS.requestTtlMs + 1000);
    expect(expiresMs).toBeLessThanOrEqual(session.grantExpiresAt);
    expect(JSON.parse(row.details_json)).toEqual({
      sessionId: session.sessionId,
      reason: "need a human",
    });
    expect(session.takeover.status).toBe("requested");
    expect(session.takeover.operationId).toBe(result.operationId);
    expect(Date.parse(result.expiresAt)).toBe(expiresMs);
  });

  test("clamps the request deadline to a near grant expiry", async () => {
    const h = makeHarness({ browserGrantTtlMs: 5_000 });
    const session = await openSession(h);
    const result = h.service.requestTakeover(session, {});
    const expiresMs = Date.parse(result.expiresAt);
    expect(expiresMs).toBeLessThanOrEqual(session.grantExpiresAt);
    expect(expiresMs).toBeGreaterThan(Date.now());
    // The row carries the same clamped deadline (never past the grant).
    expect(Date.parse(opRow(h, result.operationId).expires_at as string)).toBe(expiresMs);
  });

  test("a duplicate request returns the SAME operation (no second row)", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const first = h.service.requestTakeover(session, { reason: "a" });
    const second = h.service.requestTakeover(session, { reason: "b" });
    expect(second.operationId).toBe(first.operationId);
    expect(second.expiresAt).toBe(first.expiresAt);
    const count = h.db.query("SELECT COUNT(*) AS c FROM operations").get() as { c: number };
    expect(count.c).toBe(1);
  });

  test("two concurrent requests create exactly one operation row", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    // requestTakeover is synchronous — two calls in one turn serialize on
    // the event loop; the second sees the first's state.
    const [a, b] = [h.service.requestTakeover(session, {}), h.service.requestTakeover(session, {})];
    expect(a.operationId).toBe(b.operationId);
    const count = h.db.query("SELECT COUNT(*) AS c FROM operations").get() as { c: number };
    expect(count.c).toBe(1);
  });

  test("a fresh request after a released takeover mints a fresh operation", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const first = h.service.requestTakeover(session, {});
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    await h.service.releaseTakeover(claim.leaseId, "operator:ann");
    expect(session.takeover.status).toBe("none");
    const second = h.service.requestTakeover(session, {});
    expect(second.operationId).not.toBe(first.operationId);
    expect(opRow(h, second.operationId).status).toBe("waiting_human");
  });

  test("a caller idempotency key replay after release answers the existing operation id", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const first = h.service.requestTakeover(session, {
      reason: "same",
      idempotencyKey: "takeover_key_1",
    });
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    await h.service.releaseTakeover(claim.leaseId, "operator:ann");
    // Same key + same payload after the takeover ended: the row already left
    // the waiting state (ready in its 60 s claim window), so the request
    // answers a conflict that still carries the operation id — the agent can
    // wait for it with wait_for_operation — and never re-attaches a fresh
    // takeover.
    let caught: unknown;
    try {
      h.service.requestTakeover(session, { reason: "same", idempotencyKey: "takeover_key_1" });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(OperationsError);
    const opsError = caught as OperationsError;
    expect(opsError.code).toBe("operation_conflict");
    expect(opsError.details?.operationId).toBe(first.operationId);
    expect(session.takeover.status).toBe("none");
  });

  test("a caller idempotency key reused with different params answers a conflict", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    h.service.requestTakeover(session, { reason: "one", idempotencyKey: "takeover_key_2" });
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    await h.service.releaseTakeover(claim.leaseId, "operator:ann");
    let caught: unknown;
    try {
      h.service.requestTakeover(session, { reason: "two", idempotencyKey: "takeover_key_2" });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(OperationsError);
    const opsError = caught as OperationsError;
    expect(opsError.code).toBe("bad_request");
    expect(opsError.details?.reason).toBe("idempotency_mismatch");
  });

  test("fails closed when the operations plane is not wired", async () => {
    const db = openDatabase(":memory:");
    const config = makeConfig({ dbPath: ":memory:" });
    const calls: NavigatorStubCalls = { open: [], close: [], takeoverState: [] };
    const service = new BrowserService({
      config,
      db,
      navigator: makeNavigatorStub(calls),
      log: () => {},
    });
    const { session } = await service.open(EXCLAVE, HUB_SESSION);
    expect(() => service.requestTakeover(session, {})).toThrow(BrowserServiceError);
    expect(session.takeover.status).toBe("none");
  });
});

describe("operator claim (fail-closed, navigator-first)", () => {
  test("claims a requested takeover: lease minted, navigator activated first, op expiry extended", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, { reason: "help" });
    const before = Date.now();
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    expect(claim.status).toBe("active");
    expect(claim.leaseId).toMatch(/^lse_[0-9a-f]{32}$/);
    expect(claim.operationId).toBe(request.operationId);
    expect(claim.claimedBy).toBe("operator:ann");
    // The navigator was told active:true (recording suppression first).
    expect(h.calls.takeoverState).toEqual([{ sessionId: session.sessionId, active: true }]);
    expect(session.takeover.status).toBe("active");
    expect(session.takeover.leaseId).toBe(claim.leaseId);
    // activeMaxExpiresAt = min(now + activeMax, grantExpiresAt).
    expect(claim.activeMaxExpiresAt).toBeLessThanOrEqual(
      before + BROWSER_TAKEOVER_LIMITS.activeMaxMs + 1000,
    );
    expect(claim.activeMaxExpiresAt).toBeLessThanOrEqual(session.grantExpiresAt);
    // The operation's expiry was extended to cover the active window.
    expect(Date.parse(opRow(h, request.operationId).expires_at as string)).toBe(
      claim.activeMaxExpiresAt,
    );
    expect(opRow(h, request.operationId).status).toBe("waiting_human");
  });

  test("an operator-initiated claim (from none) actives without an operation", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const claim = await h.service.claimTakeover(session.sessionId, "operator:bob");
    expect(claim.operationId).toBeNull();
    expect(session.takeover.status).toBe("active");
    expect(session.takeover.operationId).toBeNull();
  });

  test("a request during an operator-initiated active takeover attaches to the existing lease", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    const attached = h.service.requestTakeover(session, { reason: "late agent" });
    // No new lease is minted; the operation expires at the active max.
    expect(session.takeover.leaseId).toBe(claim.leaseId);
    expect(session.takeover.claimedBy).toBe("operator:ann");
    expect(attached.operationId).toMatch(/^op_/);
    expect(Date.parse(attached.expiresAt)).toBe(claim.activeMaxExpiresAt);
    expect(Date.parse(opRow(h, attached.operationId).expires_at as string)).toBe(
      claim.activeMaxExpiresAt,
    );
    // A further duplicate returns the attached operation.
    expect(h.service.requestTakeover(session, {}).operationId).toBe(attached.operationId);
  });

  test("a request arriving during the claim await gets its expiry extended on completion", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    let releaseGate: () => void = () => {};
    h.controls.takeoverStateGate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    // Operator-initiated claim held in flight on the navigator call.
    const claiming = h.service.claimTakeover(session.sessionId, "operator:ann");
    // The agent's request lands while the navigator call is in flight.
    const attached = h.service.requestTakeover(session, { reason: "mid-claim" });
    expect(session.takeover.status).toBe("requested");
    releaseGate();
    const claim = await claiming;
    expect(claim.operationId).toBe(attached.operationId);
    expect(session.takeover.status).toBe("active");
    // The attached operation's expiry now covers the active window.
    expect(Date.parse(opRow(h, attached.operationId).expires_at as string)).toBe(
      claim.activeMaxExpiresAt,
    );
  });

  test("fails closed when the navigator refuses the takeover-state call", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, {});
    h.controls.failTakeoverState = true;
    await expect(h.service.claimTakeover(session.sessionId, "operator:ann")).rejects.toThrow();
    // Nothing active, no lease, the request state is untouched.
    expect(session.takeover.status).toBe("requested");
    expect(session.takeover.leaseId).toBeNull();
    expect(session.takeover.claimInFlight).toBe(false);
    expect(opRow(h, request.operationId).status).toBe("waiting_human");
  });

  test("aborts when the session is closed during the claim await and rolls the navigator back", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    h.service.requestTakeover(session, {});
    let releaseGate: () => void = () => {};
    h.controls.takeoverStateGate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    const claiming = h.service.claimTakeover(session.sessionId, "operator:ann");
    // The session is closed while the navigator call is in flight.
    await h.service.close(session.sessionId, "closed mid-claim");
    releaseGate();
    await expect(claiming).rejects.toThrow(BrowserServiceError);
    // The navigator side was rolled back best-effort (active:false after
    // the active:true), and no lease survives.
    expect(h.calls.takeoverState.map((c) => c.active)).toEqual([true, false]);
    expect(session.takeover.status).toBe("none");
    expect(session.takeover.leaseId).toBeNull();
  });

  test("a second concurrent claim answers takeover_already_claimed", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    h.service.requestTakeover(session, {});
    let releaseGate: () => void = () => {};
    h.controls.takeoverStateGate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    const first = h.service.claimTakeover(session.sessionId, "operator:ann");
    // While the first claim holds the navigator call, a second conflicts.
    await expect(h.service.claimTakeover(session.sessionId, "operator:bob")).rejects.toThrow(
      expect.objectContaining({ code: "takeover_already_claimed" }),
    );
    releaseGate();
    await first;
    // And after the first claim settled, a second still conflicts.
    await expect(h.service.claimTakeover(session.sessionId, "operator:bob")).rejects.toThrow(
      expect.objectContaining({ code: "takeover_already_claimed" }),
    );
  });

  test("an exit path during the claim await never yields two live leases", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, {});
    let releaseGate: () => void = () => {};
    h.controls.takeoverStateGate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    // The first claim holds the navigator call in flight.
    const first = h.service.claimTakeover(session.sessionId, "operator:ann");
    // The operations.cancel hook fires exitTakeover DURING the await: the
    // live state resets in place, but claimInFlight stays owned by the first
    // claim — exitTakeover never clears it.
    handleOperationsCancel(h.ops, EXCLAVE, request.operationId);
    h.service.releaseTakeoverForCancelledOperation(request.operationId);
    expect(session.takeover.status).toBe("none");
    expect(session.takeover.claimInFlight).toBe(true);
    // A second concurrent claim during the same await still conflicts — it
    // never reaches the navigator, so no second lease is minted.
    const second = h.service.claimTakeover(session.sessionId, "operator:bob");
    releaseGate();
    await expect(second).rejects.toThrow(
      expect.objectContaining({ code: "takeover_already_claimed" }),
    );
    // The first claim completes per its design: the operator explicitly
    // claimed, so it lands as an operator-initiated active takeover (the
    // reset cleared the operation attachment) — exactly ONE live lease.
    const claim = await first;
    expect(claim.leaseId).toMatch(/^lse_/);
    expect(session.takeover.status).toBe("active");
    expect(session.takeover.leaseId).toBe(claim.leaseId);
    expect(session.takeover.claimedBy).toBe("operator:ann");
    expect(session.takeover.claimInFlight).toBe(false);
    // The navigator saw exactly one active:true and no spurious release.
    expect(h.calls.takeoverState.map((c) => c.active)).toEqual([true]);
    // The flag did not leak: while active a further claim conflicts on the
    // active guard; after a release a fresh claim starts cleanly again.
    await expect(h.service.claimTakeover(session.sessionId, "operator:bob")).rejects.toThrow(
      expect.objectContaining({ code: "takeover_already_claimed" }),
    );
    await h.service.releaseTakeover(claim.leaseId, "operator:ann");
    expect(session.takeover.claimInFlight).toBe(false);
    const reclaimed = await h.service.claimTakeover(session.sessionId, "operator:bob");
    expect(reclaimed.leaseId).not.toBe(claim.leaseId);
    expect(session.takeover.claimedBy).toBe("operator:bob");
  });

  test("an unknown session answers session_not_found", async () => {
    const h = makeHarness();
    await expect(h.service.claimTakeover("bs_missing", "operator:ann")).rejects.toThrow(
      expect.objectContaining({ code: "session_not_found" }),
    );
  });
});

describe("operator release", () => {
  test("releases control, clears the state and transitions the operation to ready", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, { reason: "help" });
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    const before = Date.now();
    const released = await h.service.releaseTakeover(claim.leaseId, "operator:ann");
    expect(released).toEqual({ released: true, operationId: request.operationId });
    // The navigator was told active:false (stuck-input release).
    expect(h.calls.takeoverState.map((c) => c.active)).toEqual([true, false]);
    expect(session.takeover.status).toBe("none");
    expect(session.takeover.leaseId).toBeNull();
    expect(session.takeover.operationId).toBeNull();
    // waiting_human → ready via decideOperation with the 60 s claim window.
    const row = opRow(h, request.operationId);
    expect(row.status).toBe("ready");
    expect(row.decision_actor).toBe("operator:ann");
    expect(row.decided_at).not.toBeNull();
    const expiresMs = Date.parse(row.expires_at as string);
    expect(expiresMs).toBeGreaterThanOrEqual(before + 59_000);
    expect(expiresMs).toBeLessThanOrEqual(Date.now() + 61_000);
  });

  test("an operation attached during the release await is transitioned and returned", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    // Operator-initiated claim: active with NO operation attached.
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    expect(claim.operationId).toBeNull();
    let releaseGate: () => void = () => {};
    h.controls.takeoverStateGate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    // The release holds the navigator active:false call in flight.
    const releasing = h.service.releaseTakeover(claim.leaseId, "operator:ann");
    // The agent's request lands during the await: active with no operation
    // attached -> a fresh waiting_human operation attaches to the EXISTING
    // lease (no new lease is minted).
    const attached = h.service.requestTakeover(session, { reason: "mid-release" });
    expect(attached.operationId).toMatch(/^op_[0-9a-f]{48}$/);
    expect(session.takeover.status).toBe("active");
    expect(session.takeover.leaseId).toBe(claim.leaseId);
    releaseGate();
    const released = await releasing;
    // The answer names the operation attached mid-await — not the stale
    // pre-await null — and that row was transitioned to ready by the release.
    expect(released).toEqual({ released: true, operationId: attached.operationId });
    const row = opRow(h, attached.operationId);
    expect(row.status).toBe("ready");
    expect(row.decision_actor).toBe("operator:ann");
    expect(session.takeover.status).toBe("none");
    expect(session.takeover.operationId).toBeNull();
  });

  test("an unknown lease answers takeover_not_active", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    await h.service.claimTakeover(session.sessionId, "operator:ann");
    await expect(
      h.service.releaseTakeover(`lse_${"0".repeat(32)}`, "operator:ann"),
    ).rejects.toThrow(expect.objectContaining({ code: "takeover_not_active" }));
  });

  test("a release during the claim await finds no live lease yet", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    h.service.requestTakeover(session, {});
    let releaseGate: () => void = () => {};
    h.controls.takeoverStateGate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    const claiming = h.service.claimTakeover(session.sessionId, "operator:ann");
    await expect(
      h.service.releaseTakeover(`lse_${"0".repeat(32)}`, "operator:ann"),
    ).rejects.toThrow(expect.objectContaining({ code: "takeover_not_active" }));
    releaseGate();
    await claiming;
  });

  test("releases control even when the linked operation is already terminal", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, {});
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    // The operation was cancelled out-of-band (e.g. a wire cancel whose hook
    // has not run); the release must still clear the live control state.
    handleOperationsCancel(h.ops, EXCLAVE, request.operationId);
    const released = await h.service.releaseTakeover(claim.leaseId, "operator:ann");
    expect(released.released).toBe(true);
    expect(session.takeover.status).toBe("none");
    expect(opRow(h, request.operationId).status).toBe("cancelled");
  });

  test("completes the local release when the navigator release call fails", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, {});
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    h.controls.failTakeoverState = true;
    const released = await h.service.releaseTakeover(claim.leaseId, "operator:ann");
    expect(released.released).toBe(true);
    expect(session.takeover.status).toBe("none");
    expect(opRow(h, request.operationId).status).toBe("ready");
  });
});

describe("takeover exit paths", () => {
  test("request TTL expiry expires the operation and frees the session", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, {});
    // Backdate the request deadline past now and re-arm the timer.
    session.takeover.requestExpiresAt = Date.now() - 1;
    rearmTakeoverTimer(h.service, session);
    await waitFor(() => session.takeover.status === "none");
    expect(opRow(h, request.operationId).status).toBe("expired");
    expect(opRow(h, request.operationId).error_code).toBe(OPERATION_STAMPED_ERROR_CODES.expired);
    // The session stays open and the navigator was never told active:true.
    expect(h.service.isSessionActive(session.sessionId)).toBe(true);
    expect(h.calls.takeoverState).toEqual([]);
  });

  test("active idle timeout expires the operation and releases the navigator", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, {});
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    // Backdate the last input past the idle bound and re-arm.
    session.takeover.lastInputAt = Date.now() - (BROWSER_TAKEOVER_LIMITS.activeIdleMs + 1000);
    rearmTakeoverTimer(h.service, session);
    await waitFor(() => session.takeover.status === "none");
    expect(opRow(h, request.operationId).status).toBe("expired");
    // The navigator side was released best-effort; the session stays open.
    expect(h.calls.takeoverState.map((c) => c.active)).toEqual([true, false]);
    expect(h.service.isSessionActive(session.sessionId)).toBe(true);
    expect(claim.leaseId).toMatch(/^lse_/);
  });

  test("recordTakeoverInput resets the idle baseline and validates the lease", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    h.service.requestTakeover(session, {});
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    expect(h.service.recordTakeoverInput(session.sessionId, `lse_${"0".repeat(32)}`)).toBe(false);
    const before = session.takeover.lastInputAt as number;
    await new Promise((r) => setTimeout(r, 5));
    expect(h.service.recordTakeoverInput(session.sessionId, claim.leaseId)).toBe(true);
    expect(session.takeover.lastInputAt).toBeGreaterThanOrEqual(before);
  });

  test("active max expiry ends the takeover", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, {});
    await h.service.claimTakeover(session.sessionId, "operator:ann");
    session.takeover.activeMaxExpiresAt = Date.now() - 1;
    session.takeover.lastInputAt = Date.now();
    rearmTakeoverTimer(h.service, session);
    await waitFor(() => session.takeover.status === "none");
    expect(opRow(h, request.operationId).status).toBe("expired");
  });

  test("disconnect grace expiry releases the lease; resume clears the grace", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, {});
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    // Resume with an unknown lease refuses; the real lease starts the grace.
    expect(h.service.startTakeoverDisconnectGrace(`lse_${"0".repeat(32)}`)).toBe(false);
    expect(h.service.startTakeoverDisconnectGrace(claim.leaseId)).toBe(true);
    const grace = session.takeover.disconnectGraceUntil as number;
    expect(grace).toBeGreaterThan(Date.now());
    expect(grace).toBeLessThanOrEqual(
      Date.now() + BROWSER_TAKEOVER_LIMITS.disconnectGraceMs + 1000,
    );
    // The same operator reconnects: the grace is cleared.
    expect(h.service.resumeTakeoverDisconnect(claim.leaseId)).toBe(true);
    expect(session.takeover.disconnectGraceUntil).toBeNull();
    expect(session.takeover.status).toBe("active");
    // A second disconnect that is NOT resumed expires the takeover.
    expect(h.service.startTakeoverDisconnectGrace(claim.leaseId)).toBe(true);
    session.takeover.disconnectGraceUntil = Date.now() - 1;
    rearmTakeoverTimer(h.service, session);
    await waitFor(() => session.takeover.status === "none");
    expect(opRow(h, request.operationId).status).toBe("expired");
    expect(h.calls.takeoverState.map((c) => c.active)).toEqual([true, false]);
  });

  test("grant expiry during a takeover closes the session and expires the operation", async () => {
    const h = makeHarness({ browserGrantTtlMs: 60_000 });
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, {});
    await h.service.claimTakeover(session.sessionId, "operator:ann");
    // Backdate the grant past now and run one idle-sweep pass.
    session.grantExpiresAt = Date.now() - 1;
    runIdleSweep(h.service);
    await waitFor(() => h.service.listSessions().length === 0);
    expect(opRow(h, request.operationId).status).toBe("expired");
    expect(session.takeover.status).toBe("none");
  });

  test("browser.close during an active takeover cancels the operation and clears the lease", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, {});
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    const outcome = await h.service.close(session.sessionId, "closed by agent");
    expect(outcome).not.toBe(false);
    expect(opRow(h, request.operationId).status).toBe("cancelled");
    expect(session.takeover.status).toBe("none");
    expect(session.takeover.leaseId).toBeNull();
    expect(h.calls.close).toContain(session.sessionId);
    expect(claim.leaseId).toMatch(/^lse_/);
  });

  test("the operations.cancel hook clears the live state without re-transitioning the row", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, {});
    await h.service.claimTakeover(session.sessionId, "operator:ann");
    // The wire cancel transitioned the row; the hook then clears the live
    // state (the composition root wires operationsDeps.onOperationCancelled
    // to this method).
    handleOperationsCancel(h.ops, EXCLAVE, request.operationId);
    h.service.releaseTakeoverForCancelledOperation(request.operationId);
    expect(session.takeover.status).toBe("none");
    expect(session.takeover.operationId).toBeNull();
    expect(opRow(h, request.operationId).status).toBe("cancelled");
    // The navigator side was released best-effort (the session stays open).
    expect(h.calls.takeoverState.map((c) => c.active)).toEqual([true, false]);
    expect(h.service.isSessionActive(session.sessionId)).toBe(true);
  });

  test("a navigator crash (markTerminated) fails the operation and clears the state", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, {});
    await h.service.claimTakeover(session.sessionId, "operator:ann");
    expect(h.service.markTerminated(session.sessionId, "navigator unhealthy")).toBe(true);
    const row = opRow(h, request.operationId);
    expect(row.status).toBe("failed");
    expect(row.error_code).toBe(OPERATION_STAMPED_ERROR_CODES.failed);
    expect(session.takeover.status).toBe("none");
    expect(session.takeover.leaseId).toBeNull();
  });

  test("hub tunnel teardown cancels the linked operation", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, {});
    await h.service.claimTakeover(session.sessionId, "operator:ann");
    await h.service.teardownHubSession(EXCLAVE, HUB_SESSION, "tunnel ended");
    expect(opRow(h, request.operationId).status).toBe("cancelled");
    expect(session.takeover.status).toBe("none");
    expect(h.service.listSessions()).toEqual([]);
  });

  test("the idle sweep pauses eviction during a takeover but still enforces the grant", async () => {
    const h = makeHarness({ browserSessionIdleMs: 1000 });
    const session = await openSession(h);
    h.service.requestTakeover(session, {});
    // Backdate the activity past the idle bound: the sweep must NOT evict
    // while the takeover holds the session.
    session.lastActivity = Date.now() - 10_000;
    runIdleSweep(h.service);
    await new Promise((r) => setTimeout(r, 25));
    expect(h.service.listSessions().length).toBe(1);
    expect(session.takeover.status).toBe("requested");
    // The grant bound is still enforced during the takeover.
    session.grantExpiresAt = Date.now() - 1;
    runIdleSweep(h.service);
    await waitFor(() => h.service.listSessions().length === 0);
  });

  test("after a takeover ends the idle sweep evicts normally again", async () => {
    const h = makeHarness({ browserSessionIdleMs: 1000 });
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, {});
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    await h.service.releaseTakeover(claim.leaseId, "operator:ann");
    expect(opRow(h, request.operationId).status).toBe("ready");
    session.lastActivity = Date.now() - 10_000;
    runIdleSweep(h.service);
    await waitFor(() => h.service.listSessions().length === 0);
  });
});

describe("takeover materializer and approvals projection", () => {
  test("the claim returns value-free release metadata", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, { reason: "help" });
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    await h.service.releaseTakeover(claim.leaseId, "operator:ann");
    const result = (await handleOperationsClaim(h.ops, EXCLAVE, request.operationId)) as {
      operationId: string;
      kind: string;
      sessionId: string | null;
      releasedBy: string | null;
      releasedAt: string | null;
    };
    expect(result.kind).toBe("browser.takeover");
    expect(result.sessionId).toBe(session.sessionId);
    expect(result.releasedBy).toBe("operator:ann");
    expect(result.releasedAt).not.toBeNull();
    // Value-free: no input, pixels, coordinates or text keys ride the result.
    expect(Object.keys(result).sort()).toEqual(
      ["kind", "operationId", "releasedAt", "releasedBy", "sessionId"].sort(),
    );
    expect(opRow(h, request.operationId).status).toBe("consumed");
  });

  test("the approvals projection exposes only the whitelisted metadata", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, { reason: "help" });
    const projection = projectOperationForAdmin(h.db, opRow(h, request.operationId));
    expect(projection.kind).toBe("browser.takeover");
    expect(projection.requiresApproval).toBe(false);
    expect(projection.details).toEqual({ sessionId: session.sessionId, reason: "help" });
  });

  test("a browser.takeover operation never appears in the approvals queue, even after decide", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const request = h.service.requestTakeover(session, { reason: "help" });
    const approvalsDeps = { db: h.db, operations: h.ops };
    const before = listPendingApprovals(approvalsDeps, 50).map((p) => p.operationId);
    expect(before).not.toContain(request.operationId);
    // Even after a human decision the row stays out of the queue
    // (requires_approval = 0 filters it at the query).
    decideOperation(h.ops, {
      operationId: request.operationId,
      decision: "approve",
      actor: "admin:test",
      note: null,
    });
    const after = listPendingApprovals(approvalsDeps, 50).map((p) => p.operationId);
    expect(after).not.toContain(request.operationId);
  });
});

describe("takeover audit log is metadata-only", () => {
  test("lifecycle log entries carry whitelisted metadata and never input content", async () => {
    const h = makeHarness();
    const session = await openSession(h);
    const sentinel = "SENTINEL-input-text-9f3a7b";
    h.service.requestTakeover(session, { reason: sentinel });
    const claim = await h.service.claimTakeover(session.sessionId, "operator:ann");
    h.service.recordTakeoverInput(session.sessionId, claim.leaseId);
    await h.service.releaseTakeover(claim.leaseId, "operator:ann");
    const takeoverLogs = h.logs.filter((entry) => entry.event === "session.takeover");
    expect(takeoverLogs.length).toBeGreaterThanOrEqual(3);
    for (const entry of takeoverLogs) {
      // Whitelisted keys only: event/ts/session identity + transition
      // metadata (operationId, leaseId, claimedBy, reason, deadlines).
      const keys = Object.keys(entry).sort();
      for (const key of keys) {
        expect(
          [
            "ts",
            "event",
            "sessionId",
            "exclaveId",
            "hubSessionId",
            "host",
            "transition",
            "operationId",
            "leaseId",
            "claimedBy",
            "reason",
            "requestExpiresAt",
            "activeMaxExpiresAt",
          ].includes(key),
          `unexpected log key ${key}`,
        ).toBe(true);
      }
    }
    // The reason is whitelisted metadata; no other sentinel-carrying field
    // (input, pixels, coordinates, tickets) exists anywhere in the logs.
    const serialized = JSON.stringify(h.logs);
    expect(serialized).not.toContain("ticket");
    expect(serialized).not.toContain("pixel");
    expect(serialized).not.toContain("坐标");
  });

  test("the error catalog carries the takeover vocabulary", () => {
    expect(BROWSER_ERROR_MESSAGES.takeover_active).toBeTruthy();
    expect(BROWSER_ERROR_MESSAGES.takeover_already_claimed).toBeTruthy();
    expect(BROWSER_ERROR_MESSAGES.takeover_not_active).toBeTruthy();
    // A fresh session is born with the none takeover state.
    const state = freshBrowserTakeoverState();
    expect(state.status).toBe("none");
    expect(state.operationId).toBeNull();
  });
});
