import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import type { AdminEvent } from "@muzzle/protocol/admin";
import { OPERATION_STAMPED_ERROR_CODES } from "@muzzle/protocol/operations";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import {
  approveOperationAtomic,
  extendOperationExpiryAtomic,
  getOperationById,
} from "./repository";
import {
  createOperation,
  expireOperationNow,
  extendOperationExpiry,
  failOperation,
  handleOperationsCancel,
} from "./service";
import type { OperationsServiceDeps } from "./types";
import { WaiterHub } from "./waiter";

/**
 * The HITP Phase 1 PR 3 operations-seam helpers against an in-memory
 * database under a fake clock: the atomic, non-reviving expiry extension
 * (success, boundary, expired row, terminal row, event emission without a
 * waiter wake), the eager single-row expiry (adapter-driven deadlines waking
 * waiters before the 15 s sweeper) and the adapter-driven failure
 * transition (active → failed with the error stamped, decision metadata
 * preserved).
 */

const EXCLAVE_A = "ex_op_a";
const T0 = Date.parse("2026-01-01T00:00:00.000Z");

interface Harness {
  db: Database;
  deps: OperationsServiceDeps;
  hub: WaiterHub;
  events: AdminEvent[];
  advance(ms: number): void;
  setNow(ms: number): void;
}

function makeHarness(): Harness {
  const db = openDatabase(":memory:");
  const config = loadConfig({ dbPath: ":memory:" }, {});
  const hub = new WaiterHub();
  const events: AdminEvent[] = [];
  let now = T0;
  const deps: OperationsServiceDeps = {
    db,
    config,
    hub,
    now: () => now,
    adminEvents: { broadcast: (event) => events.push(event) },
    projectOperation: (row) => ({
      operationId: row.id,
      exclaveId: row.exclave_id,
      kind: row.kind,
      status: row.status,
      requiresApproval: row.requires_approval === 1,
      summary: row.summary,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      expiresAt: row.expires_at,
    }),
  };
  return {
    db,
    deps,
    hub,
    events,
    advance: (ms) => {
      now += ms;
    },
    setNow: (ms) => {
      now = ms;
    },
  };
}

/** Creates one waiting_human browser.takeover operation (the PR 3 shape). */
function createTakeoverOp(h: Harness, waitTtlMs = 300_000) {
  return createOperation(h.deps, {
    exclaveId: EXCLAVE_A,
    sessionId: "hub-sess-1",
    kind: "browser.takeover",
    requiresApproval: false,
    requestPayload: { sessionId: "bs_1", reason: "need help" },
    summary: "Operator takeover requested for browser session bs_1",
    details: { sessionId: "bs_1", reason: "need help" },
    initialStatus: "waiting_human",
    waitTtlMs,
  });
}

describe("extendOperationExpiry (HITP PR 3)", () => {
  test("extends a waiting_human row's expires_at and emits operation.updated without waking waiters", async () => {
    const h = makeHarness();
    const { operation } = createTakeoverOp(h);
    const before = getOperationById(h.db, operation.id);
    expect(before?.status).toBe("waiting_human");

    // A waiter registered on the operation must NOT be woken by an expiry
    // extension (the row is still waiting_human — a wake would cause a
    // pointless immediate re-poll).
    let woken = false;
    void h.hub.wait(operation.id, 60_000).then(() => {
      woken = true;
    });

    const newExpiry = T0 + 900_000;
    const extended = extendOperationExpiry(h.deps, operation.id, newExpiry);
    expect(extended).toBe(true);
    const after = getOperationById(h.db, operation.id);
    expect(after?.status).toBe("waiting_human");
    expect(after?.expires_at).toBe(new Date(newExpiry).toISOString());
    // Exactly one operation.updated event, no operation.created re-emission.
    expect(h.events.map((e) => e.type)).toEqual(["operation.updated"]);
    // The waiter stays registered (not woken) — give the microtask queue a
    // turn, then confirm no wake happened.
    await Promise.resolve();
    expect(woken).toBe(false);
  });

  test("never revives an expired row: the lazy expiry runs first and the extension refuses", () => {
    const h = makeHarness();
    const { operation } = createTakeoverOp(h, 60_000);
    // Move the clock past the row's expires_at.
    h.advance(61_000);
    const extended = extendOperationExpiry(h.deps, operation.id, T0 + 900_000);
    expect(extended).toBe(false);
    const row = getOperationById(h.db, operation.id);
    expect(row?.status).toBe("expired");
    expect(row?.error_code).toBe(OPERATION_STAMPED_ERROR_CODES.expired);
    // The lazy expiry performed on this path woke waiters and broadcast.
    expect(h.events.map((e) => e.type)).toEqual(["operation.updated"]);
  });

  test("never extends a terminal row (cancelled)", () => {
    const h = makeHarness();
    const { operation } = createTakeoverOp(h);
    handleOperationsCancel(h.deps, EXCLAVE_A, operation.id);
    const extended = extendOperationExpiry(h.deps, operation.id, T0 + 900_000);
    expect(extended).toBe(false);
    expect(getOperationById(h.db, operation.id)?.status).toBe("cancelled");
  });

  test("never extends a ready row (only waiting_human is extendable)", () => {
    const h = makeHarness();
    const { operation } = createTakeoverOp(h);
    // Drive the row to ready through the decide seam's repository guard.
    const nowIso = new Date(T0 + 1000).toISOString();
    const changed = approveOperationAtomic(
      h.db,
      operation.id,
      {
        actor: "operator:ann",
        note: null,
        decidedAt: nowIso,
        expiresAt: new Date(T0 + 61_000).toISOString(),
      },
      nowIso,
    );
    expect(changed).toBe(1);
    const extended = extendOperationExpiry(h.deps, operation.id, T0 + 900_000);
    expect(extended).toBe(false);
    expect(getOperationById(h.db, operation.id)?.status).toBe("ready");
  });

  test("unknown id answers false without touching anything", () => {
    const h = makeHarness();
    expect(extendOperationExpiry(h.deps, `op_${"0".repeat(48)}`, T0 + 900_000)).toBe(false);
    expect(h.events).toEqual([]);
  });

  test("the atomic guard refuses the boundary: expires_at exactly at now is not extendable", () => {
    const h = makeHarness();
    const { operation } = createTakeoverOp(h, 60_000);
    const nowIso = new Date(T0 + 60_000).toISOString();
    // expires_at == nowIso → the `expires_at > now` guard is false.
    const changes = extendOperationExpiryAtomic(
      h.db,
      operation.id,
      new Date(T0 + 900_000).toISOString(),
      nowIso,
    );
    expect(changes).toBe(0);
    expect(getOperationById(h.db, operation.id)?.status).toBe("waiting_human");
    // One millisecond earlier, the guard holds.
    const earlier = extendOperationExpiryAtomic(
      h.db,
      operation.id,
      new Date(T0 + 900_000).toISOString(),
      new Date(T0 + 59_999).toISOString(),
    );
    expect(earlier).toBe(1);
  });
});

describe("expireOperationNow (HITP PR 3)", () => {
  test("force-expires an active row and wakes its waiter", async () => {
    const h = makeHarness();
    const { operation } = createTakeoverOp(h, 60_000);
    h.advance(61_000);
    const waiter = h.hub.wait(operation.id, 60_000);
    const transitioned = expireOperationNow(h.deps, operation.id);
    expect(transitioned).toBe(true);
    expect(getOperationById(h.db, operation.id)?.status).toBe("expired");
    expect(h.events.map((e) => e.type)).toEqual(["operation.updated"]);
    // The registered waiter was woken immediately (not after its timeout).
    const reason = await waiter;
    expect(reason).toBe("notified");
  });

  test("force-expires a NOT-yet-due active row (an adapter deadline fired early, e.g. idle timeout)", () => {
    const h = makeHarness();
    const { operation } = createTakeoverOp(h, 300_000);
    // The row's own expires_at is 5 minutes out; the adapter's deadline
    // (e.g. the takeover idle timeout) fired first and still expires the row.
    const transitioned = expireOperationNow(h.deps, operation.id);
    expect(transitioned).toBe(true);
    const row = getOperationById(h.db, operation.id);
    expect(row?.status).toBe("expired");
    expect(row?.error_code).toBe(OPERATION_STAMPED_ERROR_CODES.expired);
    // The row's original expiry is preserved on the terminal row.
    expect(row?.expires_at).toBe(operation.expires_at);
  });

  test("is a no-op on a terminal row and an unknown id", () => {
    const h = makeHarness();
    const { operation } = createTakeoverOp(h);
    handleOperationsCancel(h.deps, EXCLAVE_A, operation.id);
    h.events.length = 0;
    expect(expireOperationNow(h.deps, operation.id)).toBe(false);
    expect(expireOperationNow(h.deps, `op_${"0".repeat(48)}`)).toBe(false);
    expect(h.events).toEqual([]);
  });
});

describe("failOperation (HITP PR 3)", () => {
  test("transitions an active row to failed with the error stamped and wakes waiters", async () => {
    const h = makeHarness();
    const { operation } = createTakeoverOp(h);
    const waiter = h.hub.wait(operation.id, 60_000);
    const failed = failOperation(
      h.deps,
      operation.id,
      OPERATION_STAMPED_ERROR_CODES.failed,
      "Navigator became unavailable; the takeover failed.",
    );
    expect(failed).toBe(true);
    const row = getOperationById(h.db, operation.id);
    expect(row?.status).toBe("failed");
    expect(row?.error_code).toBe(OPERATION_STAMPED_ERROR_CODES.failed);
    expect(row?.error_message).toBe("Navigator became unavailable; the takeover failed.");
    // The row's expiry and (empty) decision metadata are preserved.
    expect(row?.expires_at).toBe(operation.expires_at);
    expect(row?.decision_actor).toBeNull();
    expect(h.events.map((e) => e.type)).toEqual(["operation.updated"]);
    expect(await waiter).toBe("notified");
  });

  test("never overwrites a terminal row", () => {
    const h = makeHarness();
    const { operation } = createTakeoverOp(h);
    handleOperationsCancel(h.deps, EXCLAVE_A, operation.id);
    h.events.length = 0;
    const failed = failOperation(h.deps, operation.id, "operation_failed", "late failure");
    expect(failed).toBe(false);
    expect(getOperationById(h.db, operation.id)?.status).toBe("cancelled");
    expect(h.events).toEqual([]);
  });
});
