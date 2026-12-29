import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import type { AdminEvent, AdminOperationProjection } from "@muzzle/protocol/admin";
import { OPERATION_LIMITS } from "@muzzle/protocol/operations";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { getOperationById, getOperationForExclave } from "./repository";
import {
  createOperation,
  decideOperation,
  emitOperationCreated,
  expireDueOperations,
  handleOperationsCancel,
  handleOperationsGet,
  revokeExclaveOperations,
} from "./service";
import { type OperationRow, OperationsError, type OperationsServiceDeps } from "./types";
import { WaiterHub } from "./waiter";

/**
 * 0.10.0 PR 2 service-level tests: the atomic human decision (decideOperation
 * — approve resets expires_at to the claim TTL in the same guarded statement,
 * deny, the 409 conflict matrix), the born-terminal "consumed" creation seam
 * (sync always sudo) with its afterInsert hook, and the admin event plane
 * (operation.updated on decide/cancel/sweep/revoke; operation.created is the
 * adapter's call via emitOperationCreated).
 */

const EXCLAVE_A = "ex_dec_a";
const T0 = Date.parse("2026-01-01T00:00:00.000Z");

interface Harness {
  db: Database;
  deps: OperationsServiceDeps;
  hub: WaiterHub;
  events: AdminEvent[];
  advance(ms: number): void;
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
    adminEvents: {
      broadcast: (event) => {
        events.push(event);
      },
    },
    projectOperation: (row: OperationRow): AdminOperationProjection => ({
      operationId: row.id,
      exclaveId: row.exclave_id,
      kind: row.kind,
      status: row.status,
      requiresApproval: row.requires_approval === 1,
      summary: row.summary,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      expiresAt: row.expires_at,
      ...(row.decision_actor !== null ? { decisionActor: row.decision_actor } : {}),
      ...(row.decision_note !== null ? { decisionNote: row.decision_note } : {}),
      ...(row.error_code !== null ? { errorCode: row.error_code } : {}),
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
  };
}

function createWaiting(h: Harness, idempotencyKey: string | null = null) {
  return createOperation(h.deps, {
    exclaveId: EXCLAVE_A,
    sessionId: null,
    kind: "sudo.exec",
    requiresApproval: true,
    idempotencyKey,
    requestPayload: { command: "ls" },
    summary: "sudo ls",
    details: {},
  });
}

describe("decideOperation (0.10.0 PR 2 atomic human decision)", () => {
  test("approve moves waiting_human to ready and resets expires_at to the claim TTL", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    const before = Date.parse(operation.expires_at ?? "");

    // Approve near the END of the 5-minute wait window (final review C5):
    // without the reset the operation would expire before the client claims.
    h.advance(OPERATION_LIMITS.defaultWaitTtlMs - 1_000);
    const decided = decideOperation(h.deps, {
      operationId: operation.id,
      decision: "approve",
      actor: "admin-1",
      note: "looks fine",
    });

    expect(decided.status).toBe("ready");
    expect(decided.decision_actor).toBe("admin-1");
    expect(decided.decision_note).toBe("looks fine");
    expect(decided.decided_at).not.toBeNull();
    // The claim TTL is measured from the DECISION, not the original request.
    const decisionTime = T0 + OPERATION_LIMITS.defaultWaitTtlMs - 1_000;
    const expectedExpiry = decisionTime + OPERATION_LIMITS.claimTtlMs;
    expect(Date.parse(decided.expires_at ?? "")).toBe(expectedExpiry);
    // ...which is later than the original wait-window expiry.
    expect(Date.parse(decided.expires_at ?? "")).toBeGreaterThan(before);

    // The waiter hub was notified and exactly one operation.updated event fired.
    const updates = h.events.filter((event) => event.type === "operation.updated") as Array<{
      type: string;
      operation: AdminOperationProjection;
    }>;
    expect(updates).toHaveLength(1);
    expect(updates[0]?.operation.operationId).toBe(operation.id);
    expect(updates[0]?.operation.status).toBe("ready");
    expect(updates[0]?.operation.decisionActor).toBe("admin-1");
  });

  test("deny moves waiting_human to denied with the decision metadata", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);

    const decided = decideOperation(h.deps, {
      operationId: operation.id,
      decision: "deny",
      actor: "admin-1",
      note: "not allowed",
    });
    expect(decided.status).toBe("denied");
    expect(decided.decision_actor).toBe("admin-1");
    expect(decided.decision_note).toBe("not allowed");
  });

  test("a second decide answers operation_conflict with the current status", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    decideOperation(h.deps, { operationId: operation.id, decision: "approve", actor: "admin-1" });

    try {
      decideOperation(h.deps, { operationId: operation.id, decision: "deny", actor: "admin-2" });
      expect.unreachable("second decide must conflict");
    } catch (error) {
      expect(error).toBeInstanceOf(OperationsError);
      const opError = error as OperationsError;
      expect(opError.code).toBe("operation_conflict");
      expect(opError.details?.status).toBe("ready");
    }
  });

  test("approve after expiry conflicts with the honest expired status", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    // Past the 5-minute default wait TTL.
    h.advance(OPERATION_LIMITS.defaultWaitTtlMs + 1_000);

    try {
      decideOperation(h.deps, { operationId: operation.id, decision: "approve", actor: "admin-1" });
      expect.unreachable("approve after expiry must conflict");
    } catch (error) {
      const opError = error as OperationsError;
      expect(opError.code).toBe("operation_conflict");
      expect(opError.details?.status).toBe("expired");
    }
    // The row itself transitioned to expired (lazy expiry), never resurrected.
    const row = getOperationById(h.db, operation.id);
    expect(row?.status).toBe("expired");
  });

  test("approve racing the sweeper never resurrects the row", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    h.advance(OPERATION_LIMITS.defaultWaitTtlMs + 1_000);
    // The sweeper wins the race first.
    expireDueOperations(h.deps);

    try {
      decideOperation(h.deps, { operationId: operation.id, decision: "approve", actor: "admin-1" });
      expect.unreachable("approve after sweep must conflict");
    } catch (error) {
      expect((error as OperationsError).code).toBe("operation_conflict");
    }
    expect(getOperationById(h.db, operation.id)?.status).toBe("expired");
  });

  test("unknown operation id answers not_found", () => {
    const h = makeHarness();
    try {
      decideOperation(h.deps, {
        operationId: "op_000000000000000000000000000000000000000000000000",
        decision: "approve",
        actor: "admin-1",
      });
      expect.unreachable("unknown id must be not_found");
    } catch (error) {
      expect((error as OperationsError).code).toBe("not_found");
    }
  });
});

describe("createOperation consumed seam (0.10.0 PR 2 sync always sudo)", () => {
  test("a consumed insert is born terminal with decision metadata and consumed_at", () => {
    const h = makeHarness();
    const { operation, created } = createOperation(h.deps, {
      exclaveId: EXCLAVE_A,
      sessionId: null,
      kind: "sudo.exec",
      requiresApproval: false,
      idempotencyKey: "sync-key-1",
      requestPayload: { command: "ls" },
      summary: "sudo ls",
      details: {},
      initialStatus: "consumed",
      decisionActor: "policy:always",
    });
    expect(created).toBe(true);
    expect(operation.status).toBe("consumed");
    expect(operation.decision_actor).toBe("policy:always");
    expect(operation.consumed_at).not.toBeNull();
    expect(operation.requires_approval).toBe(0);
  });

  test("the afterInsert hook runs inside the creation transaction (rollback on throw)", () => {
    const h = makeHarness();
    h.db.exec(
      "CREATE TABLE hook_probe (operation_id TEXT PRIMARY KEY REFERENCES operations(id) ON DELETE CASCADE)",
    );
    const { operation } = createOperation(h.deps, {
      exclaveId: EXCLAVE_A,
      sessionId: null,
      kind: "sudo.exec",
      requiresApproval: false,
      requestPayload: { command: "ls" },
      summary: "sudo ls",
      details: {},
      initialStatus: "consumed",
      afterInsert: (row) => {
        h.db.query("INSERT INTO hook_probe (operation_id) VALUES (?)").run(row.id);
      },
    });
    const probe = h.db.query("SELECT operation_id FROM hook_probe").get() as {
      operation_id: string;
    } | null;
    expect(probe?.operation_id).toBe(operation.id);

    // A throwing hook rolls the whole creation back.
    try {
      createOperation(h.deps, {
        exclaveId: EXCLAVE_A,
        sessionId: null,
        kind: "sudo.exec",
        requiresApproval: false,
        requestPayload: { command: "whoami" },
        summary: "sudo whoami",
        details: {},
        initialStatus: "consumed",
        afterInsert: () => {
          throw new Error("projection write failed");
        },
      });
      expect.unreachable("throwing hook must roll back");
    } catch {
      // expected
    }
    const count = h.db.query("SELECT COUNT(*) AS count FROM operations").get() as { count: number };
    expect(count.count).toBe(1);
  });

  test("a consumed insert does not hold an active-quota slot", () => {
    const h = makeHarness();
    // Fill the per-exclave active quota with waiting operations.
    for (let index = 0; index < OPERATION_LIMITS.maxActivePerExclave; index += 1) {
      createWaiting(h, `wait-${index}`);
    }
    // A born-terminal insert still succeeds (it never holds a slot).
    const { operation } = createOperation(h.deps, {
      exclaveId: EXCLAVE_A,
      sessionId: null,
      kind: "sudo.exec",
      requiresApproval: false,
      requestPayload: { command: "ls" },
      summary: "sudo ls",
      details: {},
      initialStatus: "consumed",
    });
    expect(operation.status).toBe("consumed");
    // ...while one more ACTIVE operation is rate-limited.
    try {
      createWaiting(h, "wait-overflow");
      expect.unreachable("active quota must still gate active inserts");
    } catch (error) {
      expect((error as OperationsError).code).toBe("rate_limited");
    }
  });

  test("same-key replay after consumed answers operation_already_consumed (never re-mints)", () => {
    {
      const h = makeHarness();
      const input = {
        exclaveId: EXCLAVE_A,
        sessionId: null,
        kind: "sudo.exec" as const,
        requiresApproval: false,
        idempotencyKey: "sync-key-replay",
        requestPayload: { command: "ls" },
        summary: "sudo ls",
        details: {},
        initialStatus: "consumed" as const,
        decisionActor: "policy:always",
      };
      createOperation(h.deps, input);
      try {
        createOperation(h.deps, input);
        expect.unreachable("replay after consumed must not re-create");
      } catch (error) {
        const opError = error as OperationsError;
        expect(opError.code).toBe("operation_already_consumed");
        expect(opError.details?.operationId).toBeDefined();
      }
      const count = h.db.query("SELECT COUNT(*) AS count FROM operations").get() as {
        count: number;
      };
      expect(count.count).toBe(1);
    }
  });
});

describe("admin event plane (0.10.0 PR 2)", () => {
  test("createOperation emits nothing; the adapter emits operation.created via the helper", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    expect(h.events).toHaveLength(0);

    emitOperationCreated(h.deps, operation);
    expect(h.events).toHaveLength(1);
    const event = h.events[0] as { type: string; operation: AdminOperationProjection };
    expect(event.type).toBe("operation.created");
    expect(event.operation.operationId).toBe(operation.id);
    expect(event.operation.requiresApproval).toBe(true);
  });

  test("cancel, sweeper and revoke cascade emit operation.updated per transitioned row", () => {
    const h = makeHarness();
    const first = createWaiting(h, "evt-1");
    const second = createWaiting(h, "evt-2");
    const third = createWaiting(h, "evt-3");

    handleOperationsCancel(h.deps, EXCLAVE_A, first.operation.id);
    h.advance(OPERATION_LIMITS.defaultWaitTtlMs + 1_000);
    expireDueOperations(h.deps);
    revokeExclaveOperations(h.deps, EXCLAVE_A);

    const updates = h.events.filter((event) => event.type === "operation.updated");
    const ids = new Set(
      updates.map(
        (event) => (event as { operation: AdminOperationProjection }).operation.operationId,
      ),
    );
    expect(ids.has(first.operation.id)).toBe(true);
    expect(ids.has(second.operation.id)).toBe(true);
    expect(ids.has(third.operation.id)).toBe(true);

    // The cancelled row keeps its terminal state; the swept rows are expired.
    expect(getOperationForExclave(h.db, EXCLAVE_A, first.operation.id)?.status).toBe("cancelled");
    expect(getOperationForExclave(h.db, EXCLAVE_A, second.operation.id)?.status).toBe("expired");
  });

  test("a deps bag without the event plane emits nothing (PR 1 headless uses)", () => {
    const db = openDatabase(":memory:");
    const config = loadConfig({ dbPath: ":memory:" }, {});
    const deps: OperationsServiceDeps = { db, config, hub: new WaiterHub(), now: () => T0 };
    const { operation } = createOperation(deps, {
      exclaveId: EXCLAVE_A,
      sessionId: null,
      kind: "sudo.exec",
      requiresApproval: true,
      requestPayload: { command: "ls" },
      summary: "sudo ls",
      details: {},
    });
    // No throw, no sink: decide works silently.
    const decided = decideOperation(deps, {
      operationId: operation.id,
      decision: "approve",
      actor: "admin-1",
    });
    expect(decided.status).toBe("ready");
    db.close();
  });

  test("a lazy expiry on a read path emits operation.updated and wakes the waiter once (review S1)", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    // A connected operations.wait is parked on the hub.
    const wake = h.hub.wait(operation.id, 60_000);

    // Past the wait TTL: the next scoped read performs the lazy expiry.
    h.advance(OPERATION_LIMITS.defaultWaitTtlMs + 1_000);
    const snapshot = handleOperationsGet(h.deps, EXCLAVE_A, operation.id);
    expect(snapshot.status).toBe("expired");

    // The transition woke the waiter immediately (not the 15 s sweeper)...
    expect(await wake).toBe("notified");
    // ...and broadcast exactly one bounded operation.updated event.
    const updates = h.events.filter((event) => event.type === "operation.updated") as Array<{
      type: string;
      operation: AdminOperationProjection;
    }>;
    expect(updates).toHaveLength(1);
    expect(updates[0]?.operation.operationId).toBe(operation.id);
    expect(updates[0]?.operation.status).toBe("expired");

    // A second read sees the already-terminal row: no second transition, no
    // second event, no second wake.
    handleOperationsGet(h.deps, EXCLAVE_A, operation.id);
    expect(h.events.filter((event) => event.type === "operation.updated")).toHaveLength(1);
  });

  test("a lazy expiry inside decideOperation emits operation.updated once, never twice (review S1)", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    h.advance(OPERATION_LIMITS.defaultWaitTtlMs + 1_000);

    // The first decide performs the lazy expiry, broadcasts it, then answers
    // the conflict with the honest terminal status.
    try {
      decideOperation(h.deps, { operationId: operation.id, decision: "approve", actor: "admin-1" });
      expect.unreachable("approve after expiry must conflict");
    } catch (error) {
      expect((error as OperationsError).code).toBe("operation_conflict");
      expect((error as OperationsError).details?.status).toBe("expired");
    }
    const updates = h.events.filter((event) => event.type === "operation.updated") as Array<{
      type: string;
      operation: AdminOperationProjection;
    }>;
    expect(updates).toHaveLength(1);
    expect(updates[0]?.operation.status).toBe("expired");

    // A repeated decide re-reads the terminal row: the guarded UPDATE is a
    // no-op, so nothing is emitted twice.
    try {
      decideOperation(h.deps, { operationId: operation.id, decision: "deny", actor: "admin-1" });
      expect.unreachable("decide on a terminal row must conflict");
    } catch (error) {
      expect((error as OperationsError).code).toBe("operation_conflict");
    }
    expect(h.events.filter((event) => event.type === "operation.updated")).toHaveLength(1);
  });

  test("createOperation persists policyMeta to operations.policy_meta_json (review S2)", () => {
    const h = makeHarness();
    const policyMeta = { evaluator: "static", matched: "sudo.exec", version: 1 };
    const { operation } = createOperation(h.deps, {
      exclaveId: EXCLAVE_A,
      sessionId: null,
      kind: "sudo.exec",
      requiresApproval: true,
      policyMeta,
      requestPayload: { command: "ls" },
      summary: "sudo ls",
      details: {},
    });

    const row = getOperationById(h.db, operation.id);
    expect(row?.policy_meta_json).toBe(JSON.stringify(policyMeta));

    // The static allow/require paths store NULL, not a synthesized object.
    const plain = createWaiting(h, "no-meta");
    expect(getOperationById(h.db, plain.operation.id)?.policy_meta_json).toBeNull();
  });
});
