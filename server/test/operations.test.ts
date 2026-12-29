import { afterAll, describe, expect, test } from "bun:test";
import { OPERATIONS_CAPABILITY } from "@muzzle/protocol/operations";
import { MESSAGE_TYPE } from "@muzzle/wire";
import { createOperation, revokeExclaveOperations } from "../src/features/operations";
import { transitionOperationStatus } from "../src/features/operations/repository";
import {
  closeTrackedConnections,
  connectExclave,
  type ErrFrame,
  isMessage,
  type OkFrame,
  opResponse,
  sendOp,
  trackConnection,
  useTestServer,
} from "./helpers";

/**
 * The operations plane over the REAL exclave mTLS TCP wire: capability
 * advertisement in the welcome, the four wire ops end to end, anti-IDOR
 * across two live exclaves, the bounded wait, the revocation cascade waking
 * a connected waiter, and the ops_log redaction proof end to end.
 */

const ctx = useTestServer();

afterAll(async () => {
  await closeTrackedConnections();
});

/** Creates one waiting_human operation directly in the app's operations deps. */
function createWireOperation(exclaveId: string, command = "cat", kind = "sudo.exec") {
  return createOperation(ctx.instance.operations, {
    exclaveId,
    sessionId: null,
    kind: kind as "sudo.exec",
    requiresApproval: true,
    requestPayload: { command, cwd: "/root" },
    summary: `Run ${command} as root`,
    details: { command },
  });
}

describe("operations wire plane", () => {
  test("the welcome advertises the operations methods and the operations.v1 token", async () => {
    const { connection, welcome } = await connectExclave(ctx);
    trackConnection(connection);
    for (const method of [
      "operations.get",
      "operations.wait",
      "operations.claim",
      "operations.cancel",
    ]) {
      expect(welcome.capabilities).toContain(method);
    }
    expect(welcome.capabilities).toContain(OPERATIONS_CAPABILITY);
    connection.close();
    await connection.closed;
  });

  test("operations.get answers the structured snapshot over the wire", async () => {
    const { connection, exclaveId } = await connectExclave(ctx);
    trackConnection(connection);
    const { operation } = createWireOperation(exclaveId);

    sendOp(connection, 1, "operations.get", { operationId: operation.id });
    const ok = await opResponse<OkFrame>(connection, 1);
    expect(ok.type).toBe(MESSAGE_TYPE.RESULT);
    expect(ok.result.operationId).toBe(operation.id);
    expect(ok.result.status).toBe("waiting_human");
    expect(ok.result.kind).toBe("sudo.exec");
    expect(ok.result.requiresApproval).toBe(true);

    connection.close();
    await connection.closed;
  });

  test("anti-IDOR over the wire: a second exclave cannot read, wait, claim or cancel the first's operation", async () => {
    const first = await connectExclave(ctx);
    const second = await connectExclave(ctx);
    trackConnection(first.connection);
    trackConnection(second.connection);
    const { operation } = createWireOperation(first.exclaveId);

    for (const [opId, method, params] of [
      [1, "operations.get", { operationId: operation.id }],
      [2, "operations.wait", { operationId: operation.id, waitMs: 1000 }],
      [3, "operations.claim", { operationId: operation.id }],
      [4, "operations.cancel", { operationId: operation.id }],
    ] as const) {
      sendOp(second.connection, opId, method, params);
      const err = await opResponse<ErrFrame>(second.connection, opId);
      expect(err.type).toBe(MESSAGE_TYPE.ERROR);
      expect(err.code).toBe("not_found");
    }
    // The owner still sees its operation untouched.
    sendOp(first.connection, 5, "operations.get", { operationId: operation.id });
    const ok = await opResponse<OkFrame>(first.connection, 5);
    expect(ok.result.status).toBe("waiting_human");

    first.connection.close();
    second.connection.close();
    await first.connection.closed;
    await second.connection.closed;
  });

  test("operations.wait returns the bounded structured snapshot on timeout (not an error)", async () => {
    const { connection, exclaveId } = await connectExclave(ctx);
    trackConnection(connection);
    const { operation } = createWireOperation(exclaveId);

    const started = Date.now();
    sendOp(connection, 1, "operations.wait", { operationId: operation.id, waitMs: 1000 });
    const ok = await opResponse<OkFrame>(connection, 1, 10_000);
    expect(ok.type).toBe(MESSAGE_TYPE.RESULT);
    expect(ok.result.status).toBe("waiting_human");
    expect(ok.result.operationId).toBe(operation.id);
    // The slice was honored (>= ~1 s) and answered as a result, not op_timeout.
    expect(Date.now() - started).toBeGreaterThanOrEqual(900);

    connection.close();
    await connection.closed;
  });

  test("operations.cancel cancels the caller's own operation over the wire", async () => {
    const { connection, exclaveId } = await connectExclave(ctx);
    trackConnection(connection);
    const { operation } = createWireOperation(exclaveId);

    sendOp(connection, 1, "operations.cancel", { operationId: operation.id });
    const ok = await opResponse<OkFrame>(connection, 1);
    expect(ok.result.status).toBe("cancelled");

    // A repeat cancel answers the deterministic terminal error.
    sendOp(connection, 2, "operations.cancel", { operationId: operation.id });
    const err = await opResponse<ErrFrame>(connection, 2);
    expect(err.code).toBe("operation_already_terminal");
    expect(err.details?.status).toBe("cancelled");

    connection.close();
    await connection.closed;
  });

  test("operations.claim on a ready operation without a materializer fails closed", async () => {
    const { connection, exclaveId } = await connectExclave(ctx);
    trackConnection(connection);
    // secret.browser has no registered materializer until PR 3 — the fail-closed
    // premise (sudo.exec/secret.plain/secret.inject all have one since PR 2).
    const { operation } = createWireOperation(exclaveId, "cat", "secret.browser");
    const nowIso = new Date().toISOString();
    transitionOperationStatus(
      ctx.instance.db,
      operation.id,
      ["waiting_human"],
      "ready",
      {
        decisionActor: "admin:test",
        decidedAt: nowIso,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      },
      nowIso,
    );

    sendOp(connection, 1, "operations.claim", { operationId: operation.id });
    const err = await opResponse<ErrFrame>(connection, 1);
    expect(err.code).toBe("operation_unsupported");
    expect(err.details?.reason).toBe("no_materializer");
    // Fail closed WITHOUT consuming: the row is still ready.
    const row = ctx.instance.db
      .query("SELECT status FROM operations WHERE id = ?")
      .get(operation.id) as { status: string };
    expect(row.status).toBe("ready");

    connection.close();
    await connection.closed;
  });

  test("revoking the exclave cancels its active operations and wakes a connected waiter", async () => {
    const { connection, exclaveId } = await connectExclave(ctx);
    trackConnection(connection);
    const { operation } = createWireOperation(exclaveId);

    // A connected operations.wait long-poll...
    sendOp(connection, 1, "operations.wait", { operationId: operation.id, waitMs: 25_000 });
    await Bun.sleep(100);
    // ...is woken immediately by the revocation cascade (not after 25 s).
    const started = Date.now();
    revokeExclaveOperations(ctx.instance.operations, exclaveId);
    const ok = await opResponse<OkFrame>(connection, 1, 10_000);
    expect(Date.now() - started).toBeLessThan(5_000);
    expect(ok.result.status).toBe("revoked");

    connection.close();
    await connection.closed;
  });

  test("hard-deleting the exclave revokes its active operations", async () => {
    const { connection, exclaveId } = await connectExclave(ctx);
    trackConnection(connection);
    const { operation } = createWireOperation(exclaveId);
    const { operation: other } = createWireOperation(exclaveId, "ls");

    // The delete route evicts the live socket FIRST (the connection cannot
    // re-admit during the delete), so a connected waiter observes the socket
    // close rather than the wake — the observable contract is the row state:
    // the cascade revokes the deleted exclave's active operations (the rows
    // carry no FK and outlive the exclave, like ops_log).
    const deleted = await ctx.api(`/api/exclaves/${exclaveId}`, { method: "DELETE" });
    expect(deleted.status).toBe(204);

    const rows = ctx.instance.db
      .query("SELECT id, status FROM operations WHERE exclave_id = ? ORDER BY id")
      .all(exclaveId) as { id: string; status: string }[];
    expect(rows).toHaveLength(2);
    for (const row of rows) {
      expect(row.status).toBe("revoked");
    }
    expect(rows.map((row) => row.id).sort()).toEqual([operation.id, other.id].sort());

    connection.close();
    await connection.closed;
  });

  test("ops_log rows for operations.* carry metadata only — never params, results or secrets", async () => {
    const { connection, exclaveId } = await connectExclave(ctx);
    trackConnection(connection);
    const { operation } = createWireOperation(exclaveId, "top-secret-command");

    sendOp(connection, 1, "operations.get", { operationId: operation.id });
    await opResponse<OkFrame>(connection, 1);
    sendOp(connection, 2, "operations.cancel", { operationId: operation.id });
    await opResponse<OkFrame>(connection, 2);

    const rows = ctx.instance.db
      .query(
        "SELECT method, params FROM ops_log WHERE exclave_id = ? AND method LIKE 'operations.%'",
      )
      .all(exclaveId) as { method: string; params: string }[];
    expect(rows.length).toBeGreaterThanOrEqual(2);
    for (const row of rows) {
      const params = JSON.parse(row.params) as Record<string, unknown>;
      // Metadata only: operationId/kind/status/decisionActor.
      expect(Object.keys(params).sort()).toEqual(
        Object.keys(params)
          .filter((key) => ["operationId", "kind", "status", "decisionActor"].includes(key))
          .sort(),
      );
      expect(params.operationId).toBe(operation.id);
      expect(JSON.stringify(params)).not.toContain("top-secret-command");
    }

    connection.close();
    await connection.closed;
  });

  test("malformed operation ids answer bad_request over the wire", async () => {
    const { connection } = await connectExclave(ctx);
    trackConnection(connection);
    sendOp(connection, 1, "operations.get", { operationId: "not-an-op-id" });
    const err = await opResponse<ErrFrame>(connection, 1);
    expect(err.code).toBe("bad_request");
    expect(err.details?.reason).toBe("operationId");

    connection.close();
    await connection.closed;
  });

  test("an unknown operation id answers not_found over the wire", async () => {
    const { connection } = await connectExclave(ctx);
    trackConnection(connection);
    sendOp(connection, 1, "operations.get", { operationId: `op_${"e".repeat(48)}` });
    const err = await opResponse<ErrFrame>(connection, 1);
    expect(err.code).toBe("not_found");

    connection.close();
    await connection.closed;
  });
});
