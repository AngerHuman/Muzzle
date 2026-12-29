import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { OPERATIONS_CAPABILITY, OPERATIONS_METHODS } from "@muzzle/protocol/operations";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import type { OpAuditContext, OpsPeer } from "../../core/ops";
import { createOperationsOpsHandler } from "./ops";
import { createOperation } from "./service";
import { OperationMaterializerRegistry, type OperationsServiceDeps } from "./types";
import { WaiterHub } from "./waiter";

/**
 * The operations ops handler against an in-memory database: the frame
 * contract (ok/err shapes, domain error mapping, unknown_op), the wait
 * deadline bounding (the structured snapshot beats the Hub's op_timeout),
 * the descriptor (methods + the operations.v1 capability token + audit
 * policies), and the audit redaction proof — ops_log rows carry only
 * operationId/kind/status/decisionActor metadata, never raw params, results
 * or secrets.
 */

const EXCLAVE_ID = "ex_ops_handler";
const VALID_ID = `op_${"0123456789abcdef".repeat(3)}`;

/** A peer that records every frame the handler sends. */
interface FakePeer extends OpsPeer {
  frames: Array<Record<string, unknown>>;
}

function makePeer(exclaveId = EXCLAVE_ID): FakePeer {
  const frames: Array<Record<string, unknown>> = [];
  return {
    frames,
    identity: { exclaveId },
    sessionId: "sess-1",
    send(payload) {
      frames.push(payload as Record<string, unknown>);
      return true;
    },
  };
}

interface Harness {
  db: Database;
  deps: OperationsServiceDeps;
  handler: ReturnType<typeof createOperationsOpsHandler>;
}

function makeHarness(): Harness {
  const db = openDatabase(":memory:");
  const config = loadConfig({ dbPath: ":memory:" }, {});
  const deps: OperationsServiceDeps = {
    db,
    config,
    hub: new WaiterHub(),
    materializers: new OperationMaterializerRegistry(),
  };
  return { db, deps, handler: createOperationsOpsHandler(deps) };
}

function createWaiting(h: Harness, exclaveId = EXCLAVE_ID) {
  return createOperation(h.deps, {
    exclaveId,
    sessionId: "sess-1",
    kind: "sudo.exec",
    requiresApproval: true,
    requestPayload: { command: "cat", cwd: "/root" },
    summary: "Run cat as root",
    details: { command: "cat" },
  });
}

/** The last frame the peer recorded. */
function lastFrame(peer: FakePeer): Record<string, unknown> {
  const frame = peer.frames[peer.frames.length - 1];
  if (frame === undefined) throw new Error("no frame recorded");
  return frame;
}

describe("operations ops handler", () => {
  test("the descriptor advertises the four methods plus the operations.v1 token", () => {
    const h = makeHarness();
    const descriptor = h.handler.describe();
    for (const method of OPERATIONS_METHODS) {
      expect(descriptor.capabilities).toContain(method);
    }
    expect(descriptor.capabilities).toContain(OPERATIONS_CAPABILITY);
    expect(descriptor.capabilities).toHaveLength(OPERATIONS_METHODS.length + 1);
    for (const method of OPERATIONS_METHODS) {
      expect(descriptor.auditPolicies?.[method]).toBeDefined();
    }
  });

  test("operations.get answers an ok frame with the structured snapshot", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    const peer = makePeer();
    await h.handler.handle(peer, {
      opId: 1,
      method: "operations.get",
      params: { operationId: operation.id },
    });
    const frame = lastFrame(peer);
    expect(frame.type).toBe("ok");
    const result = frame.result as Record<string, unknown>;
    expect(result.operationId).toBe(operation.id);
    expect(result.status).toBe("waiting_human");
    expect(result.kind).toBe("sudo.exec");
  });

  test("malformed params answer bad_request; unknown methods answer unknown_op", async () => {
    const h = makeHarness();
    const peer = makePeer();
    await h.handler.handle(peer, {
      opId: 1,
      method: "operations.get",
      params: { operationId: "not-an-op-id" },
    });
    expect(lastFrame(peer)).toMatchObject({ type: "err", code: "bad_request" });

    await h.handler.handle(peer, { opId: 2, method: "operations.v1", params: {} });
    // The capability token is not a method: fail-closed unknown_op.
    expect(lastFrame(peer)).toMatchObject({ type: "err", code: "unknown_op" });

    await h.handler.handle(peer, { opId: 3, method: "operations.nope", params: {} });
    expect(lastFrame(peer)).toMatchObject({ type: "err", code: "unknown_op" });
  });

  test("a domain error maps to its err frame with code, message and details", async () => {
    const h = makeHarness();
    const peer = makePeer();
    await h.handler.handle(peer, {
      opId: 1,
      method: "operations.get",
      params: { operationId: VALID_ID },
    });
    expect(lastFrame(peer)).toMatchObject({
      type: "err",
      code: "not_found",
      details: { reason: "operation", operationId: VALID_ID },
    });
  });

  test("anti-IDOR over the wire: a foreign exclave's id answers not_found", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    const foreign = makePeer("ex_someone_else");
    await h.handler.handle(foreign, {
      opId: 1,
      method: "operations.get",
      params: { operationId: operation.id },
    });
    expect(lastFrame(foreign)).toMatchObject({ type: "err", code: "not_found" });
  });

  test("operations.wait bounds the slice by the Hub deadline with a safety margin", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    const peer = makePeer();
    const started = Date.now();
    await h.handler.handle(peer, {
      opId: 1,
      method: "operations.wait",
      params: { operationId: operation.id, waitMs: 60_000 },
      // The ports stamp the effective Hub deadline on the payload; a 300 ms
      // deadline must answer the structured snapshot in ~50 ms (margin 250),
      // long before the Hub's op_timeout would fire.
      deadlineMs: 300,
    });
    expect(Date.now() - started).toBeLessThan(300);
    const frame = lastFrame(peer);
    expect(frame.type).toBe("ok");
    expect((frame.result as Record<string, unknown>).status).toBe("waiting_human");
  });

  test("operations.claim without a registered materializer fails closed operation_unsupported", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    // Move the row to ready through the repository guard (the PR 2 decide seam).
    const { transitionOperationStatus } = await import("./repository");
    const nowIso = new Date().toISOString();
    transitionOperationStatus(
      h.db,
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
    const peer = makePeer();
    await h.handler.handle(peer, {
      opId: 1,
      method: "operations.claim",
      params: { operationId: operation.id },
    });
    expect(lastFrame(peer)).toMatchObject({
      type: "err",
      code: "operation_unsupported",
      details: { reason: "no_materializer", kind: "sudo.exec" },
    });
  });

  test("operations.cancel answers the cancelled snapshot", async () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    const peer = makePeer();
    await h.handler.handle(peer, {
      opId: 1,
      method: "operations.cancel",
      params: { operationId: operation.id },
    });
    const frame = lastFrame(peer);
    expect(frame.type).toBe("ok");
    expect((frame.result as Record<string, unknown>).status).toBe("cancelled");
  });
});

describe("operations audit policy (redaction proof)", () => {
  /** Invokes the registered audit policy the way the hub's recorder does. */
  function runPolicy(h: Harness, method: string, ctx: OpAuditContext) {
    const policy = h.handler.describe().auditPolicies?.[method];
    if (policy === undefined) throw new Error(`no audit policy for ${method}`);
    return policy.onOp(ctx, () => {});
  }

  function auditContext(params: unknown, overrides: Partial<OpAuditContext> = {}): OpAuditContext {
    return {
      exclaveId: EXCLAVE_ID,
      sessionId: "sess-1",
      method: "operations.get",
      opId: 7,
      params,
      outcome: { status: "ok", errorCode: null },
      startedAt: performance.now(),
      ...overrides,
    };
  }

  test("the audit row carries only operationId/kind/status/decisionActor metadata", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    const rows = runPolicy(
      h,
      "operations.get",
      auditContext(
        // Raw params as the wire carried them — plus junk a redaction bug
        // would leak verbatim into ops_log.
        {
          operationId: operation.id,
          waitMs: 5000,
          secret: "top-secret-value",
          grant: "signed-grant-blob",
          nested: { password: "hunter2" },
        },
        { method: "operations.wait" },
      ),
    );
    expect(rows).toHaveLength(1);
    const params = rows[0]?.params as Record<string, unknown>;
    expect(params.operationId).toBe(operation.id);
    expect(params.kind).toBe("sudo.exec");
    expect(params.status).toBe("waiting_human");
    // Redaction: none of the raw keys or values survive into the audit row.
    expect(params).not.toHaveProperty("waitMs");
    expect(params).not.toHaveProperty("secret");
    expect(params).not.toHaveProperty("grant");
    expect(params).not.toHaveProperty("nested");
    expect(JSON.stringify(params)).not.toContain("top-secret-value");
    expect(JSON.stringify(params)).not.toContain("signed-grant-blob");
    expect(JSON.stringify(params)).not.toContain("hunter2");
  });

  test("a foreign or unknown id logs the bare operationId and nothing else (anti-IDOR)", () => {
    const h = makeHarness();
    const { operation } = createWaiting(h);
    const rows = runPolicy(
      h,
      "operations.get",
      auditContext({ operationId: operation.id }, { exclaveId: "ex_someone_else" }),
    );
    const params = rows[0]?.params as Record<string, unknown>;
    expect(params).toEqual({ operationId: operation.id });
  });

  test("malformed params log an empty metadata object, never the raw input", () => {
    const h = makeHarness();
    const rows = runPolicy(
      h,
      "operations.claim",
      auditContext({ operationId: "not-an-id", secret: "x" }, { method: "operations.claim" }),
    );
    expect(rows[0]?.params).toEqual({});
  });
});
