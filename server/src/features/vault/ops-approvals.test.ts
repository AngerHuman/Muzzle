import { describe, expect, test } from "bun:test";
import { OPERATION_ID_RE } from "@muzzle/protocol/operations";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { type OpsPeer, ordinaryAuditRow } from "../../core/ops";
import { StaticCapabilityPolicyEvaluator } from "../approvals";
import { insertOpLog } from "../logs";
import {
  decideOperation,
  handleOperationsClaim,
  OperationMaterializerRegistry,
  type OperationsServiceDeps,
  WaiterHub,
} from "../operations";
import { getSecretRowByKey, insertSecretRow, validateSecretCreate } from "../secrets";
import { createVaultOpsHandler, type VaultOpsApprovalDeps } from "./ops";
import { createSecretMaterializers } from "./secret-approvals";

/**
 * The vault ops approval plane (0.10.0 PR 2), driven at the handler level
 * with a fake peer: the sync fast-path stays untouched when
 * require_approval = 0; an approval-gated row answers waiting_human with a
 * metadata-only operation; old clients fail closed with
 * approval_required_upgrade_client; an unwired approval plane fails closed;
 * and no plaintext reaches the frames, the operation row or the ops log.
 */

const EXCLAVE = "ex_vault_approvals";
const SESSION = "hub_session_1";
const OPS_CAPABILITY = "operations.v1";

let opIdCounter = 1;

interface FakePeer {
  conn: OpsPeer;
  sent: Array<Record<string, unknown>>;
}

function makePeer(capabilities: readonly string[] | undefined): FakePeer {
  const sent: Array<Record<string, unknown>> = [];
  const conn: OpsPeer = {
    identity: { exclaveId: EXCLAVE },
    sessionId: SESSION,
    ...(capabilities !== undefined ? { helloCapabilities: capabilities } : {}),
    send: (payload: unknown) => {
      sent.push(payload as Record<string, unknown>);
      return true;
    },
  };
  return { conn, sent };
}

interface Harness {
  db: ReturnType<typeof openDatabase>;
  deps: OperationsServiceDeps;
  handler: ReturnType<typeof createVaultOpsHandler>;
  cleanup: () => void;
}

function makeHarness(opts: { wireApprovals?: boolean; materializers?: boolean } = {}): Harness {
  const db = openDatabase(":memory:");
  const config = loadConfig({ dbPath: ":memory:" }, {});
  const hub = new WaiterHub();
  const deps: OperationsServiceDeps = { db, config, hub };
  if (opts.materializers === true) {
    const registry = new OperationMaterializerRegistry();
    for (const materializer of createSecretMaterializers({ db })) registry.register(materializer);
    deps.materializers = registry;
  }
  const approvals: VaultOpsApprovalDeps = {
    operations: deps,
    evaluator: new StaticCapabilityPolicyEvaluator(),
  };
  const handler = createVaultOpsHandler(
    db,
    config,
    undefined,
    undefined,
    opts.wireApprovals === false ? undefined : approvals,
  );
  return { db, deps, handler, cleanup: () => db.close() };
}

async function callOp(
  h: Harness,
  peer: FakePeer,
  method: string,
  params: Record<string, unknown>,
  idempotencyKey?: string,
): Promise<{ outcome: unknown; frame: Record<string, unknown> }> {
  const opId = opIdCounter++;
  const payload: Record<string, unknown> = { type: "op", opId, method, params };
  if (idempotencyKey !== undefined) payload.idempotencyKey = idempotencyKey;
  const startedAt = performance.now();
  const outcome = await h.handler.handle(peer.conn, payload);
  const frame = peer.sent[peer.sent.length - 1] as Record<string, unknown>;
  return { outcome: { outcome, startedAt, opId, method, params }, frame };
}

function insertText(
  h: Harness,
  key: string,
  value: string,
  opts: { requireApproval?: boolean; plain?: boolean; inject?: boolean } = {},
) {
  return insertSecretRow(h.db, {
    ...validateSecretCreate({
      key,
      value,
      modes: { plain: opts.plain ?? true, inject: opts.inject ?? true, browser: true },
      allowedBins: ["curl"],
      // 0.10.8 T22: requireApproval now defaults to TRUE and new secrets are
      // deny-all for exclaves with empty allow-lists. These tests exercise
      // the approval gate, so they opt out explicitly: approval off unless
      // the test asks for it, legacy-style exclave access, curl allowed.
      requireApproval: opts.requireApproval ?? false,
    }),
    exclaveScope: "all",
  });
}

function operationRows(h: Harness): Array<Record<string, unknown>> {
  return h.db.query("SELECT * FROM operations").all() as Array<Record<string, unknown>>;
}

describe("secrets.get / secrets.inject approval gate", () => {
  test("sync fast-path is unchanged when require_approval = 0", async () => {
    const h = makeHarness();
    const peer = makePeer([OPS_CAPABILITY]);
    insertText(h, "sync_key", "sk-proj-sync-fast-path-value");

    const { frame } = await callOp(h, peer, "secrets.get", { key: "sync_key" }, "sync-1");
    expect(frame.type).toBe("ok");
    expect(frame.result).toEqual({ value: "sk-proj-sync-fast-path-value" });
    // No operation is created on the sync path.
    expect(operationRows(h)).toHaveLength(0);
    h.cleanup();
  });

  test("require_approval = 1 answers waiting_human with a metadata-only operation", async () => {
    const h = makeHarness();
    const peer = makePeer([OPS_CAPABILITY]);
    const row = insertText(h, "gated_key", "sk-proj-gated-plaintext-value", {
      requireApproval: true,
    });

    const { frame } = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "gated-1");
    expect(frame.type).toBe("ok");
    const result = frame.result as Record<string, unknown>;
    expect(result.status).toBe("waiting_human");
    expect(typeof result.operationId).toBe("string");
    expect(OPERATION_ID_RE.test(result.operationId as string)).toBe(true);
    expect(typeof result.expiresAt).toBe("string");
    expect(typeof result.summary).toBe("string");
    // Zero plaintext anywhere in the answer.
    expect(JSON.stringify(frame)).not.toContain("sk-proj-gated-plaintext-value");

    const rows = operationRows(h);
    expect(rows).toHaveLength(1);
    const op = rows[0] as Record<string, unknown>;
    expect(op.kind).toBe("secret.plain");
    expect(op.requires_approval).toBe(1);
    expect(op.status).toBe("waiting_human");
    expect(op.idempotency_key).toBe("gated-1");
    expect(op.exclave_id).toBe(EXCLAVE);
    // details_json: metadata only — secretId/key/mode/field, never the value.
    const details = JSON.parse(op.details_json as string) as Record<string, unknown>;
    expect(details.secretId).toBe(row.id);
    expect(details.key).toBe("gated_key");
    expect(details.mode).toBe("plain");
    expect(op.details_json).not.toContain("sk-proj-gated-plaintext-value");
    expect(op.summary).not.toContain("sk-proj-gated-plaintext-value");
    h.cleanup();
  });

  test("secrets.inject require_approval = 1 creates a secret.inject operation", async () => {
    const h = makeHarness();
    const peer = makePeer([OPS_CAPABILITY]);
    const row = insertText(h, "gated_inject_key", "sk-proj-inject-plaintext-value", {
      requireApproval: true,
    });

    const { frame } = await callOp(
      h,
      peer,
      "secrets.inject",
      { key: "gated_inject_key", env: { API_KEY: "value" }, command: "curl" },
      "inject-1",
    );
    expect(frame.type).toBe("ok");
    const result = frame.result as Record<string, unknown>;
    expect(result.status).toBe("waiting_human");
    expect(JSON.stringify(frame)).not.toContain("sk-proj-inject-plaintext-value");

    const rows = operationRows(h);
    expect(rows).toHaveLength(1);
    const op = rows[0] as Record<string, unknown>;
    expect(op.kind).toBe("secret.inject");
    expect(op.status).toBe("waiting_human");
    const details = JSON.parse(op.details_json as string) as Record<string, unknown>;
    expect(details.secretId).toBe(row.id);
    expect(details.key).toBe("gated_inject_key");
    expect(details.mode).toBe("inject");
    expect(details.bin).toBe("curl");
    expect(details.envKeys).toEqual({ API_KEY: "value" });
    expect(op.details_json).not.toContain("sk-proj-inject-plaintext-value");
    h.cleanup();
  });

  test("an old client (no operations.v1) fails closed with approval_required_upgrade_client", async () => {
    const h = makeHarness();
    const peer = makePeer([]);
    insertText(h, "gated_key", "sk-proj-old-client-value", { requireApproval: true });

    const { frame } = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "old-1");
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("approval_required_upgrade_client");
    expect(JSON.stringify(frame)).not.toContain("sk-proj-old-client-value");
    // No operation is created for a client that could never claim it.
    expect(operationRows(h)).toHaveLength(0);

    // Absent capabilities (pre-HELLO shape) fail the same way.
    const peerNoHello = makePeer(undefined);
    const second = await callOp(h, peerNoHello, "secrets.get", { key: "gated_key" }, "old-2");
    expect(second.frame.type).toBe("err");
    expect(second.frame.code).toBe("approval_required_upgrade_client");
    expect(operationRows(h)).toHaveLength(0);
    h.cleanup();
  });

  test("an unwired approval plane fails closed instead of revealing", async () => {
    const h = makeHarness({ wireApprovals: false });
    const peer = makePeer([OPS_CAPABILITY]);
    insertText(h, "gated_key", "sk-proj-unwired-value", { requireApproval: true });

    const { frame } = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "unwired-1");
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("server_error");
    expect((frame.details as Record<string, unknown>).reason).toBe("approvals_not_wired");
    expect(JSON.stringify(frame)).not.toContain("sk-proj-unwired-value");
    expect(operationRows(h)).toHaveLength(0);
    h.cleanup();
  });

  test("an idempotent replay returns the same operation; a mutated replay is refused", async () => {
    const h = makeHarness();
    const peer = makePeer([OPS_CAPABILITY]);
    insertText(h, "gated_key", "sk-proj-replay-value", { requireApproval: true });

    const first = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "replay-1");
    const second = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "replay-1");
    expect(first.frame.type).toBe("ok");
    expect(second.frame.type).toBe("ok");
    expect((second.frame.result as Record<string, unknown>).operationId).toBe(
      (first.frame.result as Record<string, unknown>).operationId,
    );
    expect(operationRows(h)).toHaveLength(1);

    // Same key with different params: the idempotency matrix refuses.
    const mutated = await callOp(
      h,
      peer,
      "secrets.get",
      { key: "gated_key", field: "value" },
      "replay-1",
    );
    expect(mutated.frame.type).toBe("err");
    expect(mutated.frame.code).toBe("bad_request");
    expect(operationRows(h)).toHaveLength(1);
    h.cleanup();
  });

  test("a policy-forbidden request answers its existing error without creating an operation", async () => {
    const h = makeHarness();
    const peer = makePeer([OPS_CAPABILITY]);
    // plain mode disabled AND approval-gated: the mode error wins, no operation.
    insertText(h, "gated_key", "sk-proj-forbidden-value", {
      requireApproval: true,
      plain: false,
    });

    const { frame } = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "forbidden-1");
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("mode_forbidden");
    expect(operationRows(h)).toHaveLength(0);
    h.cleanup();
  });

  test("an over-long idempotency key is refused before any operation is created", async () => {
    const h = makeHarness();
    const peer = makePeer([OPS_CAPABILITY]);
    insertText(h, "gated_key", "sk-proj-longkey-value", { requireApproval: true });

    const { frame } = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "x".repeat(200));
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("bad_request");
    expect(operationRows(h)).toHaveLength(0);
    h.cleanup();
  });

  test("no plaintext reaches the ops log for approval-gated calls", async () => {
    const h = makeHarness();
    const peer = makePeer([OPS_CAPABILITY]);
    insertText(h, "gated_key", "sk-proj-opslog-plaintext-value", { requireApproval: true });

    const call = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "opslog-1");
    expect(call.frame.type).toBe("ok");

    // Replicate the hub's exact audit write for a method without an audit
    // hook (op-audit-recorder recordOp -> ordinaryAuditRow -> insertOpLog).
    const { outcome, startedAt, opId, method, params } = call.outcome as {
      outcome: { status: string; errorCode: string | null };
      startedAt: number;
      opId: number;
      method: string;
      params: Record<string, unknown>;
    };
    const row = ordinaryAuditRow({
      exclaveId: EXCLAVE,
      sessionId: SESSION,
      method,
      opId,
      params,
      outcome: outcome as never,
      startedAt,
    });
    insertOpLog(h.db, {
      ts: new Date().toISOString(),
      exclaveId: EXCLAVE,
      sessionId: SESSION,
      opId: row.opId,
      method,
      params: row.params,
      status: row.status,
      errorCode: row.errorCode,
      durationMs: row.durationMs,
    });

    const logged = h.db.query("SELECT params FROM ops_log").all() as Array<{ params: string }>;
    expect(logged).toHaveLength(1);
    expect(logged[0]?.params).toContain("gated_key");
    expect(logged[0]?.params).not.toContain("sk-proj-opslog-plaintext-value");
    // The answer frame carries no plaintext either.
    expect(JSON.stringify(call.frame)).not.toContain("sk-proj-opslog-plaintext-value");
    h.cleanup();
  });

  test("end to end: waiting_human -> approve -> claim reveals once", async () => {
    const h = makeHarness({ materializers: true });
    const peer = makePeer([OPS_CAPABILITY]);
    insertText(h, "gated_key", "sk-proj-e2e-plaintext-value", { requireApproval: true });

    const created = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "e2e-1");
    const result = created.frame.result as Record<string, unknown>;
    expect(result.status).toBe("waiting_human");
    const operationId = result.operationId as string;

    // The human approves; the operation becomes ready with a fresh claim TTL.
    decideOperation(h.deps, { operationId, decision: "approve", actor: "admin" });

    // The claim materializes the value on the fly, exactly once.
    const claimed = await handleOperationsClaim(h.deps, EXCLAVE, operationId);
    expect(claimed.kind).toBe("secret.plain");
    expect(claimed.operationId).toBe(operationId);
    expect(claimed.value).toBe("sk-proj-e2e-plaintext-value");

    const row = h.db.query("SELECT status FROM operations WHERE id = ?").get(operationId) as {
      status: string;
    };
    expect(row.status).toBe("consumed");

    // A repeat claim is the deterministic one-shot answer.
    await expect(handleOperationsClaim(h.deps, EXCLAVE, operationId)).rejects.toMatchObject({
      code: "operation_already_consumed",
    });
    h.cleanup();
  });

  test("a denied operation never reveals", async () => {
    const h = makeHarness({ materializers: true });
    const peer = makePeer([OPS_CAPABILITY]);
    insertText(h, "gated_key", "sk-proj-denied-plaintext-value", { requireApproval: true });

    const created = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "denied-1");
    const operationId = (created.frame.result as Record<string, unknown>).operationId as string;
    decideOperation(h.deps, { operationId, decision: "deny", actor: "admin" });

    await expect(handleOperationsClaim(h.deps, EXCLAVE, operationId)).rejects.toMatchObject({
      code: "operation_terminal",
    });
    const row = h.db.query("SELECT status FROM operations WHERE id = ?").get(operationId) as {
      status: string;
    };
    expect(row.status).toBe("denied");
    h.cleanup();
  });

  test("the gate reads the live row: toggling require_approval off restores the sync path", async () => {
    const h = makeHarness();
    const peer = makePeer([OPS_CAPABILITY]);
    const row = insertText(h, "gated_key", "sk-proj-toggle-value", { requireApproval: true });

    const gated = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "toggle-1");
    expect((gated.frame.result as Record<string, unknown>).status).toBe("waiting_human");

    h.db.query("UPDATE secrets SET require_approval = 0 WHERE id = ?").run(row.id);
    expect(getSecretRowByKey(h.db, "gated_key")?.require_approval).toBe(0);

    const sync = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "toggle-2");
    expect(sync.frame.type).toBe("ok");
    expect(sync.frame.result).toEqual({ value: "sk-proj-toggle-value" });
    h.cleanup();
  });

  test("replaying a consumed operation's key answers operation_already_consumed", async () => {
    const h = makeHarness({ materializers: true });
    const peer = makePeer([OPS_CAPABILITY]);
    insertText(h, "gated_key", "sk-proj-consumed-replay-value", { requireApproval: true });

    const created = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "consumed-1");
    const operationId = (created.frame.result as Record<string, unknown>).operationId as string;
    decideOperation(h.deps, { operationId, decision: "approve", actor: "admin" });
    await handleOperationsClaim(h.deps, EXCLAVE, operationId);

    // The same idempotency key after the one-shot consume: never a re-reveal.
    const replay = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "consumed-1");
    expect(replay.frame.type).toBe("err");
    expect(replay.frame.code).toBe("operation_already_consumed");
    expect(JSON.stringify(replay.frame)).not.toContain("sk-proj-consumed-replay-value");
    h.cleanup();
  });

  test("replaying a denied operation's key answers operation_already_terminal", async () => {
    const h = makeHarness();
    const peer = makePeer([OPS_CAPABILITY]);
    insertText(h, "gated_key", "sk-proj-denied-replay-value", { requireApproval: true });

    const created = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "deniedreplay-1");
    const operationId = (created.frame.result as Record<string, unknown>).operationId as string;
    decideOperation(h.deps, { operationId, decision: "deny", actor: "admin" });

    const replay = await callOp(h, peer, "secrets.get", { key: "gated_key" }, "deniedreplay-1");
    expect(replay.frame.type).toBe("err");
    expect(replay.frame.code).toBe("operation_already_terminal");
    expect(JSON.stringify(replay.frame)).not.toContain("sk-proj-denied-replay-value");
    h.cleanup();
  });

  test("a policy evaluator deny answers policy_not_supported without creating an operation", async () => {
    const h = makeHarness();
    // A deny-only evaluator stands in for a future scoring policy; the
    // static 0.10.0 evaluator never denies secret.* kinds.
    const denying: VaultOpsApprovalDeps = {
      operations: h.deps,
      evaluator: {
        evaluate: () => ({
          decision: "deny",
          code: "policy_not_supported",
          message: "Denied by policy.",
        }),
      },
    };
    const config = loadConfig({ dbPath: ":memory:" }, {});
    const handler = createVaultOpsHandler(h.db, config, undefined, undefined, denying);
    const peer = makePeer([OPS_CAPABILITY]);
    insertText(h, "gated_key", "sk-proj-deny-policy-value", { requireApproval: true });

    const opId = opIdCounter++;
    await handler.handle(peer.conn, {
      type: "op",
      opId,
      method: "secrets.get",
      params: { key: "gated_key" },
      idempotencyKey: "denypolicy-1",
    });
    const frame = peer.sent[peer.sent.length - 1] as Record<string, unknown>;
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("policy_not_supported");
    expect(JSON.stringify(frame)).not.toContain("sk-proj-deny-policy-value");
    expect(operationRows(h)).toHaveLength(0);
    h.cleanup();
  });
});
