import { describe, expect, test } from "bun:test";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import {
  createOperation,
  decideOperation,
  getOperationForExclave,
  handleOperationsClaim,
  OperationMaterializerRegistry,
  type OperationsServiceDeps,
  WaiterHub,
} from "../operations";
import { insertSecretRow, validateSecretCreate } from "../secrets";
import {
  buildSecretOperationDetails,
  buildSecretOperationSummary,
  createSecretMaterializers,
  preflightSecretAccess,
  type SecretOperationRequest,
} from "./secret-approvals";

/**
 * The secret.plain / secret.inject claim materializers (0.10.0 PR 2): the
 * two-phase claim contract — pre-consume TOCTOU re-checks fail the claim
 * (ready → failed + operation_failed), the atomic consume is one-shot, and a
 * post-consume reveal failure never reverts `consumed`.
 */

const EXCLAVE = "ex_materializer";

interface Harness {
  db: ReturnType<typeof openDatabase>;
  deps: OperationsServiceDeps;
  cleanup: () => void;
}

function makeHarness(): Harness {
  const db = openDatabase(":memory:");
  const config = loadConfig({ dbPath: ":memory:" }, {});
  const hub = new WaiterHub();
  const materializers = new OperationMaterializerRegistry();
  for (const materializer of createSecretMaterializers({ db }))
    materializers.register(materializer);
  const deps: OperationsServiceDeps = { db, config, hub, materializers };
  return { db, deps, cleanup: () => db.close() };
}

let counter = 0;
function uniqueKey(prefix: string): string {
  counter += 1;
  return `${prefix}_${counter}`;
}

/** Creates a waiting_human operation for one secret request, then approves it. */
function createApprovedOperation(
  h: Harness,
  row: { id: string; key: string },
  req: SecretOperationRequest,
): string {
  const summary = buildSecretOperationSummary(req);
  const details = buildSecretOperationDetails(row as never, req);
  const outcome = createOperation(h.deps, {
    exclaveId: EXCLAVE,
    sessionId: null,
    kind: req.kind,
    requiresApproval: true,
    idempotencyKey: `idem_${counter}_${req.kind}`,
    requestPayload: { key: req.key },
    summary,
    details,
    initialStatus: "waiting_human",
  });
  decideOperation(h.deps, {
    operationId: outcome.operation.id,
    decision: "approve",
    actor: "admin",
  });
  return outcome.operation.id;
}

function insertText(h: Harness, key: string, value: string) {
  return insertSecretRow(
    h.db,
    validateSecretCreate({
      key,
      value,
      modes: { plain: true, inject: true, browser: true },
      requireApproval: true,
    }),
  );
}

function insertLogin(h: Harness, key: string, username: string, password: string) {
  return insertSecretRow(
    h.db,
    validateSecretCreate({
      key,
      type: "login",
      data: { type: "login", username, password },
      modes: { plain: true, inject: true, browser: true },
      requireApproval: true,
    }),
  );
}

describe("preflightSecretAccess", () => {
  test("missing secret, forbidden mode and unknown field fail closed", () => {
    const h = makeHarness();
    expect(preflightSecretAccess(h.db, "no_such_key", "plain", undefined, [undefined])).toEqual({
      ok: false,
      failure: { error: "not_found" },
    });

    const row = insertText(h, uniqueKey("pf"), "v");
    h.db.query("UPDATE secrets SET plain = 0 WHERE id = ?").run(row.id);
    const modeDenied = preflightSecretAccess(h.db, row.key, "plain", undefined, [undefined]);
    expect(modeDenied).toEqual({
      ok: false,
      failure: { error: "mode_forbidden", mode: "plain" },
    });

    const fieldDenied = preflightSecretAccess(h.db, row.key, "inject", "curl", ["no_such_field"]);
    expect(fieldDenied).toEqual({
      ok: false,
      failure: { error: "field_not_found", field: "no_such_field" },
    });
    h.cleanup();
  });

  test("a servable request passes with resolved targets", () => {
    const h = makeHarness();
    const row = insertText(h, uniqueKey("pf"), "v");
    const result = preflightSecretAccess(h.db, row.key, "plain", undefined, [undefined]);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.row.id).toBe(row.id);
      expect(result.targets).toEqual(["value"]);
    }
    h.cleanup();
  });
});

describe("secret.plain materializer", () => {
  test("claim reveals the value once; a repeat claim is operation_already_consumed", async () => {
    const h = makeHarness();
    const key = uniqueKey("plain");
    const row = insertText(h, key, "sk-proj-materialized-value");
    const operationId = createApprovedOperation(h, row, { kind: "secret.plain", key });

    const claimed = await handleOperationsClaim(h.deps, EXCLAVE, operationId);
    expect(claimed).toEqual({
      operationId,
      kind: "secret.plain",
      value: "sk-proj-materialized-value",
    });

    const rowAfter = getOperationForExclave(h.db, EXCLAVE, operationId);
    expect(rowAfter?.status).toBe("consumed");

    await expect(handleOperationsClaim(h.deps, EXCLAVE, operationId)).rejects.toMatchObject({
      code: "operation_already_consumed",
    });
    h.cleanup();
  });

  test("pre-consume TOCTOU: a mode revoked after approval fails the claim (ready → failed)", async () => {
    const h = makeHarness();
    const key = uniqueKey("plain");
    const row = insertText(h, key, "sk-proj-tou-value");
    const operationId = createApprovedOperation(h, row, { kind: "secret.plain", key });

    // The operator revokes plain mode between the approval and the claim.
    h.db.query("UPDATE secrets SET plain = 0 WHERE id = ?").run(row.id);

    await expect(handleOperationsClaim(h.deps, EXCLAVE, operationId)).rejects.toMatchObject({
      code: "operation_failed",
    });
    const after = getOperationForExclave(h.db, EXCLAVE, operationId);
    expect(after?.status).toBe("failed");
    expect(after?.error_code).toBe("operation_failed");
    h.cleanup();
  });

  test("pre-consume TOCTOU: a deleted secret fails the claim", async () => {
    const h = makeHarness();
    const key = uniqueKey("plain");
    const row = insertText(h, key, "sk-proj-deleted-value");
    const operationId = createApprovedOperation(h, row, { kind: "secret.plain", key });

    h.db.query("DELETE FROM secrets WHERE id = ?").run(row.id);

    await expect(handleOperationsClaim(h.deps, EXCLAVE, operationId)).rejects.toMatchObject({
      code: "operation_failed",
      details: { reason: "secret_missing" },
    });
    expect(getOperationForExclave(h.db, EXCLAVE, operationId)?.status).toBe("failed");
    h.cleanup();
  });

  test("pre-consume TOCTOU: a renamed secret key fails the claim", async () => {
    const h = makeHarness();
    const key = uniqueKey("plain");
    const row = insertText(h, key, "sk-proj-renamed-value");
    const operationId = createApprovedOperation(h, row, { kind: "secret.plain", key });

    h.db.query("UPDATE secrets SET key = ? WHERE id = ?").run(`${key}_renamed`, row.id);

    await expect(handleOperationsClaim(h.deps, EXCLAVE, operationId)).rejects.toMatchObject({
      code: "operation_failed",
      details: { reason: "secret_key_changed" },
    });
    expect(getOperationForExclave(h.db, EXCLAVE, operationId)?.status).toBe("failed");
    h.cleanup();
  });

  test("post-consume reveal failure never reverts consumed", async () => {
    const h = makeHarness();
    const key = uniqueKey("plain");
    const row = insertText(h, key, "sk-proj-postconsume-value");
    const operationId = createApprovedOperation(h, row, { kind: "secret.plain", key });

    // The local value disappears after the approval but before the claim:
    // the pre-consume checks still pass (they never read values), the
    // consume happens, and only the post-consume reveal fails.
    h.db.query("DELETE FROM secret_values WHERE secret_id = ?").run(row.id);

    await expect(handleOperationsClaim(h.deps, EXCLAVE, operationId)).rejects.toMatchObject({
      code: "operation_failed",
    });
    const after = getOperationForExclave(h.db, EXCLAVE, operationId);
    expect(after?.status).toBe("consumed");
    expect(after?.error_code).toBe("materialization_failed");
    h.cleanup();
  });
});

describe("secret.inject materializer", () => {
  test("claim reveals the mapped fields with sensitivity metadata", async () => {
    const h = makeHarness();
    const key = uniqueKey("inject");
    const row = insertLogin(h, key, "alice", "sk-proj-inject-materialized");
    const operationId = createApprovedOperation(h, row, {
      kind: "secret.inject",
      key,
      command: "curl",
      env: { APP_USER: "username", APP_PASSWORD: "password" },
    });

    const claimed = await handleOperationsClaim(h.deps, EXCLAVE, operationId);
    expect(claimed.operationId).toBe(operationId);
    expect(claimed.kind).toBe("secret.inject");
    expect(claimed.values).toEqual({
      username: "alice",
      password: "sk-proj-inject-materialized",
    });
    expect(claimed.sensitiveFields).toContain("password");
    expect(getOperationForExclave(h.db, EXCLAVE, operationId)?.status).toBe("consumed");
    h.cleanup();
  });

  test("pre-consume TOCTOU: a binary allow-list change fails the claim", async () => {
    const h = makeHarness();
    const key = uniqueKey("inject");
    const row = insertLogin(h, key, "alice", "sk-proj-bin-tou");
    const operationId = createApprovedOperation(h, row, {
      kind: "secret.inject",
      key,
      command: "curl",
      env: { APP_PASSWORD: "password" },
    });

    // The operator restricts allowed_bins to a different binary.
    h.db
      .query("UPDATE secrets SET allowed_bins = ? WHERE id = ?")
      .run(JSON.stringify(["wget"]), row.id);

    await expect(handleOperationsClaim(h.deps, EXCLAVE, operationId)).rejects.toMatchObject({
      code: "operation_failed",
      details: { reason: "bin_not_allowed" },
    });
    expect(getOperationForExclave(h.db, EXCLAVE, operationId)?.status).toBe("failed");
    h.cleanup();
  });

  test("a repeat claim after a successful inject is operation_already_consumed", async () => {
    const h = makeHarness();
    const key = uniqueKey("inject");
    const row = insertLogin(h, key, "alice", "sk-proj-inject-once");
    const operationId = createApprovedOperation(h, row, {
      kind: "secret.inject",
      key,
      command: "curl",
      env: { APP_PASSWORD: "password" },
    });

    await handleOperationsClaim(h.deps, EXCLAVE, operationId);
    await expect(handleOperationsClaim(h.deps, EXCLAVE, operationId)).rejects.toMatchObject({
      code: "operation_already_consumed",
    });
    h.cleanup();
  });
});
