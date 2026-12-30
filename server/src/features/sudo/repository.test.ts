import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import type { OperationStatus } from "@muzzle/protocol/operations";
import { openDatabase } from "../../core/db";
import {
  getExclaveSudoRow,
  getSudoExecution,
  getSudoExecutionForExclave,
  getSudoRequestJoinRow,
  insertSudoExecution,
  listSudoEnabledExclaveRows,
  listSudoRequestRows,
  operationStatusToLegacy,
  parseArgsJson,
  reconcileRevokedSudoGates,
  recordSudoReport,
  revokeActiveSudoOperations,
  stampSudoExecutionGrant,
  toSudoRequestListItem,
  toSudoRequestRecord,
  updateSudoPolicy,
} from "./repository";
import type { NewSudoExecutionRow } from "./types";

/**
 * The sudo repository against an in-memory database (0.10.0 PR 2 storage):
 * the `sudo_executions` projection writes (execution context, grant telemetry
 * stamp, the one-shot scoped `sudo.report`), the `operations` INNER JOIN
 * `sudo_executions` audit projection (filters, the documented status mapping,
 * keyset pagination, the detail read), the wire projections (bounded args
 * preview), the gate-close cascade (`revokeActiveSudoOperations`) and the
 * startup reconcile.
 */

const EXCLAVE_A = "ex_repo_a";
const EXCLAVE_B = "ex_repo_b";

/** Inserts one exclave row (only the columns the sudo repository reads). */
function insertExclave(
  db: Database,
  id: string,
  seed: { sudoEnabled?: number; revokedAt?: string | null } = {},
): void {
  db.query(
    `INSERT INTO exclaves (id, name, token_hash, token_prefix, base_url, target, created_at,
       sudo_enabled, revoked_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    `exclave-${id}`,
    `hash-${id}`,
    "prefix1",
    "http://localhost:8081",
    "bun-linux-x64",
    "2026-01-01T00:00:00.000Z",
    seed.sudoEnabled ?? 1,
    seed.revokedAt ?? null,
  );
}

/** Inserts one operations row directly (full control over status/created_at). */
function insertOperation(
  db: Database,
  row: {
    id: string;
    exclaveId?: string;
    kind?: string;
    status?: OperationStatus;
    createdAt?: string;
    sessionId?: string | null;
    errorCode?: string | null;
    errorMessage?: string | null;
  },
): void {
  const createdAt = row.createdAt ?? "2026-01-01T00:00:00.000Z";
  db.query(
    `INSERT INTO operations (id, exclave_id, session_id, kind, requires_approval, request_hash,
       status, summary, details_json, error_code, error_message, created_at, updated_at, expires_at)
     VALUES (?, ?, ?, ?, 0, 'hash', ?, 'summary', '{}', ?, ?, ?, ?, NULL)`,
  ).run(
    row.id,
    row.exclaveId ?? EXCLAVE_A,
    row.sessionId ?? "sess-1",
    row.kind ?? "sudo.exec",
    row.status ?? "consumed",
    row.errorCode ?? null,
    row.errorMessage ?? null,
    createdAt,
    createdAt,
  );
}

/** The execution-context insert shape for one operation. */
function executionRow(
  operationId: string,
  overrides: Partial<NewSudoExecutionRow> = {},
): NewSudoExecutionRow {
  return {
    operationId,
    hostId: "host-1234",
    callerUid: 1000,
    profile: null,
    command: "echo",
    execPath: "/bin/echo",
    binarySha256: "ab".repeat(32),
    args: ["hello", "world"],
    cwd: "/home/operator",
    reason: "say hello",
    timeoutMs: 60_000,
    jti: null,
    grantExpiresAt: null,
    ...overrides,
  };
}

/** Seeds one operation + its execution row; returns the operation id. */
function seedRequest(
  db: Database,
  id: string,
  seed: {
    exclaveId?: string;
    kind?: string;
    status?: OperationStatus;
    createdAt?: string;
    errorCode?: string | null;
    errorMessage?: string | null;
    execution?: Partial<NewSudoExecutionRow>;
  } = {},
): string {
  insertOperation(db, {
    id,
    exclaveId: seed.exclaveId,
    kind: seed.kind,
    status: seed.status,
    createdAt: seed.createdAt,
    errorCode: seed.errorCode,
    errorMessage: seed.errorMessage,
  });
  insertSudoExecution(db, executionRow(id, seed.execution));
  return id;
}

const REPORT = {
  exitCode: 0,
  signal: null,
  durationMs: 12,
  stdoutBytes: 3,
  stderrBytes: 0,
  truncated: false,
  outputSha256: "cd".repeat(32),
};

// --- the gate columns ---------------------------------------------------------------------------

describe("the exclave gate columns", () => {
  test("getExclaveSudoRow reads one row; listSudoEnabledExclaveRows filters open gates", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_A);
    insertExclave(db, "ex_off", { sudoEnabled: 0 });
    insertExclave(db, "ex_revoked", { revokedAt: "2026-01-01T00:00:00.000Z" });
    expect(getExclaveSudoRow(db, EXCLAVE_A)?.id).toBe(EXCLAVE_A);
    expect(getExclaveSudoRow(db, "ex_missing")).toBeUndefined();
    expect(listSudoEnabledExclaveRows(db).map((row) => row.id)).toEqual([EXCLAVE_A]);
  });

  test("updateSudoPolicy patches only the given columns", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_A);
    updateSudoPolicy(db, EXCLAVE_A, { enabled: false, policy: "approve" });
    const row = getExclaveSudoRow(db, EXCLAVE_A);
    expect(row?.sudo_enabled).toBe(0);
    expect(row?.sudo_policy).toBe("approve");
    // An empty patch and an unknown exclave are no-ops, not errors.
    updateSudoPolicy(db, EXCLAVE_A, {});
    updateSudoPolicy(db, "ex_missing", { enabled: true });
    expect(getExclaveSudoRow(db, EXCLAVE_A)?.sudo_enabled).toBe(0);
  });
});

// --- sudo_executions writes ------------------------------------------------------------------------

describe("sudo_executions writes", () => {
  test("insertSudoExecution + getSudoExecution round-trip the execution context", () => {
    const db = openDatabase(":memory:");
    seedRequest(db, "op_1");
    const row = getSudoExecution(db, "op_1");
    expect(row).toBeDefined();
    expect(row?.operation_id).toBe("op_1");
    expect(row?.host_id).toBe("host-1234");
    expect(row?.caller_uid).toBe(1000);
    expect(row?.args_json).toBe(JSON.stringify(["hello", "world"]));
    expect(row?.jti).toBeNull();
    expect(row?.grant_expires_at).toBeNull();
    expect(row?.reported_at).toBeNull();
    expect(getSudoExecution(db, "op_missing")).toBeUndefined();
  });

  test("getSudoExecutionForExclave scopes through the operations row (anti-IDOR)", () => {
    const db = openDatabase(":memory:");
    seedRequest(db, "op_1", { exclaveId: EXCLAVE_A });
    expect(getSudoExecutionForExclave(db, EXCLAVE_A, "op_1")?.operation_id).toBe("op_1");
    expect(getSudoExecutionForExclave(db, EXCLAVE_B, "op_1")).toBeUndefined();
    expect(getSudoExecutionForExclave(db, EXCLAVE_A, "op_missing")).toBeUndefined();
  });

  test("stampSudoExecutionGrant writes jti + grant_expires_at only", () => {
    const db = openDatabase(":memory:");
    seedRequest(db, "op_1");
    const changed = stampSudoExecutionGrant(db, "op_1", "jti-1", "2026-01-01T00:01:00.000Z");
    expect(changed).toBe(1);
    const row = getSudoExecution(db, "op_1");
    expect(row?.jti).toBe("jti-1");
    expect(row?.grant_expires_at).toBe("2026-01-01T00:01:00.000Z");
    expect(stampSudoExecutionGrant(db, "op_missing", "jti-2", "2026-01-01T00:01:00.000Z")).toBe(0);
    // 0.10.7 T18: the stamp is one-shot — a re-stamp matches nothing instead
    // of re-pointing the row at a second jti (which would orphan the first
    // grant's audit trail).
    expect(stampSudoExecutionGrant(db, "op_1", "jti-2", "2026-01-01T00:02:00.000Z")).toBe(0);
    expect(getSudoExecution(db, "op_1")?.jti).toBe("jti-1");
    expect(getSudoExecution(db, "op_1")?.grant_expires_at).toBe("2026-01-01T00:01:00.000Z");
  });

  test("recordSudoReport stamps the telemetry once, scoped to the caller", () => {
    const db = openDatabase(":memory:");
    seedRequest(db, "op_1", { exclaveId: EXCLAVE_A, execution: { jti: "jti-1" } });
    const now = "2026-01-01T00:05:00.000Z";

    // A foreign exclave matches nothing (the EXISTS scope).
    expect(recordSudoReport(db, EXCLAVE_B, "op_1", "jti-1", REPORT, now)).toBe(0);
    expect(recordSudoReport(db, EXCLAVE_A, "op_missing", "jti-1", REPORT, now)).toBe(0);

    // The caller's report lands.
    expect(recordSudoReport(db, EXCLAVE_A, "op_1", "jti-1", REPORT, now)).toBe(1);
    const row = getSudoExecution(db, "op_1");
    expect(row?.exit_code).toBe(0);
    expect(row?.duration_ms).toBe(12);
    expect(row?.stdout_bytes).toBe(3);
    expect(row?.reported_at).toBe(now);

    // One-shot: a second report matches zero rows.
    expect(recordSudoReport(db, EXCLAVE_A, "op_1", "jti-1", REPORT, now)).toBe(0);
  });

  test("recordSudoReport requires the row to carry exactly the echoed grant", () => {
    const db = openDatabase(":memory:");
    seedRequest(db, "op_1", { execution: { jti: "jti-1" } });
    const now = "2026-01-01T00:05:00.000Z";
    expect(recordSudoReport(db, EXCLAVE_A, "op_1", "jti-wrong", REPORT, now)).toBe(0);
    expect(recordSudoReport(db, EXCLAVE_A, "op_1", "jti-1", REPORT, now)).toBe(1);
  });

  test("0.10.4 T12: recordSudoReport never stamps a row without a stored jti", () => {
    // Fail-closed: `jti = ?` never matches a NULL column, so a report that
    // proves no grant possession lands nowhere.
    const db = openDatabase(":memory:");
    seedRequest(db, "op_1", { exclaveId: EXCLAVE_A });
    const now = "2026-01-01T00:05:00.000Z";
    expect(recordSudoReport(db, EXCLAVE_A, "op_1", "jti-guessed", REPORT, now)).toBe(0);
    expect(getSudoExecution(db, "op_1")?.reported_at).toBeNull();
  });

  test("0.10.4 T12: recordSudoReport never stamps a non-consumed operation", () => {
    const db = openDatabase(":memory:");
    seedRequest(db, "op_1", {
      exclaveId: EXCLAVE_A,
      status: "ready",
      execution: { jti: "jti-1" },
    });
    const now = "2026-01-01T00:05:00.000Z";
    expect(recordSudoReport(db, EXCLAVE_A, "op_1", "jti-1", REPORT, now)).toBe(0);
    expect(getSudoExecution(db, "op_1")?.reported_at).toBeNull();
  });
});

// --- the status mapping ------------------------------------------------------------------------------

describe("operationStatusToLegacy", () => {
  test("the documented mapping covers every operation status", () => {
    const mapping: Array<[OperationStatus, string]> = [
      ["pending", "pending"],
      ["waiting_human", "pending"],
      ["ready", "approved"],
      ["consumed", "approved"],
      ["denied", "denied"],
      ["expired", "expired"],
      ["failed", "expired"],
      ["revoked", "revoked"],
      ["cancelled", "revoked"],
    ];
    for (const [operation, legacy] of mapping) {
      expect(operationStatusToLegacy(operation) as string).toBe(legacy);
    }
  });

  test("0.10.7 T4: a consumed row with an error code projects as expired, never approved", () => {
    // A post-consume materialization failure: the run never happened.
    expect(operationStatusToLegacy("consumed", "materialization_failed")).toBe("expired");
    expect(operationStatusToLegacy("consumed", "some_other_error")).toBe("expired");
    // A clean consumed row (no error stamp) still projects as approved.
    expect(operationStatusToLegacy("consumed", null)).toBe("approved");
    expect(operationStatusToLegacy("consumed")).toBe("approved");
    // The error code only reclassifies `consumed`; other statuses are untouched.
    expect(operationStatusToLegacy("ready", "materialization_failed")).toBe("approved");
    expect(operationStatusToLegacy("failed", null)).toBe("expired");
  });
});

// --- the join projection --------------------------------------------------------------------------------

describe("the operations ⋈ sudo_executions audit projection", () => {
  test("listSudoRequestRows serves only sudo.exec rows with their execution context", () => {
    const db = openDatabase(":memory:");
    seedRequest(db, "op_1", { createdAt: "2026-01-01T00:00:01.000Z" });
    seedRequest(db, "op_2", {
      createdAt: "2026-01-01T00:00:02.000Z",
      status: "waiting_human",
      execution: { command: "cat" },
    });
    // A different kind with an execution row is not a sudo request.
    insertOperation(db, {
      id: "op_secret",
      kind: "secret.plain",
      createdAt: "2026-01-01T00:00:03.000Z",
    });
    insertSudoExecution(db, executionRow("op_secret"));

    const rows = listSudoRequestRows(db, { limit: 10 });
    expect(rows.map((row) => row.id)).toEqual(["op_2", "op_1"]);
    expect(rows[0]?.operation_status).toBe("waiting_human");
    expect(rows[0]?.command).toBe("cat");
    expect(rows[1]?.operation_status).toBe("consumed");
  });

  test("the exclave filter scopes the page", () => {
    const db = openDatabase(":memory:");
    seedRequest(db, "op_a1", { exclaveId: EXCLAVE_A });
    seedRequest(db, "op_b1", { exclaveId: EXCLAVE_B });
    const rows = listSudoRequestRows(db, { exclaveId: EXCLAVE_B, limit: 10 });
    expect(rows.map((row) => row.id)).toEqual(["op_b1"]);
  });

  test("the legacy status filter matches the operation statuses it maps from", () => {
    const db = openDatabase(":memory:");
    seedRequest(db, "op_pending", { status: "pending" });
    seedRequest(db, "op_waiting", { status: "waiting_human" });
    seedRequest(db, "op_ready", { status: "ready" });
    seedRequest(db, "op_consumed", { status: "consumed" });
    seedRequest(db, "op_denied", { status: "denied" });
    seedRequest(db, "op_expired", { status: "expired" });
    seedRequest(db, "op_failed", { status: "failed" });
    seedRequest(db, "op_revoked", { status: "revoked" });
    seedRequest(db, "op_cancelled", { status: "cancelled" });

    const ids = (status: string) =>
      listSudoRequestRows(db, { status, limit: 50 })
        .map((row) => row.id)
        .sort();
    expect(ids("pending")).toEqual(["op_pending", "op_waiting"]);
    expect(ids("approved")).toEqual(["op_consumed", "op_ready"]);
    expect(ids("denied")).toEqual(["op_denied"]);
    expect(ids("expired")).toEqual(["op_expired", "op_failed"]);
    expect(ids("revoked")).toEqual(["op_cancelled", "op_revoked"]);
  });

  test("0.10.7 T4: a materialization-failed consumed row filters as expired, never approved", () => {
    const db = openDatabase(":memory:");
    seedRequest(db, "op_clean", { status: "consumed" });
    seedRequest(db, "op_matfail", {
      status: "consumed",
      errorCode: "materialization_failed",
      errorMessage: "signing key unavailable",
    });

    const ids = (status: string) =>
      listSudoRequestRows(db, { status, limit: 50 })
        .map((row) => row.id)
        .sort();
    // The filter stays consistent with the projection: the failed row is
    // expired, the clean row approved — never the other way round.
    expect(ids("approved")).toEqual(["op_clean"]);
    expect(ids("expired")).toEqual(["op_matfail"]);
  });

  test("0.10.7 T4: the list and detail projections surface the materialization failure", () => {
    const db = openDatabase(":memory:");
    seedRequest(db, "op_clean", { status: "consumed" });
    seedRequest(db, "op_matfail", {
      status: "consumed",
      errorCode: "materialization_failed",
      errorMessage: "signing key unavailable",
    });

    const rows = listSudoRequestRows(db, { limit: 10 });
    const byId = new Map(rows.map((row) => [row.id, row]));
    const cleanRow = byId.get("op_clean");
    const failedRow = byId.get("op_matfail");
    if (cleanRow === undefined || failedRow === undefined) throw new Error("row missing");

    // A clean consumed row projects exactly as before (no regression).
    const clean = toSudoRequestListItem(cleanRow);
    expect(clean.status).toBe("approved");
    expect(clean.errorCode).toBeUndefined();
    expect(clean.errorMessage).toBeUndefined();

    // The failed row projects as expired and exposes errorCode/errorMessage.
    const failed = toSudoRequestListItem(failedRow);
    expect(failed.status).toBe("expired");
    expect(failed.errorCode).toBe("materialization_failed");
    expect(failed.errorMessage).toBe("signing key unavailable");

    // The detail read projects the same truth.
    const detailRow = getSudoRequestJoinRow(db, "op_matfail");
    if (detailRow === undefined) throw new Error("row missing");
    const record = toSudoRequestRecord(detailRow);
    expect(record.status).toBe("expired");
    expect(record.errorCode).toBe("materialization_failed");
    expect(record.errorMessage).toBe("signing key unavailable");
  });

  test("keyset pagination on (created_at, id) walks every row exactly once", () => {
    const db = openDatabase(":memory:");
    // Two rows share one timestamp: the id tiebreak must not drop either.
    seedRequest(db, "op_a", { createdAt: "2026-01-01T00:00:01.000Z" });
    seedRequest(db, "op_b", { createdAt: "2026-01-01T00:00:01.000Z" });
    seedRequest(db, "op_c", { createdAt: "2026-01-01T00:00:02.000Z" });
    seedRequest(db, "op_d", { createdAt: "2026-01-01T00:00:03.000Z" });

    const seen: string[] = [];
    let before: { createdAt: string; id: string } | undefined;
    for (let page = 0; page < 10; page += 1) {
      const rows = listSudoRequestRows(db, { limit: 2, ...(before ? { before } : {}) });
      if (rows.length === 0) break;
      seen.push(...rows.map((row) => row.id));
      const last = rows[rows.length - 1];
      if (last === undefined || rows.length < 2) break;
      before = { createdAt: last.created_at, id: last.id };
    }
    expect(seen.sort()).toEqual(["op_a", "op_b", "op_c", "op_d"]);
  });

  test("getSudoRequestJoinRow reads one row by its request id (= operation id)", () => {
    const db = openDatabase(":memory:");
    seedRequest(db, "op_1");
    insertOperation(db, { id: "op_secret", kind: "secret.plain" });
    insertSudoExecution(db, executionRow("op_secret"));
    expect(getSudoRequestJoinRow(db, "op_1")?.id).toBe("op_1");
    // A different kind is not a sudo request even with an execution row.
    expect(getSudoRequestJoinRow(db, "op_secret")).toBeUndefined();
    expect(getSudoRequestJoinRow(db, "op_missing")).toBeUndefined();
  });
});

// --- the wire projections --------------------------------------------------------------------------------

describe("the wire projections", () => {
  test("toSudoRequestListItem maps the status and bounds the args preview", () => {
    const db = openDatabase(":memory:");
    const longArg = "x".repeat(300);
    seedRequest(db, "op_1", {
      status: "waiting_human",
      execution: { args: [longArg, "tail"] },
    });
    const row = getSudoRequestJoinRow(db, "op_1");
    if (row === undefined) throw new Error("row missing");
    const item = toSudoRequestListItem(row);
    expect(item.id).toBe("op_1");
    expect(item.status).toBe("pending");
    expect(item.argsCount).toBe(2);
    expect(item.argsPreview.length).toBeLessThanOrEqual(201);
    expect(item.argsPreview.endsWith("…")).toBe(true);
    expect(item.truncated).toBe(false);
    expect(item.jti).toBeNull();
    expect(item.reportedAt).toBeNull();
  });

  test("toSudoRequestRecord adds the full argv to the list item", () => {
    const db = openDatabase(":memory:");
    seedRequest(db, "op_1", { status: "consumed", execution: { jti: "jti-1" } });
    const row = getSudoRequestJoinRow(db, "op_1");
    if (row === undefined) throw new Error("row missing");
    const record = toSudoRequestRecord(row);
    expect(record.status).toBe("approved");
    expect(record.args).toEqual(["hello", "world"]);
    expect(record.jti).toBe("jti-1");
  });

  test("parseArgsJson degrades a corrupt blob to an empty argv", () => {
    expect(parseArgsJson("not json")).toEqual([]);
    expect(parseArgsJson('["a", 1]')).toEqual([]);
    expect(parseArgsJson('["a", "b"]')).toEqual(["a", "b"]);
  });
});

// --- the gate-close cascade --------------------------------------------------------------------------------

describe("revokeActiveSudoOperations", () => {
  test("revokes only the exclave's active sudo.exec operations and returns their ids", () => {
    const db = openDatabase(":memory:");
    seedRequest(db, "op_waiting", { status: "waiting_human" });
    seedRequest(db, "op_ready", { status: "ready" });
    seedRequest(db, "op_consumed", { status: "consumed" });
    seedRequest(db, "op_other_exclave", { exclaveId: EXCLAVE_B, status: "waiting_human" });
    insertOperation(db, { id: "op_secret", kind: "secret.plain", status: "waiting_human" });

    const ids = revokeActiveSudoOperations(db, EXCLAVE_A, "2026-01-01T00:10:00.000Z");
    expect(ids.sort()).toEqual(["op_ready", "op_waiting"]);

    const status = (id: string) =>
      (db.query("SELECT status FROM operations WHERE id = ?").get(id) as { status: string }).status;
    expect(status("op_waiting")).toBe("revoked");
    expect(status("op_ready")).toBe("revoked");
    expect(status("op_consumed")).toBe("consumed");
    expect(status("op_other_exclave")).toBe("waiting_human");
    expect(status("op_secret")).toBe("waiting_human");

    // Idempotent: a second pass revokes nothing.
    expect(revokeActiveSudoOperations(db, EXCLAVE_A, "2026-01-01T00:10:00.000Z")).toEqual([]);
  });
});

describe("reconcileRevokedSudoGates", () => {
  test("closes the gate of a revoked-but-enabled exclave and revokes its active operations", () => {
    const db = openDatabase(":memory:");
    insertExclave(db, EXCLAVE_A, { revokedAt: "2026-01-01T00:00:00.000Z" });
    insertExclave(db, EXCLAVE_B); // not revoked: untouched
    seedRequest(db, "op_waiting", { exclaveId: EXCLAVE_A, status: "waiting_human" });

    const reconciled = reconcileRevokedSudoGates(db, "2026-01-01T00:10:00.000Z");
    expect(reconciled).toEqual([EXCLAVE_A]);
    expect(getExclaveSudoRow(db, EXCLAVE_A)?.sudo_enabled).toBe(0);
    expect(getExclaveSudoRow(db, EXCLAVE_B)?.sudo_enabled).toBe(1);
    const row = db.query("SELECT status FROM operations WHERE id = 'op_waiting'").get() as {
      status: string;
    };
    expect(row.status).toBe("revoked");

    // Idempotent: a second run reconciles nothing.
    expect(reconcileRevokedSudoGates(db, "2026-01-01T00:10:00.000Z")).toEqual([]);
  });
});
