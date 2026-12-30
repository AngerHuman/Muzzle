import type { Database } from "bun:sqlite";
import type { SudoPolicy, SudoRequestListItem, SudoRequestRecord } from "@muzzle/protocol";
import type { OperationStatus } from "@muzzle/protocol/operations";
import type {
  ExclaveSudoRow,
  NewSudoExecutionRow,
  SudoExecutionRow,
  SudoRequestJoinRow,
  SudoRequestsCursor,
} from "./types";

/**
 * Every SQL statement of the sudo feature (the architecture test confines
 * feature SQL to `repository.ts`).
 *
 * Since 0.10.0 PR 2 the sudo audit lifecycle lives in TWO tables: the
 * unified `operations` row (the lifecycle, the human decision, the
 * idempotency matrix — owned by `features/operations`) and the thin
 * `sudo_executions` projection (the execution context born with the
 * operation, the grant telemetry stamped at mint time, the run telemetry
 * written by `sudo.report`). The signed grant is NEVER stored anywhere. The
 * `exclaves` gate columns are the third shape read or written here.
 *
 * This repository is the one sudo-side writer of `operations` rows: the
 * gate-close cascade revokes the exclave's still-active `sudo.exec`
 * operations directly (the operations service owns every other transition).
 * Timestamps are injected ISO strings so every transition is deterministic
 * under test.
 */

// `sudo_allowed_bins` is deliberately not selected: the legacy column stays
// in the schema but v2 is allow-all, so the gate never reads a bin scope.
const EXCLAVE_SUDO_SELECT = `
  SELECT id, sudo_enabled, sudo_policy, sudo_lease_expires_at,
         last_posture_json, last_posture_at, last_seen_at, revoked_at, target
  FROM exclaves
`;

const SUDO_EXECUTION_SELECT = `
  SELECT operation_id, host_id, caller_uid, profile, command, exec_path,
         binary_sha256, args_json, cwd, reason, timeout_ms, jti, grant_expires_at,
         exit_code, signal, duration_ms, stdout_bytes, stderr_bytes, truncated,
         output_sha256, reported_at
  FROM sudo_executions
`;

/**
 * The audit projection: `operations` INNER JOIN `sudo_executions`, restricted
 * to the `sudo.exec` kind. The lifecycle columns come from `operations`; the
 * execution context and telemetry from `sudo_executions`.
 */
const SUDO_REQUEST_JOIN_SELECT = `
  SELECT o.id, o.exclave_id, o.session_id, o.status AS operation_status,
         o.error_code, o.error_message, o.created_at,
         e.host_id, e.caller_uid, e.profile, e.command, e.exec_path, e.binary_sha256,
         e.args_json, e.cwd, e.reason, e.timeout_ms, e.jti, e.grant_expires_at,
         e.exit_code, e.signal, e.duration_ms, e.stdout_bytes, e.stderr_bytes,
         e.truncated, e.output_sha256, e.reported_at
  FROM operations o
  INNER JOIN sudo_executions e ON e.operation_id = o.id
`;

/** The sudo-gate columns of one exclave; undefined when the exclave is gone. */
export function getExclaveSudoRow(db: Database, exclaveId: string): ExclaveSudoRow | undefined {
  return (
    (db.query(`${EXCLAVE_SUDO_SELECT} WHERE id = ?`).get(exclaveId) as ExclaveSudoRow | null) ??
    undefined
  );
}

/**
 * The exclaves whose sudo gate is open: enabled and not revoked — the
 * rotation-status audit population. A revoked exclave keeps its row (the gate
 * state is audit history) but stops gating anything, so it drops off this list.
 */
export function listSudoEnabledExclaveRows(db: Database): ExclaveSudoRow[] {
  return db
    .query(`${EXCLAVE_SUDO_SELECT} WHERE sudo_enabled = 1 AND revoked_at IS NULL`)
    .all() as ExclaveSudoRow[];
}

/** One patchable sudo-gate column; a field absent from the patch stays as is. */
export interface SudoPolicyPatch {
  enabled?: boolean;
  policy?: SudoPolicy;
}

/**
 * Applies a partial policy patch to the scalar gate columns. An empty patch
 * is a no-op, and so is an unknown exclave — UPDATE matching zero rows is not
 * an error here; the service pre-checks existence and answers 404 itself.
 * The legacy `sudo_allowed_bins` column is never written anymore (v2 is
 * allow-all); it stays nullable in the schema for compatibility.
 */
export function updateSudoPolicy(db: Database, exclaveId: string, patch: SudoPolicyPatch): void {
  const sets: string[] = [];
  const values: Array<string | number | null> = [];
  if (patch.enabled !== undefined) {
    sets.push("sudo_enabled = ?");
    values.push(patch.enabled ? 1 : 0);
  }
  if (patch.policy !== undefined) {
    sets.push("sudo_policy = ?");
    values.push(patch.policy);
  }
  if (sets.length === 0) return;
  values.push(exclaveId);
  db.query(`UPDATE exclaves SET ${sets.join(", ")} WHERE id = ?`).run(...values);
}

// --- sudo_executions: the execution context + telemetry projection --------------------

/**
 * Persists the execution-context row born with its operation (inside the
 * creation transaction, via the `afterInsert` hook). `jti`/`grantExpiresAt`
 * are null for an approval-gated operation (the grant is minted only at
 * claim time) and set for a sync `always` mint.
 */
export function insertSudoExecution(db: Database, row: NewSudoExecutionRow): void {
  db.query(
    `INSERT INTO sudo_executions
      (operation_id, host_id, caller_uid, profile, command, exec_path, binary_sha256,
       args_json, cwd, reason, timeout_ms, jti, grant_expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    row.operationId,
    row.hostId,
    row.callerUid,
    row.profile,
    row.command,
    row.execPath,
    row.binarySha256,
    JSON.stringify(row.args),
    row.cwd,
    row.reason,
    row.timeoutMs,
    row.jti,
    row.grantExpiresAt,
  );
}

/** One execution row by its operation id; undefined when the projection is gone. */
export function getSudoExecution(db: Database, operationId: string): SudoExecutionRow | undefined {
  return (
    (db
      .query(`${SUDO_EXECUTION_SELECT} WHERE operation_id = ?`)
      .get(operationId) as SudoExecutionRow | null) ?? undefined
  );
}

/**
 * One execution row scoped to its exclave through the operations row: a
 * foreign or unknown operation id reads as `undefined` (anti-IDOR — the same
 * answer for both, never a 403 oracle).
 */
export function getSudoExecutionForExclave(
  db: Database,
  exclaveId: string,
  operationId: string,
): SudoExecutionRow | undefined {
  return (
    (db
      .query(
        `SELECT e.operation_id, e.host_id, e.caller_uid, e.profile, e.command, e.exec_path,
                e.binary_sha256, e.args_json, e.cwd, e.reason, e.timeout_ms, e.jti,
                e.grant_expires_at, e.exit_code, e.signal, e.duration_ms, e.stdout_bytes,
                e.stderr_bytes, e.truncated, e.output_sha256, e.reported_at
         FROM sudo_executions e
         INNER JOIN operations o ON o.id = e.operation_id
         WHERE e.operation_id = ? AND o.exclave_id = ?`,
      )
      .get(operationId, exclaveId) as SudoExecutionRow | null) ?? undefined
  );
}

/**
 * The lifecycle status of one operation, scoped to the calling exclave
 * (unknown and foreign ids answer undefined — the same anti-IDOR shape as
 * the execution-row read). Feeds the `sudo.report` pre-checks; the atomic
 * guard lives in `recordSudoReport`'s WHERE.
 */
export function getSudoOperationStatus(
  db: Database,
  exclaveId: string,
  operationId: string,
): string | undefined {
  const row = db
    .query(`SELECT status FROM operations WHERE id = ? AND exclave_id = ?`)
    .get(operationId, exclaveId) as { status: string } | null;
  return row?.status;
}

/**
 * Stamps the minted grant's telemetry (`jti` + `grant_expires_at`) onto the
 * execution row — the ONLY grant material ever persisted (the envelope
 * itself rides the wire response alone). Runs at `sudo.request` time inside
 * the creation transaction for the sync `always` policy, and at
 * `operations.claim` time (post-consume) for the approval-gated path.
 * Returns the number of rows stamped.
 *
 * 0.10.7 T18 — the stamp is ONE UPDATE statement (jti + grant_expires_at
 * together), i.e. already atomic, and now carries a one-shot guard
 * (`jti IS NULL`): the claim is one-shot, so a second stamp can only be a
 * bug, and silently re-pointing the row would orphan the first grant's
 * audit trail — a re-stamp matches nothing instead (the same one-shot
 * pattern as `recordSudoReport`'s `reported_at IS NULL`). A fully atomic
 * claim+stamp is deliberately NOT attempted: the consume is owned by the
 * operations service and the materializer runs post-consume under the
 * two-phase contract (a materialize failure must never revert `consumed`),
 * so folding the stamp into the consume transaction would violate that
 * contract — see createSudoExecMaterializer.
 */
export function stampSudoExecutionGrant(
  db: Database,
  operationId: string,
  jti: string,
  grantExpiresAt: string,
): number {
  return db
    .query(
      `UPDATE sudo_executions SET jti = ?, grant_expires_at = ? WHERE operation_id = ? AND jti IS NULL`,
    )
    .run(jti, grantExpiresAt, operationId).changes;
}

/** The audit half of the request lifecycle, as `sudo.report` delivers it. */
export interface SudoReport {
  exitCode: number | null;
  signal: string | null;
  durationMs: number;
  stdoutBytes: number;
  stderrBytes: number;
  truncated: boolean;
  outputSha256: string | null;
}

/**
 * Records the `sudo.report` telemetry on the execution row. The stamp is
 * one-shot at the statement level (`reported_at IS NULL` in the WHERE): a
 * second report matches zero rows instead of overwriting the first audit.
 * The write is scoped to the calling exclave through an EXISTS on the
 * operations row (unknown and foreign ids match nothing).
 *
 * 0.10.4 T12 — the stamp now proves grant possession atomically: the row
 * must carry EXACTLY the echoed `jti` (a report that omits or guesses the
 * grant id matches nothing — `jti = ?` never matches a NULL column), and the
 * operation must be `consumed` (the grant was actually used, not merely
 * minted). A stale report cannot land on a re-minted grant. Returns the
 * number of rows updated.
 */
export function recordSudoReport(
  db: Database,
  exclaveId: string,
  operationId: string,
  jti: string,
  report: SudoReport,
  now: string,
): number {
  const scope = `operation_id = ? AND jti = ? AND reported_at IS NULL
     AND EXISTS (SELECT 1 FROM operations
                 WHERE id = operation_id AND exclave_id = ? AND status = 'consumed')`;
  const scopeValues: string[] = [operationId, jti, exclaveId];
  return db
    .query(
      `UPDATE sudo_executions
       SET exit_code = ?, signal = ?, duration_ms = ?, stdout_bytes = ?, stderr_bytes = ?,
           truncated = ?, output_sha256 = ?, reported_at = ?
       WHERE ${scope}`,
    )
    .run(
      report.exitCode,
      report.signal,
      report.durationMs,
      report.stdoutBytes,
      report.stderrBytes,
      report.truncated ? 1 : 0,
      report.outputSha256,
      now,
      ...scopeValues,
    ).changes;
}

// --- the operations-side cascade (gate close) ------------------------------------------

/** The active operations statuses a gate close revokes (mirrors the protocol list). */
const ACTIVE_OPERATION_STATUS_LIST = `'pending','waiting_human','ready'`;

/**
 * Revokes every still-active `sudo.exec` operation of one exclave when the
 * gate closes (operator revoke, policy disable, 4403 cascade, startup
 * reconcile): they become terminal `revoked` by the system, so a later claim
 * answers the deterministic terminal error instead of minting a grant on a
 * closed gate. This replaces the legacy `revokePendingForExclave` — grants
 * are never stored anymore, so there is no grant blob left to scrub.
 * Returns the affected operation ids (for the post-commit admin events and
 * the waiter wake in the service layer).
 *
 * The cascade revokes active rows regardless of `expires_at` — NULL ("no
 * expiry", the operations-plane meaning) and expired-but-unreaped rows
 * alike — matching `revokeActiveOperationsForExclave`: a gate close ends
 * every live sudo operation, whatever its remaining lifetime.
 */
export function revokeActiveSudoOperations(db: Database, exclaveId: string, now: string): string[] {
  const active = db
    .query(
      `SELECT id FROM operations
       WHERE exclave_id = ? AND kind = 'sudo.exec' AND status IN (${ACTIVE_OPERATION_STATUS_LIST})`,
    )
    .all(exclaveId) as Array<{ id: string }>;
  if (active.length === 0) return [];
  db.query(
    `UPDATE operations
     SET status = 'revoked', error_code = 'sudo_gate_closed',
         error_message = 'The sudo gate was closed before the operation completed.', updated_at = ?
     WHERE exclave_id = ? AND kind = 'sudo.exec' AND status IN (${ACTIVE_OPERATION_STATUS_LIST})`,
  ).run(now, exclaveId);
  return active.map((row) => row.id);
}

// --- the audit projection (GET /api/sudo/requests) ---------------------------------------

/**
 * The operation-status → legacy-wire-status mapping of the audit projection
 * (0.10.0 PR 2). The console contract (`SudoRequestStatus`) is unchanged;
 * the lifecycle now lives in `operations`, so the projection translates:
 *
 * | operations status        | wire status |
 * |--------------------------|-------------|
 * | pending, waiting_human   | pending     |
 * | ready                    | approved    |
 * | consumed (no error_code) | approved    |
 * | consumed + error_code    | expired     |
 * | denied                   | denied      |
 * | expired, failed          | expired     |
 * | revoked, cancelled       | revoked     |
 *
 * `ready` reads as `approved` because the human said yes and the grant is
 * one claim away; `failed` reads as `expired` because the run never happened
 * (a pre-consume gate re-check or a materialization failure); `cancelled`
 * reads as `revoked` because the operation was withdrawn before use.
 *
 * 0.10.7 T4: a `consumed` row that carries an `error_code` is a post-consume
 * materialization failure — the consume happened but the run never did, and
 * no grant or value was minted — so it projects as `expired` (like
 * `failed`), NEVER as `approved`. The status filter
 * (`legacyStatusFilterSql`) splits `consumed` on `error_code IS NULL` so the
 * filter answers exactly the rows this projection shows.
 */
export function operationStatusToLegacy(
  status: OperationStatus,
  errorCode?: string | null,
): SudoRequestListItem["status"] {
  switch (status) {
    case "pending":
    case "waiting_human":
      return "pending";
    case "ready":
      return "approved";
    case "consumed":
      return errorCode !== undefined && errorCode !== null ? "expired" : "approved";
    case "denied":
      return "denied";
    case "expired":
    case "failed":
      return "expired";
    case "revoked":
    case "cancelled":
      return "revoked";
  }
}

/** The inverse of `operationStatusToLegacy`, for the list status filter. */
const LEGACY_STATUS_TO_OPERATION_STATUSES: Record<string, readonly OperationStatus[]> = {
  pending: ["pending", "waiting_human"],
  approved: ["ready", "consumed"],
  denied: ["denied"],
  expired: ["expired", "failed"],
  revoked: ["revoked", "cancelled"],
};

/**
 * The SQL predicate of one legacy status filter. `consumed` sits in both the
 * `approved` and the `expired` mapping (0.10.7 T4): a consumed row that
 * carries an `error_code` is a post-consume materialization failure and
 * projects as `expired`, never `approved` (see `operationStatusToLegacy`), so
 * the two filters split `consumed` on `error_code IS NULL` — the filter must
 * answer exactly the rows the projection shows.
 */
function legacyStatusFilterSql(legacy: string, statuses: readonly OperationStatus[]): string {
  const list = statuses.map((status) => `'${status}'`).join(",");
  if (legacy === "approved") {
    return `(o.status IN (${list}) AND (o.status <> 'consumed' OR o.error_code IS NULL))`;
  }
  if (legacy === "expired") {
    return `(o.status IN (${list}) OR (o.status = 'consumed' AND o.error_code IS NOT NULL))`;
  }
  return `o.status IN (${list})`;
}

/**
 * Audit history, newest first: optional exclave/status filters plus an opaque
 * `(created_at, id)` cursor (`before`), capped by `limit`. The status filter
 * takes the LEGACY wire vocabulary and matches the operation statuses it maps
 * from (see `operationStatusToLegacy`). The id tiebreaks equal timestamps, so
 * two rows sharing one millisecond cannot straddle a page boundary and
 * vanish. No COUNT — the console pages by cursor alone, like every other
 * audit surface here.
 */
export function listSudoRequestRows(
  db: Database,
  query: { exclaveId?: string; status?: string; before?: SudoRequestsCursor; limit: number },
): SudoRequestJoinRow[] {
  const clauses: string[] = ["o.kind = 'sudo.exec'"];
  const values: Array<string | number> = [];
  if (query.exclaveId !== undefined) {
    clauses.push("o.exclave_id = ?");
    values.push(query.exclaveId);
  }
  if (query.status !== undefined) {
    const statuses = LEGACY_STATUS_TO_OPERATION_STATUSES[query.status];
    if (statuses !== undefined) {
      clauses.push(legacyStatusFilterSql(query.status, statuses));
    } else {
      // An unknown filter matches nothing rather than dropping the filter.
      clauses.push("1 = 0");
    }
  }
  if (query.before !== undefined) {
    // Keyset pagination on (created_at, id): strictly older pairs, the id
    // breaking ties at one shared timestamp.
    clauses.push("(o.created_at < ? OR (o.created_at = ? AND o.id < ?))");
    values.push(query.before.createdAt, query.before.createdAt, query.before.id);
  }
  values.push(query.limit);
  return db
    .query(
      `${SUDO_REQUEST_JOIN_SELECT}
       WHERE ${clauses.join(" AND ")}
       ORDER BY o.created_at DESC, o.id DESC
       LIMIT ?`,
    )
    .all(...values) as SudoRequestJoinRow[];
}

/**
 * One audit row by its request id — which IS the operation id (0.10.0 PR 2).
 * The admin detail read is unscoped by exclave (the admin role sees the whole
 * fleet), exactly like the legacy global-PK read it replaces.
 */
export function getSudoRequestJoinRow(
  db: Database,
  requestId: string,
): SudoRequestJoinRow | undefined {
  return (
    (db
      .query(`${SUDO_REQUEST_JOIN_SELECT} WHERE o.kind = 'sudo.exec' AND o.id = ?`)
      .get(requestId) as SudoRequestJoinRow | null) ?? undefined
  );
}

/**
 * Startup reconcile of the 4403 cascade: an exclave whose row is revoked but
 * whose gate is still flagged enabled — a crashed run between the row write
 * and the cascade — gets its gate closed and its still-active `sudo.exec`
 * operations revoked, in one transaction per exclave. Idempotent: an
 * already-reconciled database answers an empty list. Returns the affected
 * exclave ids (for the startup log). There is no grant scrub anymore: grants
 * are never stored (0.10.0 PR 2).
 */
export function reconcileRevokedSudoGates(db: Database, now: string): string[] {
  const rows = db
    .query("SELECT id FROM exclaves WHERE revoked_at IS NOT NULL AND sudo_enabled = 1")
    .all() as Array<{ id: string }>;
  for (const row of rows) {
    db.transaction(() => {
      updateSudoPolicy(db, row.id, { enabled: false });
      revokeActiveSudoOperations(db, row.id, now);
    })();
  }
  return rows.map((row) => row.id);
}

// --- the wire projections ------------------------------------------------------------------

/**
 * Decodes the `args_json` blob of one row. A corrupt blob degrades to `[]`
 * (the command/reason audit stays intact) instead of throwing, matching the
 * sudo projection in `features/exclaves`.
 */
export function parseArgsJson(argsJson: string): string[] {
  try {
    const parsed: unknown = JSON.parse(argsJson);
    if (Array.isArray(parsed) && parsed.every((entry) => typeof entry === "string")) {
      return parsed as string[];
    }
  } catch {
    // A corrupt args blob reads as empty; nothing else about the row is lost.
  }
  return [];
}

/** Cap for the list projection's joined-args preview: the full argv never leaves the detail read. */
const ARGS_PREVIEW_CHARS = 200;

/**
 * The admin-wire LIST projection of one audit row: the full argv is replaced
 * by `argsCount` + a bounded `argsPreview`, so a page of rows cannot carry
 * megabytes of exclave-supplied text. The status is the legacy wire vocabulary
 * the operation status maps onto (`operationStatusToLegacy`) — a `consumed`
 * row that carries an `error_code` (a post-consume materialization failure,
 * 0.10.7 T4) projects as `expired`, never `approved`, and surfaces its
 * `errorCode`/`errorMessage` so the console can tell the failure apart from
 * a clean consumption.
 */
export function toSudoRequestListItem(row: SudoRequestJoinRow): SudoRequestListItem {
  const args = parseArgsJson(row.args_json);
  const joined = args.join(" ");
  return {
    id: row.id,
    exclaveId: row.exclave_id,
    sessionId: row.session_id,
    hostId: row.host_id,
    callerUid: row.caller_uid,
    profile: row.profile,
    command: row.command,
    execPath: row.exec_path,
    binarySha256: row.binary_sha256,
    argsCount: args.length,
    argsPreview:
      joined.length > ARGS_PREVIEW_CHARS ? `${joined.slice(0, ARGS_PREVIEW_CHARS)}…` : joined,
    cwd: row.cwd,
    reason: row.reason,
    status: operationStatusToLegacy(row.operation_status, row.error_code),
    timeoutMs: row.timeout_ms,
    jti: row.jti,
    grantExpiresAt: row.grant_expires_at,
    exitCode: row.exit_code,
    signal: row.signal,
    durationMs: row.duration_ms,
    stdoutBytes: row.stdout_bytes,
    stderrBytes: row.stderr_bytes,
    truncated: row.truncated === 1,
    outputSha256: row.output_sha256,
    createdAt: row.created_at,
    reportedAt: row.reported_at,
    ...(row.error_code !== null ? { errorCode: row.error_code } : {}),
    ...(row.error_message !== null ? { errorMessage: row.error_message } : {}),
  };
}

/**
 * The admin-wire DETAIL projection of one audit row: the list item plus the
 * full `args` argv, served only for a single-request read.
 */
export function toSudoRequestRecord(row: SudoRequestJoinRow): SudoRequestRecord {
  return { ...toSudoRequestListItem(row), args: parseArgsJson(row.args_json) };
}
