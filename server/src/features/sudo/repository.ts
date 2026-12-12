import type { Database } from "bun:sqlite";
import type { SudoPolicy, SudoRequestRecord } from "@muzzle/protocol";
import type {
  ExclaveSudoRow,
  NewSudoRequestRow,
  SudoRequestRow,
  SudoRequestsCursor,
} from "./types";

/**
 * Every SQL statement of the sudo feature (the architecture test confines
 * feature SQL to `repository.ts`). The `exclaves` gate columns and the
 * `sudo_requests` audit table are the only two shapes read or written here;
 * timestamps are injected ISO strings so every transition is deterministic
 * under test, and `sudo_requests` has no foreign key — the audit outlives a
 * hard-deleted exclave, exactly like `ops_log`.
 */

/** Retention window: `sudo_requests` rows older than 30 days are pruned. */
export const SUDO_REQUESTS_RETENTION_DAYS = 30;
const SUDO_REQUESTS_RETENTION_MS = SUDO_REQUESTS_RETENTION_DAYS * 24 * 60 * 60 * 1000;

const EXCLAVE_SUDO_SELECT = `
  SELECT id, sudo_enabled, sudo_policy, sudo_allowed_bins, sudo_lease_expires_at,
         last_posture_json, last_posture_at, last_seen_at, revoked_at
  FROM exclaves
`;

const SUDO_REQUEST_SELECT = `
  SELECT id, exclave_id, session_id, idempotency_key, host_id, caller_uid, profile,
         command, exec_path, binary_sha256, args_json, cwd, reason, status,
         decision_actor, decided_at, expires_at, timeout_ms, jti, grant_payload_b64,
         grant_sig_b64, grant_expires_at, exit_code, signal, duration_ms, stdout_bytes,
         stderr_bytes, truncated, output_sha256, reported_at, created_at
  FROM sudo_requests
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
  allowedBins?: string[];
  policy?: SudoPolicy;
  leaseExpiresAt?: string | null;
}

/**
 * Applies a partial policy patch: `allowedBins` is stored as JSON (`[]`
 * denies all, `"*"` allows any), the rest are scalar columns. An empty patch
 * is a no-op, and so is an unknown exclave — UPDATE matching zero rows is not
 * an error here; the service pre-checks existence and answers 404 itself.
 *
 * `now` is the caller's clock: the `exclaves` row has no `updated_at` column
 * to stamp, but the service runs the policy patch, the grant scrub and the
 * pending revoke as one logical operation on a single timestamp — every sudo
 * write takes its clock from the caller so the three can never disagree.
 * Underscored (house convention) until a column actually stamps it.
 */
export function updateSudoPolicy(
  db: Database,
  exclaveId: string,
  patch: SudoPolicyPatch,
  _now: string,
): void {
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
  if (patch.allowedBins !== undefined) {
    sets.push("sudo_allowed_bins = ?");
    values.push(JSON.stringify(patch.allowedBins));
  }
  if (patch.leaseExpiresAt !== undefined) {
    sets.push("sudo_lease_expires_at = ?");
    values.push(patch.leaseExpiresAt);
  }
  if (sets.length === 0) return;
  values.push(exclaveId);
  db.query(`UPDATE exclaves SET ${sets.join(", ")} WHERE id = ?`).run(...values);
}

/** Persists one minted request row; `args` is stored as a JSON array. */
export function createSudoRequest(db: Database, row: NewSudoRequestRow): void {
  db.query(
    `INSERT INTO sudo_requests
      (id, exclave_id, session_id, idempotency_key, host_id, caller_uid, profile,
       command, exec_path, binary_sha256, args_json, cwd, reason, status,
       decision_actor, decided_at, expires_at, timeout_ms, jti, grant_payload_b64,
       grant_sig_b64, grant_expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    row.id,
    row.exclaveId,
    row.sessionId,
    row.idempotencyKey,
    row.hostId,
    row.callerUid,
    row.profile,
    row.command,
    row.execPath,
    row.binarySha256,
    JSON.stringify(row.args),
    row.cwd,
    row.reason,
    row.status,
    row.decisionActor,
    row.decidedAt,
    row.expiresAt,
    row.timeoutMs,
    row.jti,
    row.grantPayloadB64,
    row.grantSigB64,
    row.grantExpiresAt,
    row.createdAt,
  );
}

/**
 * The insert shape re-read as a stored row: the service builds the
 * broadcast record from memory (no post-INSERT SELECT, F42). The audit
 * columns an insert never sets read as their NULL/0 defaults.
 */
export function newRowAsStored(row: NewSudoRequestRow): SudoRequestRow {
  return {
    id: row.id,
    exclave_id: row.exclaveId,
    session_id: row.sessionId,
    idempotency_key: row.idempotencyKey,
    host_id: row.hostId,
    caller_uid: row.callerUid,
    profile: row.profile,
    command: row.command,
    exec_path: row.execPath,
    binary_sha256: row.binarySha256,
    args_json: JSON.stringify(row.args),
    cwd: row.cwd,
    reason: row.reason,
    status: row.status,
    decision_actor: row.decisionActor,
    decided_at: row.decidedAt,
    expires_at: row.expiresAt,
    timeout_ms: row.timeoutMs,
    jti: row.jti,
    grant_payload_b64: row.grantPayloadB64,
    grant_sig_b64: row.grantSigB64,
    grant_expires_at: row.grantExpiresAt,
    exit_code: null,
    signal: null,
    duration_ms: null,
    stdout_bytes: null,
    stderr_bytes: null,
    truncated: 0,
    output_sha256: null,
    reported_at: null,
    created_at: row.createdAt,
  };
}

/** The idempotency replay of one exclave's key (`(exclave_id, idempotency_key)` is unique). */
export function findSudoRequestByIdempotency(
  db: Database,
  exclaveId: string,
  key: string,
): SudoRequestRow | undefined {
  return (
    (db
      .query(`${SUDO_REQUEST_SELECT} WHERE exclave_id = ? AND idempotency_key = ?`)
      .get(exclaveId, key) as SudoRequestRow | null) ?? undefined
  );
}

/** One request scoped to its exclave: a foreign or unknown id reads as `undefined`. */
export function getSudoRequestForExclave(
  db: Database,
  exclaveId: string,
  requestId: string,
): SudoRequestRow | undefined {
  return (
    (db
      .query(`${SUDO_REQUEST_SELECT} WHERE exclave_id = ? AND id = ?`)
      .get(exclaveId, requestId) as SudoRequestRow | null) ?? undefined
  );
}

/**
 * One request by its global id — `sudo_requests.id` is the PK, so the owning
 * exclave may differ from the caller's. The cross-exclave id-conflict check
 * reads through this: a scoped lookup would miss a foreign row and let the
 * insert collide on the raw PK.
 */
export function getSudoRequestById(db: Database, id: string): SudoRequestRow | undefined {
  return (
    (db.query(`${SUDO_REQUEST_SELECT} WHERE id = ?`).get(id) as SudoRequestRow | null) ?? undefined
  );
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
 * Records the `sudo.report` audit fields and — in the same statement — wipes
 * the grant blob: a reported run has spent its one-shot grant forever, so the
 * row never carries a usable grant afterwards. The stamp is one-shot at the
 * statement level (`reported_at IS NULL` in the WHERE): a second report
 * matches zero rows instead of overwriting the first audit. When `jti` is
 * given the row must also carry that grant id (a stale report cannot land on
 * a re-minted request). Returns the updated row, or `undefined` for an
 * unknown, foreign, jti-mismatched or already-reported request.
 */
export function recordSudoReportAndScrubGrant(
  db: Database,
  exclaveId: string,
  requestId: string,
  jti: string | null,
  report: SudoReport,
  now: string,
): SudoRequestRow | undefined {
  const scope =
    jti === null
      ? "exclave_id = ? AND id = ? AND reported_at IS NULL"
      : "exclave_id = ? AND id = ? AND jti = ? AND reported_at IS NULL";
  const scopeValues: string[] = jti === null ? [exclaveId, requestId] : [exclaveId, requestId, jti];
  const result = db
    .query(
      `UPDATE sudo_requests
       SET exit_code = ?, signal = ?, duration_ms = ?, stdout_bytes = ?, stderr_bytes = ?,
           truncated = ?, output_sha256 = ?, reported_at = ?,
           grant_payload_b64 = NULL, grant_sig_b64 = NULL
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
    );
  if (result.changes === 0) return undefined;
  return getSudoRequestForExclave(db, exclaveId, requestId);
}

/**
 * The active expiry sweep: wipes the grant blobs whose `grant_expires_at` has
 * come and gone. `getNextSudoDeadlines` arms the coordinator's timer on the
 * same predicate, so an idle server runs zero queries. Returns the number of
 * rows that lost their blob.
 */
export function scrubExpiredGrants(db: Database, now: string): number {
  return db
    .query(
      `UPDATE sudo_requests
       SET grant_payload_b64 = NULL, grant_sig_b64 = NULL
       WHERE grant_payload_b64 IS NOT NULL AND grant_expires_at <= ?`,
    )
    .run(now).changes;
}

/**
 * Wipes the expired grant blobs of ONE exclave only (the lazy scrub
 * `sudo.status` runs): a status read must not touch other exclaves' rows
 * (F50).
 */
export function scrubExpiredGrantsForExclave(db: Database, exclaveId: string, now: string): number {
  return db
    .query(
      `UPDATE sudo_requests
       SET grant_payload_b64 = NULL, grant_sig_b64 = NULL
       WHERE exclave_id = ? AND grant_payload_b64 IS NOT NULL AND grant_expires_at <= ?`,
    )
    .run(exclaveId, now).changes;
}

/** Wipes every unused grant blob of one exclave (operator/policy revoke, 4403 cascade). */
export function scrubGrantsForExclave(db: Database, exclaveId: string): number {
  return db
    .query(
      `UPDATE sudo_requests
       SET grant_payload_b64 = NULL, grant_sig_b64 = NULL
       WHERE exclave_id = ? AND grant_payload_b64 IS NOT NULL`,
    )
    .run(exclaveId).changes;
}

/**
 * Revokes every `pending` request of one exclave when the gate closes: they
 * become terminal `revoked` by the system, so a later decision answers 409
 * instead of approving on a closed gate. Returns the number of rows moved.
 */
export function revokePendingForExclave(db: Database, exclaveId: string, now: string): number {
  return db
    .query(
      `UPDATE sudo_requests
       SET status = 'revoked', decision_actor = 'system', decided_at = ?
       WHERE exclave_id = ? AND status = 'pending'`,
    )
    .run(now, exclaveId).changes;
}

/**
 * The nearest live sudo deadlines: the next un-swept grant expiry (the
 * ExpiryCoordinator's single timer) and the next pending-request expiry. Both
 * are upcoming (`> now`); deadlines that already passed are swept by the
 * coordinator's `<= now` updates whenever a timer fires, and lazily by
 * `sudo.status`. Null when nothing is waiting.
 */
export function getNextSudoDeadlines(
  db: Database,
  now: string,
): {
  nextGrantExpiry: string | null;
  nextPendingExpiry: string | null;
} {
  const grant = db
    .query(
      `SELECT MIN(grant_expires_at) AS next FROM sudo_requests
       WHERE grant_payload_b64 IS NOT NULL AND grant_expires_at > ?`,
    )
    .get(now) as { next: string | null } | null;
  const pending = db
    .query(
      `SELECT MIN(expires_at) AS next FROM sudo_requests
       WHERE status = 'pending' AND expires_at > ?`,
    )
    .get(now) as { next: string | null } | null;
  return { nextGrantExpiry: grant?.next ?? null, nextPendingExpiry: pending?.next ?? null };
}

/**
 * Audit history, newest first: optional exclave/status filters plus an opaque
 * `(created_at, id)` cursor (`before`), capped by `limit`. The id tiebreaks
 * equal timestamps, so two rows sharing one millisecond cannot straddle a page
 * boundary and vanish. No COUNT — the console pages by cursor alone, like
 * every other audit surface here.
 */
export function listSudoRequestRows(
  db: Database,
  query: { exclaveId?: string; status?: string; before?: SudoRequestsCursor; limit: number },
): SudoRequestRow[] {
  const clauses: string[] = [];
  const values: Array<string | number> = [];
  if (query.exclaveId !== undefined) {
    clauses.push("exclave_id = ?");
    values.push(query.exclaveId);
  }
  if (query.status !== undefined) {
    clauses.push("status = ?");
    values.push(query.status);
  }
  if (query.before !== undefined) {
    // Keyset pagination on (created_at, id): strictly older pairs, the id
    // breaking ties at one shared timestamp.
    clauses.push("(created_at < ? OR (created_at = ? AND id < ?))");
    values.push(query.before.createdAt, query.before.createdAt, query.before.id);
  }
  values.push(query.limit);
  return db
    .query(
      `${SUDO_REQUEST_SELECT}
       ${clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : ""}
       ORDER BY created_at DESC, id DESC
       LIMIT ?`,
    )
    .all(...values) as SudoRequestRow[];
}

/**
 * Startup reconcile of the 4403 cascade (F52): an exclave whose row is
 * revoked but whose gate is still flagged enabled — a crashed run between
 * the row write and the cascade — gets its gate closed, its unused grants
 * scrubbed and its pendings revoked, in one transaction per exclave.
 * Idempotent: an already-reconciled database answers an empty list.
 * Returns the affected exclave ids (for the startup log).
 */
export function reconcileRevokedSudoGates(db: Database, now: string): string[] {
  const rows = db
    .query("SELECT id FROM exclaves WHERE revoked_at IS NOT NULL AND sudo_enabled = 1")
    .all() as Array<{ id: string }>;
  for (const row of rows) {
    db.transaction(() => {
      updateSudoPolicy(db, row.id, { enabled: false }, now);
      scrubGrantsForExclave(db, row.id);
      revokePendingForExclave(db, row.id, now);
    })();
  }
  return rows.map((row) => row.id);
}

/** Deletes audit rows older than the retention window; returns the deleted count. */
export function pruneSudoRequests(db: Database, now: string): number {
  const cutoff = new Date(Date.parse(now) - SUDO_REQUESTS_RETENTION_MS).toISOString();
  return db.query("DELETE FROM sudo_requests WHERE created_at < ?").run(cutoff).changes;
}

/**
 * The admin-wire projection of one audit row. A corrupt `args_json` blob
 * degrades to `[]` (the command/reason audit stays intact) instead of
 * throwing, matching the sudo projection in `features/exclaves`.
 */
export function toSudoRequestRecord(row: SudoRequestRow): SudoRequestRecord {
  let args: string[] = [];
  try {
    const parsed: unknown = JSON.parse(row.args_json);
    if (Array.isArray(parsed) && parsed.every((entry) => typeof entry === "string")) {
      args = parsed as string[];
    }
  } catch {
    // A corrupt args blob reads as empty; nothing else about the row is lost.
  }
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
    args,
    cwd: row.cwd,
    reason: row.reason,
    status: row.status,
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
  };
}
