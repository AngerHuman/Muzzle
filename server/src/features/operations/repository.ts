import type { Database } from "bun:sqlite";
import {
  ACTIVE_OPERATION_STATUSES,
  computeOperationRequestHash,
  OPERATION_EXPIRED_ERROR_CODE,
  OPERATION_LIMITS,
  OPERATION_STAMPED_ERROR_CODES,
  TERMINAL_OPERATION_STATUSES,
} from "@muzzle/protocol/operations";
import type { NewOperationRow, OperationRow } from "./types";

/**
 * The operations repository: every SQL statement of the feature lives here
 * (the architecture test confines feature SQL to `repository.ts`). The
 * service layer owns the state machine; this layer owns the statements,
 * including the atomic guards (`WHERE status = ... AND expires_at > ?`) that
 * make the transitions one-shot under concurrency.
 *
 * Timestamps are ISO strings (the `sudo_requests` convention); `now` always
 * arrives as a parameter so tests can drive expiry with a fake clock.
 *
 * The canonical idempotency hash is re-exported here so the feature's
 * consumers (adapters, tests) import it from one place.
 */
export { computeOperationRequestHash };

const ACTIVE_STATUS_LIST = ACTIVE_OPERATION_STATUSES.map((status) => `'${status}'`).join(",");

const ROW_COLUMNS = `
  id, exclave_id, session_id, kind, requires_approval, idempotency_key, request_hash,
  status, summary, details_json, policy_meta_json, decision_actor, decision_note,
  decided_at, error_code, error_message, created_at, updated_at, expires_at, consumed_at
`;

/** Maps a raw SQLite row to the typed `OperationRow` (status is CHECK-guarded). */
function toRow(raw: unknown): OperationRow {
  return raw as OperationRow;
}

/** Inserts one operation row; constraint violations surface as SQLiteError. */
export function insertOperation(db: Database, row: NewOperationRow): void {
  db.query(
    `INSERT INTO operations (
       id, exclave_id, session_id, kind, requires_approval, idempotency_key, request_hash,
       status, summary, details_json, policy_meta_json, decision_actor, decision_note,
       decided_at, error_code, error_message, created_at, updated_at, expires_at, consumed_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    row.id,
    row.exclaveId,
    row.sessionId,
    row.kind,
    row.requiresApproval ? 1 : 0,
    row.idempotencyKey,
    row.requestHash,
    row.status,
    row.summary,
    JSON.stringify(row.details),
    row.policyMeta === null || row.policyMeta === undefined ? null : JSON.stringify(row.policyMeta),
    row.decisionActor ?? null,
    row.decisionNote ?? null,
    row.decidedAt ?? null,
    row.errorCode ?? null,
    row.errorMessage ?? null,
    row.createdAt,
    row.updatedAt,
    row.expiresAt,
    row.consumedAt ?? null,
  );
}

/** Unscoped read by id (internal: the service always re-checks exclave scope). */
export function getOperationById(db: Database, id: string): OperationRow | undefined {
  const raw = db.query(`SELECT ${ROW_COLUMNS} FROM operations WHERE id = ?`).get(id);
  return raw === null ? undefined : toRow(raw);
}

/**
 * The anti-IDOR read: every get/wait/claim/cancel query scopes by the
 * authenticated mTLS peer exclave id. An unknown OR foreign id answers the
 * same `not_found` — never a 403 oracle.
 */
export function getOperationForExclave(
  db: Database,
  exclaveId: string,
  id: string,
): OperationRow | undefined {
  const raw = db
    .query(`SELECT ${ROW_COLUMNS} FROM operations WHERE id = ? AND exclave_id = ?`)
    .get(id, exclaveId);
  return raw === null ? undefined : toRow(raw);
}

/** The idempotency lookup: the permanent `(exclave_id, idempotency_key)` index. */
export function findOperationByIdempotency(
  db: Database,
  exclaveId: string,
  idempotencyKey: string,
): OperationRow | undefined {
  const raw = db
    .query(`SELECT ${ROW_COLUMNS} FROM operations WHERE exclave_id = ? AND idempotency_key = ?`)
    .get(exclaveId, idempotencyKey);
  return raw === null ? undefined : toRow(raw);
}

/**
 * Active (pending/waiting_human/ready) operation count for one exclave.
 * Rows past their `expires_at` are excluded even before the sweeper reaps
 * them: an expired-but-unreaped row must not transiently consume quota (and
 * rate-limit a legitimate new operation) while it awaits lazy expiry.
 */
export function countActiveOperationsForExclave(
  db: Database,
  exclaveId: string,
  nowIso: string,
): number {
  const row = db
    .query(
      `SELECT COUNT(*) AS count FROM operations
       WHERE exclave_id = ? AND status IN (${ACTIVE_STATUS_LIST})
         AND (expires_at IS NULL OR expires_at > ?)`,
    )
    .get(exclaveId, nowIso) as { count: number };
  return row.count;
}

/**
 * Active operation count across the whole Hub; same expired-row exclusion as
 * the per-exclave count (see countActiveOperationsForExclave).
 */
export function countActiveOperationsGlobal(db: Database, nowIso: string): number {
  const row = db
    .query(
      `SELECT COUNT(*) AS count FROM operations
       WHERE status IN (${ACTIVE_STATUS_LIST}) AND (expires_at IS NULL OR expires_at > ?)`,
    )
    .get(nowIso) as { count: number };
  return row.count;
}

/**
 * Lazy expiry of one row: an active operation past its `expires_at` becomes
 * `expired` (with the stable error code) exactly once — the `WHERE status IN
 * (active) AND expires_at <= ?` guard makes a concurrent sweeper a no-op.
 * Returns the number of rows transitioned (0 or 1).
 */
export function expireOperationIfDue(db: Database, id: string, nowIso: string): number {
  return db
    .query(
      `UPDATE operations
       SET status = 'expired', error_code = ?, error_message = ?, updated_at = ?
       WHERE id = ? AND status IN (${ACTIVE_STATUS_LIST})
         AND expires_at IS NOT NULL AND expires_at <= ?`,
    )
    .run(OPERATION_EXPIRED_ERROR_CODE, "Operation expired before it completed.", nowIso, id, nowIso)
    .changes;
}

/**
 * The 15 s sweeper's pass: every active row past its `expires_at` becomes
 * `expired`. Returns the ids transitioned so the caller can wake their
 * waiters after the commit.
 */
export function expireDueOperations(db: Database, nowIso: string): string[] {
  const due = db
    .query(
      `SELECT id FROM operations
       WHERE status IN (${ACTIVE_STATUS_LIST}) AND expires_at IS NOT NULL AND expires_at <= ?`,
    )
    .all(nowIso) as { id: string }[];
  if (due.length === 0) return [];
  db.query(
    `UPDATE operations
     SET status = 'expired', error_code = ?, error_message = ?, updated_at = ?
     WHERE status IN (${ACTIVE_STATUS_LIST}) AND expires_at IS NOT NULL AND expires_at <= ?`,
  ).run(OPERATION_EXPIRED_ERROR_CODE, "Operation expired before it completed.", nowIso, nowIso);
  return due.map((row) => row.id);
}

/**
 * The atomic one-shot claim: `ready → consumed` only while unexpired, scoped
 * to the calling exclave. The expiry predicate matches cancel/lazyExpire
 * (`expires_at IS NULL OR expires_at > ?`): a ready row with no expiry is
 * claimable, an expired one is not. `changes === 1` is the single winner;
 * any other outcome (already consumed, expired, foreign) changes nothing.
 */
export function claimOperationAtomic(
  db: Database,
  exclaveId: string,
  id: string,
  nowIso: string,
): number {
  return db
    .query(
      `UPDATE operations
       SET status = 'consumed', consumed_at = ?, updated_at = ?
       WHERE id = ? AND exclave_id = ? AND status = 'ready'
         AND (expires_at IS NULL OR expires_at > ?)`,
    )
    .run(nowIso, nowIso, id, exclaveId, nowIso).changes;
}

/**
 * The atomic cancel: an active, unexpired row of the calling exclave becomes
 * `cancelled`. Terminal rows are untouched — the service maps them to the
 * deterministic terminal error after a zero-change write.
 */
export function cancelOperationAtomic(
  db: Database,
  exclaveId: string,
  id: string,
  nowIso: string,
): number {
  return db
    .query(
      `UPDATE operations
       SET status = 'cancelled', updated_at = ?
       WHERE id = ? AND exclave_id = ? AND status IN (${ACTIVE_STATUS_LIST})
         AND (expires_at IS NULL OR expires_at > ?)`,
    )
    .run(nowIso, id, exclaveId, nowIso).changes;
}

/**
 * The pre-consume failure transition (final review C6 phase 1): `ready →
 * failed` with the error stamped, guarded by `WHERE status = 'ready'` so a
 * concurrent claim wins instead of being overwritten.
 */
export function markOperationFailed(
  db: Database,
  id: string,
  errorCode: string,
  errorMessage: string,
  nowIso: string,
): number {
  return db
    .query(
      `UPDATE operations
       SET status = 'failed', error_code = ?, error_message = ?, updated_at = ?
       WHERE id = ? AND status = 'ready'`,
    )
    .run(errorCode, errorMessage, nowIso, id).changes;
}

/**
 * The post-consume error stamp (final review C6 phase 3): records a
 * materialization failure on the consumed row WITHOUT changing its status —
 * `consumed` is strictly terminal.
 */
export function stampOperationError(
  db: Database,
  id: string,
  errorCode: string,
  errorMessage: string,
  nowIso: string,
): void {
  db.query(
    `UPDATE operations SET error_code = ?, error_message = ?, updated_at = ? WHERE id = ?`,
  ).run(errorCode, errorMessage, nowIso, id);
}

/**
 * Generic status transition guarded by the expected current statuses — the
 * state machine's transactional step (e.g. `waiting_human → ready` on an
 * approval, PR 2). Returns the number of rows transitioned.
 */
export function transitionOperationStatus(
  db: Database,
  id: string,
  from: readonly string[],
  to: string,
  set: {
    decisionActor?: string | null;
    decisionNote?: string | null;
    decidedAt?: string | null;
    expiresAt?: string | null;
    errorCode?: string | null;
    errorMessage?: string | null;
  },
  nowIso: string,
): number {
  const fromList = from.map((status) => `'${status}'`).join(",");
  return db
    .query(
      `UPDATE operations
       SET status = ?, decision_actor = ?, decision_note = ?, decided_at = ?,
           expires_at = ?, error_code = ?, error_message = ?, updated_at = ?
       WHERE id = ? AND status IN (${fromList})`,
    )
    .run(
      to,
      set.decisionActor ?? null,
      set.decisionNote ?? null,
      set.decidedAt ?? null,
      set.expiresAt ?? null,
      set.errorCode ?? null,
      set.errorMessage ?? null,
      nowIso,
      id,
    ).changes;
}

/**
 * The atomic approve (0.10.0 PR 2, final review C5): `waiting_human → ready`
 * in ONE statement that also resets `expires_at` to the claim TTL, guarded by
 * `status = 'waiting_human' AND expires_at > now` so a race with the expiry
 * sweeper or a concurrent decide can never resurrect an expired row.
 * `changes === 1` is the single winner; anything else is a conflict the
 * service maps to the current status. Note `expires_at > ?` already excludes
 * NULL expiries (NULL comparisons are not true).
 */
export function approveOperationAtomic(
  db: Database,
  id: string,
  set: { actor: string; note: string | null; decidedAt: string; expiresAt: string },
  nowIso: string,
): number {
  return db
    .query(
      `UPDATE operations
       SET status = 'ready', decided_at = ?, decision_actor = ?, decision_note = ?,
           expires_at = ?, updated_at = ?
       WHERE id = ? AND status = 'waiting_human' AND expires_at > ?`,
    )
    .run(set.decidedAt, set.actor, set.note, set.expiresAt, nowIso, id, nowIso).changes;
}

/**
 * The atomic deny (0.10.0 PR 2): `waiting_human → denied` under the same
 * unexpired guard as the approve. `changes === 1` is the single winner.
 */
export function denyOperationAtomic(
  db: Database,
  id: string,
  set: { actor: string; note: string | null; decidedAt: string },
  nowIso: string,
): number {
  return db
    .query(
      `UPDATE operations
       SET status = 'denied', decided_at = ?, decision_actor = ?, decision_note = ?,
           updated_at = ?
       WHERE id = ? AND status = 'waiting_human' AND expires_at > ?`,
    )
    .run(set.decidedAt, set.actor, set.note, nowIso, id, nowIso).changes;
}

/**
 * The atomic expiry extension (HITP Phase 1 PR 3): moves a `waiting_human`
 * row's `expires_at` to a new deadline in ONE guarded statement —
 * `WHERE status = 'waiting_human' AND expires_at > now` — so a terminal row
 * or a row that already expired is NEVER revived (a takeover claim must not
 * resurrect an operation the sweeper already reaped). `changes === 1` is
 * the single winner; anything else means the row left the extendable state
 * and the caller re-reads the honest current status.
 */
export function extendOperationExpiryAtomic(
  db: Database,
  id: string,
  newExpiresAtIso: string,
  nowIso: string,
): number {
  return db
    .query(
      `UPDATE operations
       SET expires_at = ?, updated_at = ?
       WHERE id = ? AND status = 'waiting_human' AND expires_at > ?`,
    )
    .run(newExpiresAtIso, nowIso, id, nowIso).changes;
}

/**
 * The exclave-revocation cascade: every active operation of the exclave
 * becomes `revoked` in one statement. Returns the affected ids so the caller
 * can wake their waiters AFTER the commit.
 */
export function revokeActiveOperationsForExclave(
  db: Database,
  exclaveId: string,
  nowIso: string,
): string[] {
  const active = db
    .query(`SELECT id FROM operations WHERE exclave_id = ? AND status IN (${ACTIVE_STATUS_LIST})`)
    .all(exclaveId) as { id: string }[];
  if (active.length === 0) return [];
  db.query(
    `UPDATE operations
     SET status = 'revoked', updated_at = ?, error_code = ?, error_message = ?
     WHERE exclave_id = ? AND status IN (${ACTIVE_STATUS_LIST})`,
  ).run(
    nowIso,
    OPERATION_STAMPED_ERROR_CODES.exclaveRevoked,
    "The exclave was revoked.",
    exclaveId,
  );
  return active.map((row) => row.id);
}

/**
 * The 30-day retention prune — TERMINAL ROWS ONLY. Active rows
 * (pending/waiting_human/ready) are never pruned, however old: an active
 * operation must reach its own `expires_at` through lazy expiry or the
 * sweeper, and pruning it would free its idempotency key early. Returns the
 * number of rows deleted.
 */
export function pruneTerminalOperations(db: Database, cutoffIso: string): number {
  return db
    .query(
      `DELETE FROM operations
       WHERE status NOT IN (${ACTIVE_STATUS_LIST}) AND created_at < ?`,
    )
    .run(cutoffIso).changes;
}

/** The retention cutoff for one `now` (epoch ms). */
export function retentionCutoffIso(nowMs: number): string {
  return new Date(nowMs - OPERATION_LIMITS.retentionMs).toISOString();
}

// Re-exported for the service's status checks (single source: the protocol).
export { ACTIVE_OPERATION_STATUSES, TERMINAL_OPERATION_STATUSES };
