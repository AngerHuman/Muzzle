import type { Database } from "bun:sqlite";
import { keysetBeforeClause } from "../../core/pagination";
import type { OperationRow } from "../operations";

/**
 * Every SQL statement of the approvals feature lives here (the architecture
 * test confines feature SQL to `repository.ts`). The feature reads the
 * unified `operations` table (owned by `features/operations`) plus the thin
 * `sudo_executions` projection (owned by the sudo adapter) — it writes
 * nothing of its own: every state change goes through the operations
 * service (`decideOperation`), so the state machine stays the single owner
 * of the lifecycle.
 *
 * The list reads LEFT JOIN `sudo_executions` so one page of rows carries the
 * args blob the bounded admin projection needs without an N+1 query per row.
 * Timestamps are ISO strings; the keyset cursor is the `(created_at, id)`
 * pair, exactly like every other audit surface here.
 */

/** One `operations` row plus the joined sudo args blob (null when absent). */
export interface ApprovalListRow extends OperationRow {
  sudo_args_json: string | null;
}

const OPERATION_COLUMNS = `
  o.id, o.exclave_id, o.session_id, o.kind, o.requires_approval, o.idempotency_key,
  o.request_hash, o.status, o.summary, o.details_json, o.policy_meta_json,
  o.decision_actor, o.decision_note, o.decided_at, o.error_code, o.error_message,
  o.created_at, o.updated_at, o.expires_at, o.consumed_at
`;

const APPROVAL_SELECT = `
  SELECT ${OPERATION_COLUMNS}, s.args_json AS sudo_args_json
  FROM operations o
  LEFT JOIN sudo_executions s ON s.operation_id = o.id
`;

/** The keyset cursor boundary of one page: strictly older `(created_at, id)` pairs. */
export interface ApprovalsCursorRow {
  createdAt: string;
  id: string;
}

/**
 * One page of the approval queue/history, newest first: `requires_approval = 1`
 * rows, an optional status filter, an optional `(created_at, id)` cursor, capped
 * by `limit`. The id tiebreaks equal timestamps, so two rows sharing one
 * millisecond cannot straddle a page boundary and vanish. No COUNT — the
 * console pages by cursor alone.
 */
export function listApprovalRows(
  db: Database,
  query: { status?: string; before?: ApprovalsCursorRow; limit: number },
): ApprovalListRow[] {
  const clauses: string[] = ["o.requires_approval = 1"];
  const values: Array<string | number> = [];
  if (query.status !== undefined) {
    clauses.push("o.status = ?");
    values.push(query.status);
  }
  if (query.before !== undefined) {
    // 0.10.12 (DRY-02): the keyset clause is the shared core/pagination contract.
    const { clause, values: beforeValues } = keysetBeforeClause(
      "o.created_at",
      "o.id",
      query.before,
    );
    clauses.push(clause);
    values.push(...beforeValues);
  }
  values.push(query.limit);
  return db
    .query(
      `${APPROVAL_SELECT}
       WHERE ${clauses.join(" AND ")}
       ORDER BY o.created_at DESC, o.id DESC
       LIMIT ?`,
    )
    .all(...values) as ApprovalListRow[];
}

/**
 * The snapshot's pending-approval queue: the `waiting_human` +
 * `requires_approval = 1` rows, newest first, capped by `limit`. Expired but
 * not yet swept rows still read `waiting_human` here for at most one sweeper
 * interval; the decide path's atomic `expires_at > now` guard refuses them
 * (409), so a stale row can never be approved from this list.
 */
export function listPendingApprovalRows(db: Database, limit: number): ApprovalListRow[] {
  return db
    .query(
      `${APPROVAL_SELECT}
       WHERE o.requires_approval = 1 AND o.status = 'waiting_human'
       ORDER BY o.created_at DESC, o.id DESC
       LIMIT ?`,
    )
    .all(limit) as ApprovalListRow[];
}

/**
 * The `args_json` blob of one operation's sudo projection, or null when the
 * operation has no `sudo_executions` row (non-sudo kinds, or a sudo row not
 * yet written). The bounded admin projection reads ONLY this blob — never the
 * operation's `details_json` — so the full argv cannot leak onto the admin
 * wire even if an adapter stored it there.
 */
export function getSudoExecutionArgsJson(db: Database, operationId: string): string | null {
  const row = db
    .query("SELECT args_json FROM sudo_executions WHERE operation_id = ?")
    .get(operationId) as { args_json: string } | null;
  return row === null ? null : row.args_json;
}
