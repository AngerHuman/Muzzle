import type { Database } from "bun:sqlite";
import type { AdminOperationProjection, ApprovalsListResponse } from "@muzzle/protocol/admin";
import type { OperationSnapshot } from "@muzzle/protocol/operations";
import { pageWithNextCursor } from "../../core/pagination";
import {
  decideOperation,
  getOperationById,
  type OperationDecision,
  type OperationsServiceDeps,
  rowToSnapshot,
} from "../operations";
import { projectApprovalRow } from "./projection";
import { listApprovalRows, listPendingApprovalRows } from "./repository";
import { type ApprovalsQuery } from "./validation";

/**
 * The approvals domain service (0.10.0 PR 2): the admin reads of the unified
 * approval queue and the human decision, composed from the operations
 * service. It holds no SQL of its own — every read goes through
 * `repository.ts` (or the operations repository via its barrel) and the only
 * write, the decide, is delegated to `decideOperation` so the state machine
 * stays the single owner of the lifecycle and its atomic guards.
 *
 * The admin surface is deliberately unscoped by exclave: the admin role sees
 * the whole fleet (like every other admin read here), and the wire-side
 * anti-IDOR scoping lives in the operations service, not here.
 */

/** The composition bag: the database plus the operations service deps the decide delegates to. */
export interface ApprovalsServiceDeps {
  db: Database;
  operations: OperationsServiceDeps;
}

/** The validated input of `decideApproval`. */
export interface DecideApprovalInput {
  operationId: string;
  decision: OperationDecision;
  /** The decision actor (the admin user name); stored as decision_actor. */
  actor: string;
  /** The optional human note; stored as decision_note. */
  note?: string | null;
}

/**
 * One page of the approval queue/history (`GET /api/approvals`): the
 * `requires_approval = 1` rows projected through the bounded value-free
 * admin projection, newest first, with an opaque `(created_at, id)` cursor.
 * Fetches limit+1 to learn whether another page exists: the cursor is only
 * sent when the list actually continues past this page, so an exactly-full
 * last page answers `nextBefore: null`.
 */
export function listApprovals(
  deps: ApprovalsServiceDeps,
  query: ApprovalsQuery,
): ApprovalsListResponse {
  const rows = listApprovalRows(deps.db, { ...query, limit: query.limit + 1 });
  // 0.10.12 (DRY-02): the limit+1 split and next-cursor derivation are the
  // shared core/pagination contract.
  const { page, nextCursor } = pageWithNextCursor(rows, query.limit, (row) => ({
    createdAt: row.created_at,
    id: row.id,
  }));
  const approvals = page.map(projectApprovalRow);
  return { approvals, nextBefore: nextCursor };
}

/**
 * The snapshot's pending-approval queue (the `AdminBus` seam): the
 * `waiting_human` + `requires_approval = 1` rows through the same bounded
 * projection, capped by the caller. The bus additionally byte-caps the
 * assembled array against the admin frame budget.
 */
export function listPendingApprovals(
  deps: ApprovalsServiceDeps,
  limit: number,
): AdminOperationProjection[] {
  return listPendingApprovalRows(deps.db, limit).map(projectApprovalRow);
}

/**
 * The single-operation detail read (`GET /api/approvals/:id`): the full
 * `OperationSnapshot` of the operations wire (value-free metadata only —
 * `details` is the sanitized blob the creating adapter stored). Unknown id →
 * null; the route answers 404. Not filtered by `requires_approval`: this is
 * the admin's operation detail read, and the decide answer returns the same
 * shape for the row it just transitioned.
 */
export function getApprovalSnapshot(db: Database, operationId: string): OperationSnapshot | null {
  const row = getOperationById(db, operationId);
  return row === undefined ? null : rowToSnapshot(row);
}

/**
 * The human decision (`POST /api/approvals/:id/decide`): delegates to the
 * operations service's `decideOperation` — the atomic guarded
 * `waiting_human → ready` (approve, `expires_at` reset to the claim TTL in
 * the same statement) or `waiting_human → denied` (deny). A lost race or an
 * expired row answers `OperationsError("operation_conflict")` with the
 * current status (the route maps it to 409); an unknown id answers
 * `not_found` (404). Returns the updated snapshot.
 */
export function decideApproval(
  deps: ApprovalsServiceDeps,
  input: DecideApprovalInput,
): OperationSnapshot {
  const updated = decideOperation(deps.operations, {
    operationId: input.operationId,
    decision: input.decision,
    actor: input.actor,
    note: input.note ?? null,
  });
  return rowToSnapshot(updated);
}
