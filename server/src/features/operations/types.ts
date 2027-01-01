import type { Database } from "bun:sqlite";
import type { AdminEvent, AdminOperationProjection } from "@muzzle/protocol/admin";
import type {
  OperationErrorCode,
  OperationKind,
  OperationSnapshot,
  OperationStatus,
} from "@muzzle/protocol/operations";
import type { ServerConfig } from "../../core/config";
import type { WaiterHub } from "./waiter";

/**
 * The operations domain types: the error vocabulary every layer answers with,
 * the row shapes the repository reads and writes, the materializer extension
 * seam PR 2/3 adapters plug into, and the dependency bag the domain service is
 * composed from. Pure types and one error class — no SQL, no transport.
 */

/**
 * The feature's single error type: a code for the wire error matrix, a human
 * message, and machine-readable `details` (e.g. `{ reason: "idempotency_mismatch",
 * operationId }`). Ops maps it to its own frame; nothing else throws it
 * mid-flow.
 */
export class OperationsError extends Error {
  constructor(
    readonly code: OperationErrorCode,
    message: string,
    readonly details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "OperationsError";
  }
}

/** One row of `operations`, exactly as SQLite stores it (`requires_approval` is 0/1). */
export interface OperationRow {
  id: string;
  exclave_id: string;
  session_id: string | null;
  kind: string;
  requires_approval: number;
  idempotency_key: string | null;
  request_hash: string;
  status: OperationStatus;
  summary: string;
  details_json: string;
  policy_meta_json: string | null;
  decision_actor: string | null;
  decision_note: string | null;
  decided_at: string | null;
  error_code: string | null;
  error_message: string | null;
  created_at: string;
  updated_at: string;
  expires_at: string | null;
  consumed_at: string | null;
}

/** The insert shape of `insertOperation`. */
export interface NewOperationRow {
  id: string;
  exclaveId: string;
  sessionId: string | null;
  kind: OperationKind;
  requiresApproval: boolean;
  idempotencyKey: string | null;
  requestHash: string;
  status: OperationStatus;
  summary: string;
  details: Record<string, unknown>;
  policyMeta?: Record<string, unknown> | null;
  decisionActor?: string | null;
  decisionNote?: string | null;
  decidedAt?: string | null;
  errorCode?: string | null;
  errorMessage?: string | null;
  createdAt: string;
  updatedAt: string;
  expiresAt: string | null;
  consumedAt?: string | null;
}

/**
 * What a capability adapter (PR 2 sudo/secrets, PR 3 browser) registers per
 * kind so `operations.claim` can materialize the artifact without the
 * operations service knowing any capability's business. PR 1 registers no
 * production materializer: a ready operation of an unregistered kind fails
 * closed with `operation_unsupported` and is NOT consumed.
 *
 * The two-phase claim contract (final review C6):
 * 1. `beforeConsume` runs BEFORE the atomic consume — pre-consume TOCTOU
 *    checks (ownership, revocation, policy). Throwing an `OperationsError`
 *    with code `operation_failed` transitions the row `ready → failed`
 *    atomically and answers `operation_failed`; any other throw leaves the
 *    row `ready`.
 * 2. The service then performs the atomic one-shot consume
 *    (`UPDATE ... WHERE status = 'ready' AND expires_at > now`, changes === 1).
 * 3. `materialize` runs AFTER the consume. Its result rides back next to
 *    `operationId`/`kind`. A failure here NEVER reverts `consumed`; the
 *    service optionally stamps `error_code`/`error_message` onto the consumed
 *    row and answers `operation_failed`.
 */
export interface OperationMaterializer {
  /** The operation kind this materializer serves (e.g. "sudo.exec"). */
  readonly kind: string;
  /** Pre-consume TOCTOU checks; may throw to fail the claim before consuming. */
  beforeConsume?(ctx: OperationMaterializerContext): Promise<void>;
  /** Post-consume materialization; the returned record merges into the claim result. */
  materialize(ctx: OperationMaterializerContext): Promise<Record<string, unknown>>;
}

/** What a materializer sees about the operation being claimed. */
export interface OperationMaterializerContext {
  /** The operation row, re-read after the atomic consume. */
  readonly operation: OperationRow;
  /** The authenticated mTLS peer exclave id (the row's exclave_id). */
  readonly exclaveId: string;
  /** The Hub-enforced op-deadline abort signal, when the transport attached one. */
  readonly signal?: AbortSignal;
}

/** The per-kind materializer registry (the PR 2/3 extension seam). */
export class OperationMaterializerRegistry {
  private readonly byKind = new Map<string, OperationMaterializer>();

  register(materializer: OperationMaterializer): void {
    this.byKind.set(materializer.kind, materializer);
  }

  resolve(kind: string): OperationMaterializer | undefined {
    return this.byKind.get(kind);
  }
}

/**
 * Everything the operations domain service is composed from: the database,
 * the server config, the in-process waiter hub (supersede-previous single
 * slot per operationId), the materializer registry, and an injectable clock
 * (tests drive expiry with a fake clock; production defaults to Date.now).
 *
 * 0.10.0 PR 2 adds the admin event plane: `adminEvents` + `projectOperation`
 * turn the service's state transitions into bounded value-free
 * `operation.updated` admin events. Both are optional — a deps bag without
 * them emits nothing (PR 1 tests, headless uses).
 */
export interface OperationsServiceDeps {
  db: Database;
  config: ServerConfig;
  hub: WaiterHub;
  materializers?: OperationMaterializerRegistry;
  /** Injectable clock in epoch ms; defaults to Date.now. */
  now?: () => number;
  /** The admin event sink; transitions broadcast through it when set. */
  adminEvents?: { broadcast(event: AdminEvent): void };
  /** The bounded value-free admin projection of one row (PR 2 approvals feature). */
  projectOperation?: (row: OperationRow) => AdminOperationProjection;
  /**
   * Optional post-cancel hook (HITP Phase 1 PR 3): fired by the operations
   * wire handler AFTER a successful `operations.cancel`, with the cancelled
   * row's snapshot, so a capability adapter (the browser takeover state
   * machine) can release its own live state. The hook runs after the cancel
   * committed; it must not re-cancel the row. Absent means no adapter
   * reacts (PR 1/2 deps bags, headless uses).
   */
  onOperationCancelled?: (snapshot: OperationSnapshot) => void;
}

/** The validated input of `createOperation` (the adapter-facing creation seam). */
export interface CreateOperationInput {
  exclaveId: string;
  sessionId: string | null;
  kind: OperationKind;
  requiresApproval: boolean;
  /** The idempotency key; absent means no dedupe (every call creates a row). */
  idempotencyKey?: string | null;
  /**
   * The canonical request payload for `computeOperationRequestHash` — already
   * normalized by the caller (legacy fallback fields like `requestId`
   * excluded), so a retry hashes identically.
   */
  requestPayload: unknown;
  summary: string;
  /** Sanitized non-secret metadata only — never payloads, secrets or grants. */
  details?: Record<string, unknown>;
  /**
   * The policy evaluator's `policyMeta` (0.10.0 PR 2 review S2), persisted to
   * `operations.policy_meta_json`. NULL for the static 0.10.0 evaluator — the
   * column is the reserved hook for a future risk-scoring evaluator.
   */
  policyMeta?: Record<string, unknown> | null;
  /**
   * The initial status: "pending" (sync fast-path), "waiting_human"
   * (approval-gated) or "consumed" (0.10.0 PR 2 sync `always` sudo: the
   * operation is born terminal, grant minted and returned in the same
   * request). A "consumed" insert never holds an active-quota slot.
   */
  initialStatus?: "pending" | "waiting_human" | "consumed";
  /** Wait TTL in ms; defaults to OPERATION_LIMITS.defaultWaitTtlMs, clamped to its bounds. */
  waitTtlMs?: number;
  decisionActor?: string | null;
  decisionNote?: string | null;
  /** The consume timestamp for a "consumed" initial status; defaults to now. */
  consumedAt?: string | null;
  /**
   * Runs INSIDE the creation transaction, after the operations row is
   * inserted and re-read (0.10.0 PR 2): the adapter writes its projection
   * rows here (e.g. the sudo_executions row) so the operation and its
   * projection are born in one transaction. Throws roll the whole creation
   * back.
   */
  afterInsert?(operation: OperationRow): void;
}

/** The outcome of `createOperation`: the row plus whether it was just minted. */
export interface CreateOperationOutcome {
  operation: OperationRow;
  /** False when an idempotent replay returned the existing active row. */
  created: boolean;
}

/** The human decision of `decideOperation` (0.10.0 PR 2 admin approvals). */
export type OperationDecision = "approve" | "deny";

/** The validated input of `decideOperation`. */
export interface DecideOperationInput {
  operationId: string;
  decision: OperationDecision;
  /** The decision actor (e.g. the admin user name); stored as decision_actor. */
  actor: string;
  /** The optional human note; stored as decision_note. */
  note?: string | null;
}

/** Re-exported so feature consumers read the snapshot shape from one place. */
export type { OperationSnapshot };
