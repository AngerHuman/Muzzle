import type { Database } from "bun:sqlite";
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
 */
export interface OperationsServiceDeps {
  db: Database;
  config: ServerConfig;
  hub: WaiterHub;
  materializers?: OperationMaterializerRegistry;
  /** Injectable clock in epoch ms; defaults to Date.now. */
  now?: () => number;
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
  /** The initial status: "pending" (sync fast-path) or "waiting_human". */
  initialStatus?: "pending" | "waiting_human";
  /** Wait TTL in ms; defaults to OPERATION_LIMITS.defaultWaitTtlMs, clamped to its bounds. */
  waitTtlMs?: number;
  decisionActor?: string | null;
  decisionNote?: string | null;
}

/** The outcome of `createOperation`: the row plus whether it was just minted. */
export interface CreateOperationOutcome {
  operation: OperationRow;
  /** False when an idempotent replay returned the existing active row. */
  created: boolean;
}

/** Re-exported so feature consumers read the snapshot shape from one place. */
export type { OperationSnapshot };
