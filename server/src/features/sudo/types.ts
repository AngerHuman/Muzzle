import type { Database } from "bun:sqlite";
import type { AdminEvent, ExclaveRecord, SudoPolicy, SudoRequestRecord } from "@muzzle/protocol";
import type { OperationStatus } from "@muzzle/protocol/operations";
import type { ServerConfig } from "../../core/config";
import type { ExclaveEventPort } from "../../core/ops";
import type { CapabilityPolicyEvaluator } from "../approvals";
import type { OperationsServiceDeps } from "../operations";
import type { ExecdDistribution } from "./execd-dist";
import type { SudoGrantSigner } from "./signing";

/**
 * The sudo gate's domain types: the error vocabulary every layer answers with,
 * the row shapes the repository reads and writes, and the dependency bag the
 * domain service is composed from. Pure types and one error class — no SQL,
 * no transport.
 *
 * Since 0.10.0 PR 2 the sudo audit lifecycle lives in the unified
 * `operations` table plus the thin `sudo_executions` projection (execution
 * context + telemetry); the signed grant is never stored. The row shapes
 * below reflect that storage.
 */

/**
 * The audit history's paging cursor: the `(created_at, id)` pair of a page's
 * last row, carried as opaque base64url JSON. The id is the tiebreaker —
 * `created_at` has millisecond resolution and two requests can share one
 * timestamp, so a timestamp-only cursor would drop or duplicate the boundary
 * row on every page break. It lives in `types.ts` (not `validation.ts`) so
 * the repository layer can read it without importing the validation layer.
 */
export interface SudoRequestsCursor {
  createdAt: string;
  id: string;
}

/** Every error code the sudo feature can answer with (the op/REST error matrix). */
export type SudoErrorCode =
  | "bad_request"
  | "not_found"
  | "sudo_unavailable"
  | "sudo_disabled"
  | "sudo_expired"
  | "approval_required_upgrade_client"
  | "server_error";

/**
 * The feature's single error type: a code for the wire error matrix (and its
 * `retryable` flag), a human message, and machine-readable `details` (e.g.
 * `{ reason: "scope", scope: "sudo_bins" }`). Ops and REST map it to their
 * own frames; nothing else throws it mid-flow.
 *
 * `approval_required_upgrade_client` (0.10.0 PR 2) is the fail-closed answer
 * when the caller's HELLO capabilities lack `operations.v1` but the exclave's
 * sudo policy gates the request behind a human approval — an old client
 * could never claim the operation, so the request is refused up front
 * instead of parking a forever-waiting row.
 */
export class SudoError extends Error {
  constructor(
    readonly code: SudoErrorCode,
    message: string,
    readonly details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "SudoError";
  }
}

/**
 * One row of `sudo_executions`, exactly as SQLite stores it (`truncated` is
 * 0/1). The execution context is written when the operation is created; the
 * grant telemetry (`jti`, `grant_expires_at`) is stamped when the grant is
 * minted (at `sudo.request` time for the sync `always` policy, at
 * `operations.claim` time for the approval-gated path); the run telemetry is
 * written by `sudo.report`. The signed grant itself is NEVER stored here.
 */
export interface SudoExecutionRow {
  operation_id: string;
  host_id: string;
  caller_uid: number;
  profile: string | null;
  command: string;
  exec_path: string;
  binary_sha256: string;
  args_json: string;
  cwd: string;
  reason: string;
  timeout_ms: number;
  jti: string | null;
  grant_expires_at: string | null;
  exit_code: number | null;
  signal: string | null;
  duration_ms: number | null;
  stdout_bytes: number | null;
  stderr_bytes: number | null;
  truncated: number;
  output_sha256: string | null;
  reported_at: string | null;
}

/** The insert shape of `insertSudoExecution`; `args` is stored as a JSON array. */
export interface NewSudoExecutionRow {
  operationId: string;
  hostId: string;
  callerUid: number;
  profile: string | null;
  command: string;
  execPath: string;
  binarySha256: string;
  args: string[];
  cwd: string;
  reason: string;
  timeoutMs: number;
  jti: string | null;
  grantExpiresAt: string | null;
}

/**
 * The `operations` INNER JOIN `sudo_executions` projection row the audit
 * reads serve (`GET /api/sudo/requests`). `operation_status` is the
 * operations lifecycle status; the wire status is the legacy sudo vocabulary
 * it maps onto (`operationStatusToLegacy` in `repository.ts`, mapping
 * documented there). `error_code`/`error_message` are the operations row's
 * failure stamp: a `consumed` row that carries one is a post-consume
 * materialization failure and projects as `expired`, never `approved`
 * (0.10.7 T4). `id`/`created_at` are the operations row's — the
 * operation id IS the request id on the wire.
 */
export interface SudoRequestJoinRow {
  id: string;
  exclave_id: string;
  session_id: string | null;
  operation_status: OperationStatus;
  error_code: string | null;
  error_message: string | null;
  created_at: string;
  host_id: string;
  caller_uid: number;
  profile: string | null;
  command: string;
  exec_path: string;
  binary_sha256: string;
  args_json: string;
  cwd: string;
  reason: string;
  timeout_ms: number;
  jti: string | null;
  grant_expires_at: string | null;
  exit_code: number | null;
  signal: string | null;
  duration_ms: number | null;
  stdout_bytes: number | null;
  stderr_bytes: number | null;
  truncated: number;
  output_sha256: string | null;
  reported_at: string | null;
}

/**
 * The sudo-gate columns of one `exclaves` row, as the gate reads them. The
 * legacy `sudo_allowed_bins` column stays in the schema (nullable
 * compatibility) but is no longer read: v2 is allow-all, the bin scope is
 * gone.
 */
export interface ExclaveSudoRow {
  id: string;
  sudo_enabled: number;
  sudo_policy: string;
  sudo_lease_expires_at: string | null;
  last_posture_json: string | null;
  last_posture_at: string | null;
  last_seen_at: string | null;
  revoked_at: string | null;
  /** The exclave's build target; the sudo gate and the execd mint are Linux-only. */
  target: string;
}

/**
 * Everything the sudo domain service is composed from: the database, the
 * server config (grant TTL, default timeout), the grant signer, the narrow
 * hub push port (pushes never import `features/hub`), the admin event sink,
 * and — since 0.10.0 PR 2 — the unified operations plane the adapter creates
 * its `sudo.exec` operations on (the idempotency matrix, the approval queue
 * and the claim state machine all live there).
 *
 * The operations deps carry their own admin event plane
 * (`operations.adminEvents` + `operations.projectOperation`); the composition
 * root wires both sinks to the same admin bus so `operation.created` /
 * `operation.updated` reach the console.
 */
export interface SudoServiceDeps {
  db: Database;
  config: ServerConfig;
  signer: SudoGrantSigner;
  eventPort: ExclaveEventPort;
  adminEvents: { broadcast(event: AdminEvent): void };
  /** The unified operations service deps (0.10.0 PR 2). */
  operations: OperationsServiceDeps;
  /**
   * The capability policy evaluator (0.10.0 PR 2 review nit): injected so a
   * future risk-scoring evaluator replaces the static one at the composition
   * root without touching the sudo feature. Tests may omit it — the service
   * falls back to the static 0.10.0 evaluator.
   */
  policyEvaluator?: CapabilityPolicyEvaluator;
  /**
   * The execd distribution, needed only by the one-shot mint
   * (`sudo.execdDownloadToken`); optional so non-minting tests can omit it.
   */
  execdDist?: ExecdDistribution;
}

// The feature re-exports the protocol types its rows and events are built
// from (the `exclaves/types.ts` pattern), so a consumer never has to know
// which module of `@muzzle/protocol` a sudo type lives in.
export type { ExclaveRecord, SudoPolicy, SudoRequestRecord };
