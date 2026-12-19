import type { Database } from "bun:sqlite";
import type { AdminEvent, ExclaveRecord, SudoPolicy, SudoRequestRecord } from "@muzzle/protocol";
import type { ServerConfig } from "../../core/config";
import type { ExclaveEventPort } from "../../core/ops";
import type { ExecdDistribution } from "./execd-dist";
import type { SudoGrantSigner } from "./signing";

/**
 * The sudo gate's domain types: the error vocabulary every layer answers with,
 * the row shapes the repository reads and writes, and the dependency bag the
 * domain service is composed from. Pure types and one error class — no SQL,
 * no transport.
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
  | "server_error";

/**
 * The feature's single error type: a code for the wire error matrix (and its
 * `retryable` flag), a human message, and machine-readable `details` (e.g.
 * `{ reason: "scope", scope: "sudo_bins" }`). Ops and REST map it to their
 * own frames; nothing else throws it mid-flow.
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

/** One row of `sudo_requests`, exactly as SQLite stores it (`truncated` is 0/1). */
export interface SudoRequestRow {
  id: string;
  exclave_id: string;
  session_id: string | null;
  idempotency_key: string | null;
  host_id: string;
  caller_uid: number;
  profile: string | null;
  command: string;
  exec_path: string;
  binary_sha256: string;
  args_json: string;
  cwd: string;
  reason: string;
  status: "pending" | "approved" | "denied" | "expired" | "revoked";
  decision_actor: string | null;
  decided_at: string | null;
  expires_at: string | null;
  timeout_ms: number;
  jti: string | null;
  grant_payload_b64: string | null;
  grant_sig_b64: string | null;
  grant_expires_at: string | null;
  exit_code: number | null;
  signal: string | null;
  duration_ms: number | null;
  stdout_bytes: number | null;
  stderr_bytes: number | null;
  truncated: number;
  output_sha256: string | null;
  reported_at: string | null;
  created_at: string;
}

/** The insert shape of `createSudoRequest`; `args` is stored as a JSON array. */
export interface NewSudoRequestRow {
  id: string;
  exclaveId: string;
  sessionId: string | null;
  idempotencyKey: string | null;
  hostId: string;
  callerUid: number;
  profile: string | null;
  command: string;
  execPath: string;
  binarySha256: string;
  args: string[];
  cwd: string;
  reason: string;
  status: "pending" | "approved" | "denied" | "expired" | "revoked";
  decisionActor: string | null;
  decidedAt: string | null;
  expiresAt: string | null;
  timeoutMs: number;
  jti: string | null;
  grantPayloadB64: string | null;
  grantSigB64: string | null;
  grantExpiresAt: string | null;
  createdAt: string;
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
 * and the expiry coordinator's re-arm hook.
 */
export interface SudoServiceDeps {
  db: Database;
  config: ServerConfig;
  signer: SudoGrantSigner;
  eventPort: ExclaveEventPort;
  adminEvents: { broadcast(event: AdminEvent): void };
  expiry?: { arm(): void };
  /**
   * The execd distribution, needed only by the installer's one-shot download
   * token mint (`sudo.execdDownloadToken`). Optional so domain tests that
   * never mint can omit it; the composition root always wires it.
   */
  execdDist?: ExecdDistribution;
}

// The feature re-exports the protocol types its rows and events are built
// from (the `exclaves/types.ts` pattern), so a consumer never has to know
// which module of `@muzzle/protocol` a sudo type lives in.
export type { ExclaveRecord, SudoPolicy, SudoRequestRecord };
