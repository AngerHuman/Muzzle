/**
 * The sudo gate contract: the posture an exclave reports at attest time, the
 * one-shot signed grant it buys with a `sudo.request`, and the audit row every
 * request leaves behind. Pure data and runtime guards — no Node or server
 * imports — so the server, the web console, the clients and the tests all read
 * the same shapes from `@muzzle/protocol/sudo`.
 */

import {
  isNullableSafeInteger,
  isNullableString,
  isOneOf,
  isSafeInteger,
  isString,
  isStringArray,
} from "./guards";
import { HOST_ID_RE } from "./host-state";
import type { ExclaveUpdateState } from "./update";
import { type BuildTarget, MAX_ARGS, MAX_COMMAND_LENGTH } from "./vocabulary";

// --- enums -------------------------------------------------------------------

/** The OSes an exclave host reports; only `linux` has a sudo elevation path. */
const POSTURE_OSES = ["linux", "darwin", "win32"] as const;
export type PostureOs = (typeof POSTURE_OSES)[number];

/**
 * How an exclave decides on a sudo request. `always` auto-approves behind the
 * posture gate (sync grant mint); `approve` routes the request through the
 * unified operations approval queue (0.10.0 PR 2); `lease` is admitted by the
 * DB CHECK but stays `policy_not_supported`.
 */
export const SUDO_POLICIES = ["always", "approve", "lease"] as const;
export type SudoPolicy = (typeof SUDO_POLICIES)[number];

/**
 * The legacy sudo audit status vocabulary. Since 0.10.0 PR 2 the audit rows
 * live in `operations` + `sudo_executions`; `GET /api/sudo/requests` projects
 * the operation status onto this vocabulary so the console contract is
 * unchanged (mapping documented in the sudo repository).
 */
export const SUDO_REQUEST_STATUSES = [
  "pending",
  "approved",
  "denied",
  "expired",
  "revoked",
] as const;
export type SudoRequestStatus = (typeof SUDO_REQUEST_STATUSES)[number];

/** Why an exclave's sudo grants were revoked. */
export const SUDO_REVOKE_REASONS = [
  "operator_revoked",
  "policy_disabled",
  "lease_expired",
] as const;
export type SudoRevokeReason = (typeof SUDO_REVOKE_REASONS)[number];

/** Signature algorithms a grant envelope may carry. */
export const SUDO_GRANT_ALGS = ["ed25519", "ml-dsa-65"] as const;
export type SudoGrantAlg = (typeof SUDO_GRANT_ALGS)[number];

/**
 * Domain-separation prefix for the grant signature: the signing input is
 * `prefix || payloadB64`, so a grant signature can never be replayed as (or
 * confused with) a signature over any other muzzle payload.
 */
export const SUDO_GRANT_DOMAIN_PREFIX = "muzzle-sudo-grant-v1\0";

/**
 * Bounds every sudo param and row must satisfy. The server validates against
 * them (clamping `timeoutMs` into range instead of rejecting it); the client
 * reads the same numbers, so a frame can never drift past a cap silently.
 * The command/arg caps come from the shared vocabulary; the grant-envelope cap
 * lives here because the Hub, the web console and the executor all enforce it.
 */
export const SUDO_REQUEST_LIMITS = {
  maxCommandLength: MAX_COMMAND_LENGTH,
  maxExecPathLength: 1024,
  maxArgs: MAX_ARGS,
  maxArgLength: 1024,
  maxCwdLength: 1024,
  maxReasonLength: 512,
  maxRequestIdLength: 128,
  maxHostIdLength: 128,
  minTimeoutMs: 1_000,
  maxTimeoutMs: 600_000,
  minGrantTtlSec: 5,
  maxGrantTtlSec: 60,
  maxOutputBytes: 1_048_576,
  /** One grant envelope (`payloadB64` + `sigB64`) is a short claim plus a signature. */
  maxGrantEnvelopeBytes: 16 * 1024,
} as const;

// --- posture ---------------------------------------------------------------------

/** What the exclave's local executor reports about itself at attest time. */
export interface ExclaveExecutorPosture {
  available: boolean;
  version: string | null;
  hostId: string | null;
  /** Grant-signing kids the executor pins; rotation refuses on an unpinned kid. */
  pinnedGrantKids: string[];
  callerUid: number | null;
}

/**
 * The `Attest.posture` payload: the exclave host's OS/arch plus its executor.
 *
 * `execdVersionAllowed` is the range of `muzzle-execd` versions this exclave
 * accepts (see `@muzzle/protocol/execd`: `*`, `^X.Y.Z` or an exact SemVer).
 * Additive and optional: postures from older binaries carry no field and read
 * as `"*"` (everything allowed). The Hub blocks the sudo gate when the
 * executor's own version falls outside it.
 *
 * The self-update facts ride along as optional fields (`ExclaveUpdateState`):
 * they are pure telemetry, never an admission input, and a binary that predates
 * self-update simply attests none of them.
 */
export interface ExclavePosture extends ExclaveUpdateState {
  os: PostureOs;
  arch: string;
  /** The uid the agent process runs as (`null` when it cannot be determined). */
  agentUid: number | null;
  executor: ExclaveExecutorPosture;
  execdVersionAllowed?: string;
}

// --- grants -------------------------------------------------------------------------

/**
 * The signed claim inside a grant envelope. One-shot by `jti`: the server
 * mints it once per approved request — at `sudo.request` time for the sync
 * `always` policy, at `operations.claim` time for the approval-gated path —
 * and never re-mints on replay. `requestId` carries the Hub-generated
 * `operationId` (the field name is kept for execd compatibility).
 */
export interface SudoGrantPayload {
  v: 1;
  kid: string;
  alg: SudoGrantAlg;
  jti: string;
  requestId: string;
  exclaveId: string;
  hostId: string;
  callerUid: number;
  execPath: string;
  binarySha256: string;
  argv: string[];
  cwd: string;
  runAsUid: number;
  runAsGid: number;
  timeoutMs: number;
  maxOutputBytes: number;
  iat: number;
  exp: number;
}

/** The wire form of a grant: both halves base64url, delivered only in `OpResult`. */
export interface SudoGrantEnvelope {
  payloadB64: string;
  sigB64: string;
}

/**
 * Reads the one-shot `jti` out of a grant envelope's payload (base64url
 * JSON) without verifying the signature — `null` when the payload is
 * unreadable or carries no usable `jti`. Pure string work (`atob`), so this
 * module stays browser-safe; the cancel side channel treats `null` as
 * "cannot cancel", never as "run blind".
 */
export function readGrantJti(grant: SudoGrantEnvelope): string | null {
  try {
    const base64 = grant.payloadB64.replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    const payload: unknown = JSON.parse(atob(padded));
    if (typeof payload === "object" && payload !== null && !Array.isArray(payload)) {
      const jti = (payload as Record<string, unknown>).jti;
      if (typeof jti === "string" && jti !== "") return jti;
    }
  } catch {
    // An unreadable payload only costs the cancel side channel, not the run.
  }
  return null;
}

// --- ops params and results -------------------------------------------------------------

/**
 * The `sudo.request` params. `requestId` is DEPRECATED (0.10.0 PR 2): the
 * operation id is Hub-generated (`op_<48hex>`); without a frame
 * `idempotencyKey` a legacy `requestId` is treated ONLY as an idempotency
 * key, never as an `operations.id`.
 */
export interface SudoRequestParams {
  command: string;
  execPath: string;
  binarySha256: string;
  hostId: string;
  callerUid: number;
  args?: string[];
  cwd: string;
  reason: string;
  timeoutMs?: number;
  /** Deprecated: idempotency key only (0.10.0 PR 2); never an operation id. */
  requestId?: string;
}

/**
 * `sudo.request` answer (0.10.0 PR 2). The approved branch carries the grant
 * itself (never in an `Event`, never persisted); the waiting_human branch is
 * the approval-gated path — the grant is minted only at `operations.claim`.
 * `operationId` is Hub-generated (`op_<48hex>`); `requestId` keeps its wire
 * name for execd compatibility and always equals `operationId`.
 */
export type SudoRequestResult =
  | {
      status: "approved";
      operationId: string;
      /** === operationId (the execd-compatible field name keeps its wire name). */
      requestId: string;
      grant: SudoGrantEnvelope;
      timeoutMs: number;
      grantExpiresAt: string;
    }
  | { status: "waiting_human"; operationId: string; expiresAt: string; summary: string };

/** The `sudo.report` params: the audit half of the request lifecycle. */
export interface SudoReportParams {
  requestId: string;
  /**
   * The one-shot grant id, echoed from the envelope the run used. REQUIRED
   * (0.10.4 T12): a report that omits it proves no grant possession and must
   * not stamp the audit row.
   */
  jti: string;
  exitCode: number | null;
  signal?: string | null;
  durationMs: number;
  stdoutBytes: number;
  stderrBytes: number;
  truncated: boolean;
  outputSha256: string | null;
}

// --- the installer's one-shot download token mint -----------------------------------

/**
 * The `sudo.execdDownloadToken` params. `target` is optional: absent means
 * the exclave's own build target; a present value must match it exactly.
 */
export interface SudoExecdDownloadTokenParams {
  target?: string;
}

/**
 * The answer: a single-use, short-lived token bound to the calling exclave
 * and target. `url` is token-free — the token rides only the
 * `Authorization: Bearer` header, never a URL, argv or log line.
 */
export interface SudoExecdDownloadTokenResult {
  token: string;
  target: BuildTarget;
  version: string;
  sha256: string;
  /**
   * The base64 Ed25519 signature over the binary bytes (0.10.8 T24a), which
   * the installer verifies against the pinned release public key
   * (`@muzzle/protocol/execd-signing`) before installing. Absent on an
   * unsigned release — which both the Hub and the installer refuse unless
   * their explicit, documented temporary opt-in is on.
   */
  signatureB64?: string;
  /** Token-free download path; the token rides the Authorization header. */
  url: string;
  /** ISO expiry of the single-use token. */
  expiresAt: string;
}

// --- event payloads ------------------------------------------------------------------------

/** The `sudo.revoke` nudge: grants were wiped, optionally killing the in-flight run. */
export interface SudoRevokeEventPayload {
  reason: SudoRevokeReason;
  killInFlight: boolean;
}

// --- server-side projections ------------------------------------------------------------------

/** The sudo gate state of one exclave, projected onto the admin record. */
export interface ExclaveSudoState {
  enabled: boolean;
  policy: SudoPolicy;
  leaseExpiresAt: string | null;
  posture: ExclavePosture | null;
  lastPostureAt: string | null;
}

/**
 * The sudo state an admin record carries when the gate was never populated
 * (a legacy row or an untouched gate): disabled, no lease, no posture. The
 * single owner — the web console imports this instead of re-declaring the
 * literal, so a new `ExclaveSudoState` field cannot leave the fallback stale.
 */
export const LEGACY_SUDO_STATE: ExclaveSudoState = {
  enabled: false,
  policy: "always",
  leaseExpiresAt: null,
  posture: null,
  lastPostureAt: null,
};

/**
 * One sudo audit row as the admin LIST serves it (F63): the full `args` argv
 * (up to 128 × 1 KiB) is replaced by a bounded preview plus the count, so a
 * page of 200 rows cannot carry megabytes of argv. The full argv rides only
 * the detail read (`SudoRequestRecord`). Since 0.10.0 PR 2 the row is the
 * `operations` INNER JOIN `sudo_executions` projection.
 */
export interface SudoRequestListItem {
  id: string;
  exclaveId: string;
  sessionId: string | null;
  hostId: string;
  callerUid: number;
  profile: string | null;
  command: string;
  execPath: string;
  binarySha256: string;
  /** Number of argv entries the row carries. */
  argsCount: number;
  /** Bounded preview of the joined argv (never the full argv). */
  argsPreview: string;
  cwd: string;
  reason: string;
  status: SudoRequestStatus;
  timeoutMs: number;
  jti: string | null;
  grantExpiresAt: string | null;
  exitCode: number | null;
  signal: string | null;
  durationMs: number | null;
  stdoutBytes: number | null;
  stderrBytes: number | null;
  truncated: boolean;
  outputSha256: string | null;
  createdAt: string;
  reportedAt: string | null;
  /**
   * The operation's error code when the lifecycle carries a failure (0.10.7
   * T4). A `consumed` row that carries one is a post-consume materialization
   * failure — the run never happened — so it projects as `expired`, never
   * `approved`. Absent on clean rows.
   */
  errorCode?: string;
  /** The human-readable failure detail; absent when the row carries none. */
  errorMessage?: string;
}

/** One sudo audit row: the full audit trail of a sudo request (the detail shape). */
export interface SudoRequestRecord extends SudoRequestListItem {
  args: string[];
}

// --- runtime guards ----------------------------------------------------------------------------
//
// The shared @muzzle/protocol/guards predicates (imported above) — one
// implementation for every consumer.

/**
 * Runtime guard for an `Attest.posture` crossing the wire: a posture with a
 * wrongly-typed field is dropped (the exclave stays sudo-less) rather than
 * half-trusted by the gate.
 */
export function isValidPosture(value: unknown): value is ExclavePosture {
  if (value === null || typeof value !== "object") return false;
  const posture = value as Record<string, unknown>;
  if (!isOneOf(POSTURE_OSES, posture.os) || !isString(posture.arch)) return false;
  if (!isNullableSafeInteger(posture.agentUid)) return false;
  // Additive optional field: absent (older binary) reads as "*" downstream.
  if (posture.execdVersionAllowed !== undefined && !isString(posture.execdVersionAllowed)) {
    return false;
  }
  const executor = posture.executor;
  if (executor === null || typeof executor !== "object") return false;
  const exec = executor as Record<string, unknown>;
  return (
    typeof exec.available === "boolean" &&
    isNullableString(exec.version) &&
    // The pinned host identity carries the shared shape (@muzzle/protocol/
    // host-state HOST_ID_RE): the execd only ever writes conforming ids, so a
    // malformed one means a hand-crafted or corrupted posture — reject it.
    (exec.hostId === null || (typeof exec.hostId === "string" && HOST_ID_RE.test(exec.hostId))) &&
    isStringArray(exec.pinnedGrantKids) &&
    isNullableSafeInteger(exec.callerUid)
  );
}

/**
 * The elevation gate on the posture alone: Linux, an available executor, a
 * pinned host identity, at least one pinned grant kid and a real
 * caller uid — `callerUid === 0` (root) is rejected, sudo must not widen an
 * already-root call.
 */
export function canPostureElevate(posture: ExclavePosture): boolean {
  return (
    posture.os === "linux" &&
    posture.executor.available &&
    posture.executor.hostId !== null &&
    posture.executor.pinnedGrantKids.length > 0 &&
    posture.executor.callerUid !== null &&
    posture.executor.callerUid > 0
  );
}

/** Runtime guard for the `ExclaveSudoState` projection on an admin record. */
export function isExclaveSudoState(value: unknown): value is ExclaveSudoState {
  if (value === null || typeof value !== "object") return false;
  const state = value as Record<string, unknown>;
  return (
    typeof state.enabled === "boolean" &&
    isOneOf(SUDO_POLICIES, state.policy) &&
    isNullableString(state.leaseExpiresAt) &&
    (state.posture === null || isValidPosture(state.posture)) &&
    isNullableString(state.lastPostureAt)
  );
}

/** Runtime guard for a `SudoRequestListItem` crossing the admin wire. */
export function isSudoRequestListItem(value: unknown): value is SudoRequestListItem {
  if (value === null || typeof value !== "object") return false;
  const row = value as Record<string, unknown>;
  return (
    isString(row.id) &&
    isString(row.exclaveId) &&
    isNullableString(row.sessionId) &&
    isString(row.hostId) &&
    isSafeInteger(row.callerUid) &&
    isNullableString(row.profile) &&
    isString(row.command) &&
    isString(row.execPath) &&
    isString(row.binarySha256) &&
    isSafeInteger(row.argsCount) &&
    isString(row.argsPreview) &&
    isString(row.cwd) &&
    isString(row.reason) &&
    isOneOf(SUDO_REQUEST_STATUSES, row.status) &&
    isSafeInteger(row.timeoutMs) &&
    isNullableString(row.jti) &&
    isNullableString(row.grantExpiresAt) &&
    isNullableSafeInteger(row.exitCode) &&
    isNullableString(row.signal) &&
    isNullableSafeInteger(row.durationMs) &&
    isNullableSafeInteger(row.stdoutBytes) &&
    isNullableSafeInteger(row.stderrBytes) &&
    typeof row.truncated === "boolean" &&
    isNullableString(row.outputSha256) &&
    isString(row.createdAt) &&
    isNullableString(row.reportedAt) &&
    (row.errorCode === undefined || isString(row.errorCode)) &&
    (row.errorMessage === undefined || isString(row.errorMessage))
  );
}

/** Runtime guard for a full `SudoRequestRecord` (the detail shape) crossing the admin wire. */
export function isSudoRequestRecord(value: unknown): value is SudoRequestRecord {
  return (
    isSudoRequestListItem(value) && isStringArray((value as unknown as { args: unknown }).args)
  );
}
