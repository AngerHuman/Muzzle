/**
 * The sudo gate contract: the posture an exclave reports at attest time, the
 * one-shot signed grant it buys with a `sudo.request`, and the audit row every
 * request leaves behind. Pure data and runtime guards — no Node or server
 * imports — so the server, the web console, the clients and the tests all read
 * the same shapes from `@muzzle/protocol/sudo`.
 */

import { MAX_ARGS, MAX_COMMAND_LENGTH } from "./vocabulary";

// --- enums -------------------------------------------------------------------

/** The OSes an exclave host reports; only `linux` has a sudo elevation path. */
const POSTURE_OSES = ["linux", "darwin", "win32"] as const;
export type PostureOs = (typeof POSTURE_OSES)[number];

/**
 * How an exclave decides on a sudo request. `always` auto-approves behind the
 * posture gate; `approve` and `lease` are reserved for the TODO approval flow
 * (the DB CHECK already admits all three, the v1 REST mutations open only
 * `always`).
 */
export const SUDO_POLICIES = ["always", "approve", "lease"] as const;
export type SudoPolicy = (typeof SUDO_POLICIES)[number];

/** Lifecycle of one row of `sudo_requests`. */
export const SUDO_REQUEST_STATUSES = [
  "pending",
  "approved",
  "denied",
  "expired",
  "revoked",
] as const;
export type SudoRequestStatus = (typeof SUDO_REQUEST_STATUSES)[number];

/** The decision behind a future `sudo.decision` nudge (`approve` policy, TODO). */
export const SUDO_DECISIONS = ["approve", "deny", "expired"] as const;
export type SudoDecision = (typeof SUDO_DECISIONS)[number];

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
 * The command/arg caps come from the shared vocabulary; the bin-scope caps and
 * the grant-envelope cap live here because the Hub, the web console and the
 * executor all enforce them.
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
  maxProfileLength: 64,
  minTimeoutMs: 1_000,
  maxTimeoutMs: 600_000,
  minGrantTtlSec: 5,
  maxGrantTtlSec: 60,
  maxOutputBytes: 1_048_576,
  /** `allowedBins` caps: at most 64 names, 128 chars each (`"*"` is the wildcard). */
  maxAllowedBins: 64,
  maxAllowedBinLength: 128,
  /** One grant envelope (`payloadB64` + `sigB64`) is a short claim plus a signature. */
  maxGrantEnvelopeBytes: 16 * 1024,
} as const;

// --- posture ---------------------------------------------------------------------

/** What the exclave's local executor reports about itself at attest time. */
export interface ExclaveExecutorPosture {
  available: boolean;
  version: string | null;
  hostId: string | null;
  policyHash: string | null;
  /** Grant-signing kids the executor pins; rotation refuses on an unpinned kid. */
  pinnedGrantKids: string[];
  callerUid: number | null;
}

/** The `Attest.posture` payload: the exclave host's OS/arch plus its executor. */
export interface ExclavePosture {
  os: PostureOs;
  arch: string;
  executor: ExclaveExecutorPosture;
}

// --- grants -------------------------------------------------------------------------

/**
 * The signed claim inside a grant envelope. One-shot by `jti`: the server
 * mints it once per approved request and never re-mints on replay or `status`.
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
  profile: string | null;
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

/** The `sudo.request` params; `requestId` doubles as the idempotency key. */
export interface SudoRequestParams {
  command: string;
  execPath: string;
  binarySha256: string;
  hostId: string;
  callerUid: number;
  profile?: string;
  args?: string[];
  cwd: string;
  reason: string;
  timeoutMs?: number;
  requestId?: string;
}

/**
 * `sudo.request` answer: the approved branch carries the grant itself (never
 * in an `Event`); the pending branch is the reserve for the TODO `approve`
 * policy.
 */
export type SudoRequestResult =
  | {
      status: "approved";
      requestId: string;
      grant: SudoGrantEnvelope;
      timeoutMs: number;
      grantExpiresAt: string;
    }
  | { status: "pending"; requestId: string; expiresAt: string };

/** The `sudo.status` params: one request id, scoped to the calling exclave. */
export interface SudoStatusParams {
  requestId: string;
}

/**
 * The `sudo.status` answer. The grant is present only while it is unexpired
 * and unreported; after `sudo.report` the row says `reported: true` and the
 * grant is gone.
 */
export interface SudoStatusResult {
  requestId: string;
  status: SudoRequestStatus;
  grant: SudoGrantEnvelope | null;
  timeoutMs: number | null;
  grantExpiresAt: string | null;
  expiresAt: string | null;
  reported: boolean;
}

/** The `sudo.report` params: the audit half of the request lifecycle. */
export interface SudoReportParams {
  requestId: string;
  jti?: string;
  exitCode: number | null;
  signal?: string | null;
  durationMs: number;
  stdoutBytes: number;
  stderrBytes: number;
  truncated: boolean;
  outputSha256: string | null;
}

// --- event payloads ------------------------------------------------------------------------

/**
 * The `sudo.decision` nudge (TODO `approve` policy). Small by contract: the
 * 8 KiB `Event` frame cap leaves no room for a grant, which rides `OpResult`
 * only.
 */
export interface SudoDecisionEventPayload {
  requestId: string;
  decision: SudoDecision;
}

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
  allowedBins: string[];
  /** Present only when `sudo_allowed_bins` was not a string array. */
  allowedBinsCorrupt?: boolean;
  leaseExpiresAt: string | null;
  posture: ExclavePosture | null;
  lastPostureAt: string | null;
}

/** The raw sudo-gate columns of one `exclaves` row, as the row decoders read them. */
export interface ExclaveSudoColumns {
  enabled: boolean | number;
  policy: string;
  allowedBinsJson: string;
  leaseExpiresAt: string | null;
  postureJson: string | null;
  postureAt: string | null;
}

/** The shared decoder output: the projected state plus the corrupt-scope flag. */
export interface ParsedExclaveSudo {
  state: ExclaveSudoState;
  allowedBinsCorrupt: boolean;
}

/**
 * The one decoder of the `exclaves` sudo columns, shared by the sudo gate and
 * the admin record projection. Nothing throws: a corrupt `allowedBinsJson`
 * degrades to an empty scope flagged `allowedBinsCorrupt` (the gate answers
 * `server_error` on it), an unknown policy falls back to `always` (the v1
 * default), `enabled` accepts the DB `1` or a boolean, and an absent or
 * malformed posture reads as `null` — the fail-closed shape of "no sudo yet".
 */
export function parseExclaveSudoState(input: ExclaveSudoColumns): ParsedExclaveSudo {
  const policy: SudoPolicy = (SUDO_POLICIES as readonly string[]).includes(input.policy)
    ? (input.policy as SudoPolicy)
    : "always";

  let allowedBins: string[] = [];
  let allowedBinsCorrupt = false;
  try {
    const parsed: unknown = JSON.parse(input.allowedBinsJson);
    if (Array.isArray(parsed) && parsed.every((entry) => typeof entry === "string")) {
      allowedBins = parsed as string[];
    } else {
      allowedBinsCorrupt = true;
    }
  } catch {
    allowedBinsCorrupt = true;
  }

  let posture: ExclavePosture | null = null;
  if (input.postureJson !== null) {
    try {
      const parsed: unknown = JSON.parse(input.postureJson);
      if (isValidPosture(parsed)) posture = parsed;
    } catch {
      posture = null;
    }
  }

  return {
    state: {
      enabled: input.enabled === 1 || input.enabled === true,
      policy,
      allowedBins,
      ...(allowedBinsCorrupt ? { allowedBinsCorrupt: true } : {}),
      leaseExpiresAt: input.leaseExpiresAt,
      posture,
      lastPostureAt: input.postureAt,
    },
    allowedBinsCorrupt,
  };
}

/** One row of `sudo_requests`: the full audit trail of a sudo request. */
export interface SudoRequestRecord {
  id: string;
  exclaveId: string;
  sessionId: string | null;
  hostId: string;
  callerUid: number;
  profile: string | null;
  command: string;
  execPath: string;
  binarySha256: string;
  args: string[];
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
}

// --- runtime guards ----------------------------------------------------------------------------

const isOneOf = <T extends string>(values: readonly T[], value: unknown): value is T =>
  typeof value === "string" && (values as readonly string[]).includes(value);

const isString = (value: unknown): value is string => typeof value === "string";

const isNullableString = (value: unknown): value is string | null =>
  value === null || typeof value === "string";

const isStringArray = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every(isString);

const isNullableSafeInteger = (value: unknown): value is number | null =>
  value === null || (typeof value === "number" && Number.isSafeInteger(value));

const isSafeInteger = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value);

/**
 * Runtime guard for an `Attest.posture` crossing the wire: a posture with a
 * wrongly-typed field is dropped (the exclave stays sudo-less) rather than
 * half-trusted by the gate.
 */
export function isValidPosture(value: unknown): value is ExclavePosture {
  if (value === null || typeof value !== "object") return false;
  const posture = value as Record<string, unknown>;
  if (!isOneOf(POSTURE_OSES, posture.os) || !isString(posture.arch)) return false;
  const executor = posture.executor;
  if (executor === null || typeof executor !== "object") return false;
  const exec = executor as Record<string, unknown>;
  return (
    typeof exec.available === "boolean" &&
    isNullableString(exec.version) &&
    isNullableString(exec.hostId) &&
    isNullableString(exec.policyHash) &&
    isStringArray(exec.pinnedGrantKids) &&
    isNullableSafeInteger(exec.callerUid)
  );
}

/**
 * The elevation gate on the posture alone: Linux, an available executor, a
 * pinned host/policy identity, at least one pinned grant kid and a real
 * caller uid — `callerUid === 0` (root) is rejected, sudo must not widen an
 * already-root call.
 */
export function canPostureElevate(posture: ExclavePosture): boolean {
  return (
    posture.os === "linux" &&
    posture.executor.available &&
    posture.executor.hostId !== null &&
    posture.executor.policyHash !== null &&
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
    isStringArray(state.allowedBins) &&
    (state.allowedBinsCorrupt === undefined || typeof state.allowedBinsCorrupt === "boolean") &&
    isNullableString(state.leaseExpiresAt) &&
    (state.posture === null || isValidPosture(state.posture)) &&
    isNullableString(state.lastPostureAt)
  );
}

/** Runtime guard for a `SudoRequestRecord` crossing the admin wire. */
export function isSudoRequestRecord(value: unknown): value is SudoRequestRecord {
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
    isStringArray(row.args) &&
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
    isNullableString(row.reportedAt)
  );
}
