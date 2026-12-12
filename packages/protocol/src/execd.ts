import { SUDO_REQUEST_LIMITS } from "@muzzle/protocol/sudo";

/**
 * The local wire contract between `clients/basic` (unprivileged, the exclave
 * agent) and `muzzle-execd` (root, host-wide). Transport is a Unix domain
 * socket at `/run/muzzle/exec.sock`; framing is NDJSON (one compact JSON
 * object per line). Nothing here is reachable over the network and nothing
 * here carries a private key: the only credential is a Hub-signed
 * `SudoGrantEnvelope`, verified by the executor before it spawns anything.
 *
 * Both halves (client in Phase 3, server here) import this module, so the
 * frame shape, the byte caps and the error vocabulary cannot drift.
 */

/** Advertised by `probe`; bump on any incompatible frame change. */
export const EXECD_PROTOCOL_VERSION = "1.0.0";

/**
 * The default Unix domain socket of a host-wide `muzzle-execd` (the systemd
 * unit's `RuntimeDirectory=muzzle` + `exec.sock`). One constant so the
 * client default, the daemon unit and the docs cannot drift apart.
 */
export const DEFAULT_EXECD_SOCKET_PATH = "/run/muzzle/exec.sock";

/** One inbound request line (client -> execd). Oversize closes the socket. */
export const MAX_UDS_REQUEST_BYTES = 64 * 1024;

/**
 * One outbound response line (execd -> client). `stdout`/`stderr` are raw
 * strings capped at `maxOutputBytes` each, so JSON escaping can inflate them;
 * the writer refuses (and answers `too_large`) instead of dropping bytes.
 */
export const MAX_UDS_RESPONSE_BYTES = 4 * 1024 * 1024;

/**
 * Keep-alive idle window. The server never idles a connection with an
 * in-flight request (the timer re-arms when it settles); the client gives
 * `exec` a `timeoutMs + 15s` deadline.
 */
export const EXECD_IDLE_TIMEOUT_MS = 30_000;

/** The Hub-side envelope cap (`SUDO_REQUEST_LIMITS.maxGrantEnvelopeBytes`): anything larger is not a grant. */
export const EXECD_MAX_GRANT_ENVELOPE_BYTES = SUDO_REQUEST_LIMITS.maxGrantEnvelopeBytes;

/** Every operation this server dispatches; `probe` is read-only. */
export const EXECD_OPS = ["probe", "prepare", "exec", "cancel"] as const;
export type ExecdOp = (typeof EXECD_OPS)[number];

/** The UDS error vocabulary from the Phase 2 plan (§3.3). */
export const EXECD_ERROR_CODES = [
  "bad_request",
  "peer_unauthorized",
  "policy_unavailable",
  "policy_denied",
  "binary_not_found",
  "binary_unsafe",
  "binary_changed",
  "grant_invalid_signature",
  "grant_host_mismatch",
  "grant_expired",
  "grant_replayed",
  "executor_busy",
  "exec_failed",
  "too_large",
  "internal_error",
] as const;
export type ExecdErrorCode = (typeof EXECD_ERROR_CODES)[number];

/** Codes the caller may retry verbatim; everything else is terminal. */
const RETRYABLE_CODES: ReadonlySet<ExecdErrorCode> = new Set(["executor_busy"]);

export function isRetryableExecdError(code: ExecdErrorCode): boolean {
  return RETRYABLE_CODES.has(code);
}

// --- frames -------------------------------------------------------------------------

export interface ExecdRequest {
  id: number;
  op: ExecdOp;
  params: Record<string, unknown>;
}

export interface ExecdErrorFrame {
  id: number;
  ok: false;
  code: ExecdErrorCode;
  message: string;
  retryable: boolean;
  details?: Record<string, unknown>;
}

/** A request that could not be parsed; the server answers with `id ?? 0`. */
export class ExecdProtocolError extends Error {
  readonly code: ExecdErrorCode;
  readonly retryable: boolean;
  readonly id: number | null;

  constructor(code: ExecdErrorCode, message: string, id: number | null = null) {
    super(message);
    this.name = "ExecdProtocolError";
    this.code = code;
    this.retryable = isRetryableExecdError(code);
    this.id = id;
  }
}

/**
 * Parses one NDJSON line into a request. Throws `ExecdProtocolError` for
 * anything that is not `{id: non-negative safe integer, op: ExecdOp,
 * params: object}`; the server keeps the echoed id when it was readable.
 */
export function parseExecdRequest(line: string): ExecdRequest {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    throw new ExecdProtocolError("bad_request", "Invalid JSON.");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new ExecdProtocolError("bad_request", "Expected a JSON object.");
  }

  const record = value as Record<string, unknown>;
  const rawId = record.id;
  if (typeof rawId !== "number" || !Number.isSafeInteger(rawId) || rawId < 0) {
    throw new ExecdProtocolError("bad_request", "`id` must be a non-negative integer.");
  }
  const id = rawId;

  const op = record.op;
  if (typeof op !== "string" || !(EXECD_OPS as readonly string[]).includes(op)) {
    throw new ExecdProtocolError("bad_request", "Unknown operation.", id);
  }

  const rawParams = record.params;
  const params = rawParams === undefined ? {} : rawParams;
  if (typeof params !== "object" || params === null || Array.isArray(params)) {
    throw new ExecdProtocolError("bad_request", "`params` must be an object.", id);
  }

  return { id, op: op as ExecdOp, params: params as Record<string, unknown> };
}

/** Encodes one success frame with its trailing newline. */
export function encodeExecdOk(id: number, result: unknown): string {
  return `${JSON.stringify({ id, ok: true, result })}\n`;
}

/** Encodes one error frame with its trailing newline. */
export function encodeExecdError(
  id: number | null,
  code: ExecdErrorCode,
  message: string,
  details?: Record<string, unknown>,
): string {
  const frame: ExecdErrorFrame = {
    id: id ?? 0,
    ok: false,
    code,
    message,
    retryable: isRetryableExecdError(code),
  };
  if (details !== undefined) frame.details = details;
  return `${JSON.stringify(frame)}\n`;
}

// --- op params and results ----------------------------------------------------------

/** `probe` takes no params and returns the posture `clients/basic` attests. */
export interface ExecdProbeResult {
  available: true;
  version: string;
  os: string;
  arch: string;
  hostId: string;
  policyHash: string | null;
  pinnedGrantKids: string[];
  callerUid: number;
  profiles: string[];
}

export interface ExecdPrepareParams {
  command: string;
  args?: string[];
  cwd?: string;
  profile?: string;
}

/** `prepare` answer: the resolved, policy-checked execution plan. */
export interface ExecdPrepareResult {
  hostId: string;
  callerUid: number;
  profile: string;
  command: string;
  execPath: string;
  binarySha256: string;
  argv: string[];
  cwd: string;
  maxTimeoutMs: number;
  maxOutputBytes: number;
}

export interface ExecdExecResult {
  jti: string;
  requestId: string;
  exitCode: number | null;
  signal: string | null;
  durationMs: number;
  stdout: string;
  stderr: string;
  stdoutBytes: number;
  stderrBytes: number;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  outputSha256: string;
}

// --- runtime guards ---------------------------------------------------------------------
//
// Colocated with the result types so a frame shape and its wire guard cannot
// drift apart: every client (and the test fakes) validates inbound results
// through these instead of hand-rolled copies.

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const isString = (value: unknown): value is string => typeof value === "string";

const isNullableString = (value: unknown): value is string | null =>
  value === null || typeof value === "string";

const isStringArray = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every(isString);

const isSafeInteger = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value);

const isNullableSafeInteger = (value: unknown): value is number | null =>
  value === null || isSafeInteger(value);

const isFiniteNumber = (value: unknown): value is number =>
  typeof value === "number" && Number.isFinite(value);

/** Runtime guard for a `probe` result crossing the UDS (shape only; version skew is the caller's call). */
export function isExecdProbeResult(value: unknown): value is ExecdProbeResult {
  if (!isRecord(value) || value.available !== true) return false;
  if (!isString(value.version) || !isString(value.os) || !isString(value.arch)) return false;
  if (!isString(value.hostId) || !isNullableString(value.policyHash)) return false;
  if (!isStringArray(value.pinnedGrantKids) || !isSafeInteger(value.callerUid)) return false;
  return isStringArray(value.profiles);
}

/** Runtime guard for a `prepare` result crossing the UDS. */
export function isExecdPrepareResult(value: unknown): value is ExecdPrepareResult {
  if (!isRecord(value)) return false;
  if (!isString(value.hostId) || !isSafeInteger(value.callerUid) || !isString(value.profile)) {
    return false;
  }
  if (!isString(value.command) || !isString(value.execPath) || !isString(value.binarySha256)) {
    return false;
  }
  if (!isStringArray(value.argv) || !isString(value.cwd)) return false;
  return isSafeInteger(value.maxTimeoutMs) && isSafeInteger(value.maxOutputBytes);
}

/** Runtime guard for an `exec` result crossing the UDS. */
export function isExecdExecResult(value: unknown): value is ExecdExecResult {
  if (!isRecord(value)) return false;
  if (!isString(value.jti) || !isString(value.requestId)) return false;
  if (!isNullableSafeInteger(value.exitCode) || !isNullableString(value.signal)) return false;
  if (!isFiniteNumber(value.durationMs) || !isString(value.stdout) || !isString(value.stderr)) {
    return false;
  }
  if (!isFiniteNumber(value.stdoutBytes) || !isFiniteNumber(value.stderrBytes)) return false;
  if (typeof value.stdoutTruncated !== "boolean" || typeof value.stderrTruncated !== "boolean") {
    return false;
  }
  return isString(value.outputSha256);
}

/**
 * Runtime guard for an error frame's payload (the echoed `id` excluded — the
 * caller matches that itself). A frame that fails here is `malformed`, not
 * an executor verdict.
 */
export function isExecdErrorPayload(value: unknown): value is ExecdErrorFrame {
  if (!isRecord(value) || value.ok !== false) return false;
  if (
    !isString(value.code) ||
    !(EXECD_ERROR_CODES as readonly string[]).includes(value.code) ||
    !isString(value.message) ||
    typeof value.retryable !== "boolean"
  ) {
    return false;
  }
  return value.details === undefined || isRecord(value.details);
}
