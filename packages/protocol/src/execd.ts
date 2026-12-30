import { SUDO_REQUEST_LIMITS } from "@muzzle/protocol/sudo";
import {
  isFiniteNumber,
  isNullableSafeInteger,
  isNullableString,
  isRecord,
  isSafeInteger,
  isString,
  isStringArray,
} from "./guards";
import { DEFAULT_EXECD_STATE_DIR } from "./host-state";
import { compareNumericStrings } from "./vocabulary";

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

// --- execd's own SemVer and allowed-range -----------------------------------------
//
// `muzzle-execd` carries its OWN SemVer (clients/execd/version.txt, embedded
// at build time, printed by `--version` and advertised by `probe.version`).
// There is no protocol-version negotiation anymore: the wire contract evolves
// in lockstep with the binary, and version skew is handled by the operator
// (upgrade the host), not by a capability handshake.

/** The default `execdVersionAllowed` posture value: every version is allowed. */
export const DEFAULT_EXECD_VERSION_ALLOWED = "*";

/**
 * One execd SemVer, with an optional leading `v` (operator convenience in
 * ranges; `--version` prints the bare form). Capture groups split core,
 * pre-release and build metadata.
 */
export const EXECD_VERSION_RE =
  /^v?((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

/**
 * The allowed-range syntax: `*`, `^MAJOR.MINOR.PATCH` or an exact SemVer —
 * the optional `v` may come before or after the `^` (`v2.1.0`, `^2.1.0`, `^v2.1.0`).
 */
export const EXECD_VERSION_RANGE_RE =
  /^(?:\*|\^?v?(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/;

/**
 * Parsed SemVer parts; build metadata never takes part in precedence.
 * 0.10.4 T8: the core components are the decimal digits AS WRITTEN (strings,
 * never `Number`) — a component above MAX_SAFE_INTEGER would otherwise lose
 * precision at parse time and misorder two distinct versions. All ordering
 * goes through `compareNumericStrings`.
 */
export interface SemVerParts {
  major: string;
  minor: string;
  patch: string;
  prerelease: string[];
}

/** Parses one execd version (`2.1.0`, `v2.1.0-rc.1`); `null` for anything else. */
export function parseSemVer(text: string): SemVerParts | null {
  const match = EXECD_VERSION_RE.exec(text.trim());
  if (match === null) return null;
  const core = (match[1] as string).split(".");
  return {
    major: core[0] as string,
    minor: core[1] as string,
    patch: core[2] as string,
    prerelease: match[2] === undefined ? [] : (match[2] as string).split("."),
  };
}

/**
 * Orders two SemVer strings (optional `v` prefix allowed): negative when `a`
 * precedes `b`, positive when it follows, `0` when equal; `null` when either
 * side is not a SemVer. Pre-release ranks below its release (`2.1.0-rc.1 <
 * 2.1.0`), build metadata is ignored (SemVer 2.0.0 §10–11).
 */
export function compareSemVer(a: string, b: string): number | null {
  const left = parseSemVer(a);
  const right = parseSemVer(b);
  if (left === null || right === null) return null;
  if (left.major !== right.major) return compareNumericStrings(left.major, right.major);
  if (left.minor !== right.minor) return compareNumericStrings(left.minor, right.minor);
  if (left.patch !== right.patch) return compareNumericStrings(left.patch, right.patch);
  if (left.prerelease.length === 0 && right.prerelease.length === 0) return 0;
  if (left.prerelease.length === 0) return 1;
  if (right.prerelease.length === 0) return -1;
  const length = Math.max(left.prerelease.length, right.prerelease.length);
  for (let index = 0; index < length; index += 1) {
    const leftPart = left.prerelease[index];
    const rightPart = right.prerelease[index];
    if (leftPart === undefined) return -1;
    if (rightPart === undefined) return 1;
    if (leftPart === rightPart) continue;
    const leftNumeric = /^\d+$/.test(leftPart);
    const rightNumeric = /^\d+$/.test(rightPart);
    if (leftNumeric && rightNumeric) {
      const order = compareNumericStrings(leftPart, rightPart);
      // Numerically equal but string-different (e.g. "01" vs "1"): keep
      // comparing the next prerelease identifiers instead of returning 0.
      if (order !== 0) return order;
      continue;
    }
    if (leftNumeric) return -1;
    if (rightNumeric) return 1;
    return leftPart < rightPart ? -1 : 1;
  }
  return 0;
}

/** One parsed `execdVersionAllowed` range. */
export type ExecdVersionRange =
  | { kind: "any" }
  | { kind: "caret"; min: SemVerParts }
  | { kind: "exact"; version: SemVerParts };

/**
 * Parses an allowed range: `*` (anything), `^X.Y.Z` (same major, at least the
 * given version) or an exact `X.Y.Z`. `null` when the string is none of those.
 */
export function parseExecdVersionRange(range: string): ExecdVersionRange | null {
  const trimmed = range.trim();
  if (!EXECD_VERSION_RANGE_RE.test(trimmed)) return null;
  if (trimmed === "*") return { kind: "any" };
  const caret = trimmed.includes("^");
  const version = parseSemVer(trimmed.replace("^", ""));
  if (version === null) return null;
  return caret ? { kind: "caret", min: version } : { kind: "exact", version };
}

/**
 * Whether an installed execd `version` satisfies the allowed `range`.
 * `*` blocks nothing — not even an unparseable version. Any other range
 * requires a parseable installed version: `^X.Y.Z` admits the same major at
 * or above `X.Y.Z`, an exact range admits only that version.
 */
/** Renders parsed parts back to a comparable SemVer string. */
function semVerString(parts: SemVerParts): string {
  const core = `${parts.major}.${parts.minor}.${parts.patch}`;
  return parts.prerelease.length > 0 ? `${core}-${parts.prerelease.join(".")}` : core;
}

export function execdVersionSatisfies(version: string, range: string): boolean {
  const parsedRange = parseExecdVersionRange(range);
  if (parsedRange === null) return false;
  if (parsedRange.kind === "any") return true;
  const parsed = parseSemVer(version);
  if (parsed === null) return false;
  if (parsedRange.kind === "exact") {
    return compareSemVer(semVerString(parsed), semVerString(parsedRange.version)) === 0;
  }
  // `^X.Y.Z`: same major and at least X.Y.Z (a pre-release of a higher core
  // version still counts, per plain SemVer precedence within the major).
  return (
    parsed.major === parsedRange.min.major &&
    (compareSemVer(semVerString(parsed), semVerString(parsedRange.min)) ?? -1) >= 0
  );
}

/**
 * The default Unix domain socket of a host-wide `muzzle-execd` (the systemd
 * unit's `RuntimeDirectory=muzzle` + `exec.sock`). One constant so the
 * client default, the daemon unit and the docs cannot drift apart.
 */
export const DEFAULT_EXECD_SOCKET_PATH = "/run/muzzle/exec.sock";

/**
 * The group that owns the UDS and the runtime directory; the agent user must
 * be added to it. ONE owner (SSOT-12): the unit generator, the executor's
 * compiled-in defaults and the installer's path table all read it.
 */
export const DEFAULT_EXECD_SOCKET_GROUP = "muzzle-sudo";

/**
 * The replay-ledger (`used_jti` store) path inside the executor's state
 * directory. Derived from the shared state dir so the unit, the executor
 * default and the ops path table cannot drift (SSOT-12).
 */
export const DEFAULT_EXECD_JTI_DB_PATH = `${DEFAULT_EXECD_STATE_DIR}/jti.db`;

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
  "protocol_mismatch",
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

/**
 * Encodes one request frame with its trailing newline — the write half of the
 * NDJSON framing `parseExecdRequest` reads (0.10.14 T44). The three execd
 * clients (clients/basic/src/execd/client.ts, clients/execd/src/probe.ts,
 * scripts/smoke-execd-client.ts) each hand-rolled this exact byte shape; the
 * encoder is the single owner so the wire contract cannot drift. The READ
 * sides deliberately stay local: their stream semantics differ (async-iterator
 * multi-frame with byte caps and abort handling vs event-based first-frame
 * reads), which a shared reader would have to parameterize into noise.
 */
export function encodeExecdRequest(
  id: number,
  op: ExecdOp,
  params: Record<string, unknown>,
): string {
  const frame: ExecdRequest = { id, op, params };
  return `${JSON.stringify(frame)}\n`;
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
  pinnedGrantKids: string[];
  callerUid: number;
}

export interface ExecdPrepareParams {
  command: string;
  args?: string[];
  cwd?: string;
}

/** `prepare` answer: the resolved execution plan plus the host's compiled ceilings. */
export interface ExecdPrepareResult {
  hostId: string;
  callerUid: number;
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
// The shared @muzzle/protocol/guards predicates (imported above) — one
// implementation for every consumer, so a frame shape and its wire guard
// cannot drift apart.

/** Runtime guard for a `probe` result crossing the UDS (shape only; version skew is the caller's call). */
export function isExecdProbeResult(value: unknown): value is ExecdProbeResult {
  if (!isRecord(value) || value.available !== true) return false;
  if (!isString(value.version) || !isString(value.os) || !isString(value.arch)) return false;
  if (!isString(value.hostId)) return false;
  return isStringArray(value.pinnedGrantKids) && isSafeInteger(value.callerUid);
}

/** Runtime guard for a `prepare` result crossing the UDS. */
export function isExecdPrepareResult(value: unknown): value is ExecdPrepareResult {
  if (!isRecord(value)) return false;
  if (!isString(value.hostId) || !isSafeInteger(value.callerUid)) return false;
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
