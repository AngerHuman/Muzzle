import { basename } from "node:path";
import {
  BUILD_TARGETS,
  SHA256_HEX_RE,
  SUDO_POLICIES,
  SUDO_REQUEST_LIMITS,
  SUDO_REQUEST_STATUSES,
  type SudoExecdDownloadTokenParams,
  type SudoPolicy,
  type SudoReportParams,
  type SudoRequestParams,
  type SudoRequestStatus,
  type SudoStatusParams,
} from "@muzzle/protocol";
import { HOST_ID_RE } from "@muzzle/protocol/host-state";
import {
  type ArrayOfOptions,
  CoerceNumber,
  Custom,
  Default,
  IsArrayOf,
  IsBlankAsAbsent,
  IsBoolean,
  IsEnum,
  IsIn,
  IsInt,
  IsNotEmpty,
  IsNullable,
  IsOptional,
  IsString,
  isAbsolutePath,
  Matches,
  Max,
  MaxLength,
  Min,
  MinLength,
  STRICT_VALIDATE_OPTIONS,
  Transform,
  Trim,
  type ValidationIssue,
  Validator,
  type ValidatorClass,
} from "@muzzle/validator";
import { SudoError, type SudoRequestsCursor } from "./types";

/**
 * The sudo gate's validation: one compiled DTO per op params shape and one per
 * REST body, in the `@muzzle/validator` style of `features/vault/ops.ts`.
 * Every violation throws `SudoError("bad_request", <message>, { reason })` —
 * the field path is the machine `reason`, so ops and REST cannot drift into
 * different verdicts for the same frame.
 *
 * Decorator order is bottom-up: `@IsOptional()` / `@IsNullable()` /
 * `@Default()` sit BELOW the checks they guard, and `@Transform` clamps after
 * the integer check has passed.
 */

// Wire limits come from the shared kernel (@muzzle/protocol/sudo) — one source
// of truth for the server, the clients and the web types.
const {
  maxCommandLength: MAX_COMMAND_LENGTH,
  maxExecPathLength: MAX_EXEC_PATH_LENGTH,
  maxArgs: MAX_ARGS,
  maxArgLength: MAX_ARG_LENGTH,
  maxCwdLength: MAX_CWD_LENGTH,
  maxReasonLength: MAX_REASON_LENGTH,
  maxRequestIdLength: MAX_REQUEST_ID_LENGTH,
  maxHostIdLength: MAX_HOST_ID_LENGTH,
  minTimeoutMs: MIN_TIMEOUT_MS,
  maxTimeoutMs: MAX_TIMEOUT_MS,
} = SUDO_REQUEST_LIMITS;

/**
 * Audit-history query caps (`GET /api/sudo/requests`, cursor paging, no
 * COUNT). The page cap doubles as the payload cap (F63): list rows carry a
 * bounded args preview, not the argv, so 200 rows stay a small response.
 */
export const DEFAULT_REQUESTS_LIMIT = 200;
export const MAX_REQUESTS_LIMIT = 200;

/** Unicode control category: NUL/C0, DEL and C1 never ride an argv path. */
const CONTROL_CHAR_RE = /\p{Cc}/u;
const MAX_SIGNAL_LENGTH = 64;

// --- messages (the 422 bodies and op error texts the tests assert) ------------

const COMMAND_MESSAGE = `command must be a non-empty string without "/" and at most ${MAX_COMMAND_LENGTH} chars.`;
const EXEC_PATH_MESSAGE = `execPath must be an absolute path without ".." or control chars, at most ${MAX_EXEC_PATH_LENGTH} chars.`;
const SHA256_MESSAGE = "binarySha256 must be a 64-char lowercase hex digest.";
// The shape regex is the shared @muzzle/protocol/host-state HOST_ID_RE
// (8..128 chars); the Min/MaxLength decorators below carry the same bounds
// from SUDO_REQUEST_LIMITS so the two owners cannot drift silently.
const HOST_ID_MESSAGE = `hostId must be 8..${MAX_HOST_ID_LENGTH} chars of letters, digits, ".", "_" or "-".`;
const CALLER_UID_MESSAGE = "callerUid must be a whole number >= 1.";
const CWD_MESSAGE = `cwd must be an absolute path without ".." and at most ${MAX_CWD_LENGTH} chars.`;
const ARGS_MESSAGE = `args must be an array of at most ${MAX_ARGS} NUL-free strings (at most ${MAX_ARG_LENGTH} chars each).`;
const REASON_MESSAGE = `reason must be a non-empty string of at most ${MAX_REASON_LENGTH} chars.`;
const TIMEOUT_MESSAGE = "timeoutMs must be a whole number of milliseconds.";
const REQUEST_ID_MESSAGE = `requestId must be a non-empty string of at most ${MAX_REQUEST_ID_LENGTH} chars.`;
const JTI_MESSAGE = "jti must be a string.";
const EXIT_CODE_MESSAGE = "exitCode must be a whole number or null.";
const SIGNAL_MESSAGE = `signal must be a string of at most ${MAX_SIGNAL_LENGTH} chars or null.`;
const DURATION_MESSAGE = "durationMs must be a whole number of milliseconds >= 0.";
const OUTCOME_BYTES_MESSAGE = "stdoutBytes and stderrBytes must be whole numbers >= 0.";
const TRUNCATED_MESSAGE = "truncated must be a boolean.";
const OUTPUT_SHA_MESSAGE = "outputSha256 must be a 64-char lowercase hex digest or null.";
const ENABLED_MESSAGE = "enabled must be a boolean.";
const POLICY_MESSAGE = `policy must be one of: ${SUDO_POLICIES.join(", ")}.`;
const KILL_MESSAGE = "killInFlight must be a boolean.";

// --- custom predicates ----------------------------------------------------------

/** `command` is a bare binary name; the path lives in `execPath`, the gate matches on the name. */
function isBareName(value: unknown): boolean {
  return typeof value === "string" && !value.includes("/");
}

/** `execPath` adds the control-char ban on top of the absolute-path shape. */
function isExecPath(value: unknown): boolean {
  return isAbsolutePath(value) && !CONTROL_CHAR_RE.test(value);
}

/** `timeoutMs` is clamped into range, never rejected (wire contract). */
function clampTimeoutMs(value: unknown): unknown {
  return typeof value === "number" && Number.isInteger(value)
    ? Math.min(Math.max(value, MIN_TIMEOUT_MS), MAX_TIMEOUT_MS)
    : value;
}

const ARGS_SCOPE: ArrayOfOptions = {
  message: ARGS_MESSAGE,
  maxSize: MAX_ARGS,
  maxSizeMessage: ARGS_MESSAGE,
  itemMessage: ARGS_MESSAGE,
  itemMaxLength: MAX_ARG_LENGTH,
  itemMaxLengthMessage: ARGS_MESSAGE,
  itemNoNul: true,
  itemNoNulMessage: ARGS_MESSAGE,
};

// --- error lifting ----------------------------------------------------------------

/**
 * The first issue becomes the error: its message is the REST 422 body / op
 * ErrorMessage text, and its field path the machine `reason` (item paths like
 * `args[0]` collapse to the field). A non-object input has no field, so it
 * answers `params`.
 */
function badRequest(issues: ValidationIssue[]): never {
  const [issue] = issues;
  const field = issue?.path.split("[")[0] ?? "";
  throw new SudoError("bad_request", issue?.message ?? "Invalid input.", {
    reason: field === "" ? "params" : field,
  });
}

function parseSudoDto<T>(Dto: ValidatorClass<T>, raw: unknown): T {
  const result = Dto.validate<T>(raw);
  if (!result.ok) badRequest(result.issues);
  return result.value;
}

// --- DTOs ------------------------------------------------------------------------

/** The `sudo.request` op params; `requestId` doubles as the idempotency key. */
class SudoRequestParamsDto extends Validator {
  @Custom(isBareName, COMMAND_MESSAGE)
  @MaxLength(MAX_COMMAND_LENGTH, COMMAND_MESSAGE)
  @IsNotEmpty(COMMAND_MESSAGE)
  @IsString(COMMAND_MESSAGE)
  command: string;

  @Custom(isExecPath, EXEC_PATH_MESSAGE)
  @MaxLength(MAX_EXEC_PATH_LENGTH, EXEC_PATH_MESSAGE)
  @IsString(EXEC_PATH_MESSAGE)
  execPath: string;

  @Matches(SHA256_HEX_RE, SHA256_MESSAGE)
  @IsString(SHA256_MESSAGE)
  binarySha256: string;

  @Matches(HOST_ID_RE, HOST_ID_MESSAGE)
  @MaxLength(MAX_HOST_ID_LENGTH, HOST_ID_MESSAGE)
  @MinLength(8, HOST_ID_MESSAGE)
  @IsString(HOST_ID_MESSAGE)
  hostId: string;

  @Min(1, CALLER_UID_MESSAGE)
  @IsInt(CALLER_UID_MESSAGE)
  callerUid: number;

  @IsArrayOf("string", ARGS_SCOPE)
  @IsOptional()
  args?: string[];

  @Custom(isAbsolutePath, CWD_MESSAGE)
  @MaxLength(MAX_CWD_LENGTH, CWD_MESSAGE)
  @IsString(CWD_MESSAGE)
  cwd: string;

  @MaxLength(MAX_REASON_LENGTH, REASON_MESSAGE)
  @IsNotEmpty(REASON_MESSAGE)
  @IsString(REASON_MESSAGE)
  reason: string;

  // Clamped after the integer check, so a present-but-huge value is capped.
  @Transform(clampTimeoutMs)
  @IsInt(TIMEOUT_MESSAGE)
  @IsOptional()
  timeoutMs?: number;

  @MaxLength(MAX_REQUEST_ID_LENGTH, REQUEST_ID_MESSAGE)
  @IsNotEmpty(REQUEST_ID_MESSAGE)
  @IsString(REQUEST_ID_MESSAGE)
  @IsOptional()
  requestId?: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** The `sudo.status` op params: one request id, scoped to the calling exclave. */
class SudoStatusParamsDto extends Validator {
  @MaxLength(MAX_REQUEST_ID_LENGTH, REQUEST_ID_MESSAGE)
  @IsNotEmpty(REQUEST_ID_MESSAGE)
  @IsString(REQUEST_ID_MESSAGE)
  requestId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** The `sudo.report` op params: the audit half of the request lifecycle. */
class SudoReportParamsDto extends Validator {
  @MaxLength(MAX_REQUEST_ID_LENGTH, REQUEST_ID_MESSAGE)
  @IsNotEmpty(REQUEST_ID_MESSAGE)
  @IsString(REQUEST_ID_MESSAGE)
  requestId: string;

  @IsString(JTI_MESSAGE)
  @IsOptional()
  jti?: string;

  @IsInt(EXIT_CODE_MESSAGE)
  @IsNullable()
  exitCode: number | null;

  @MaxLength(MAX_SIGNAL_LENGTH, SIGNAL_MESSAGE)
  @IsString(SIGNAL_MESSAGE)
  @IsNullable()
  @IsOptional()
  signal?: string | null;

  @Min(0, DURATION_MESSAGE)
  @IsInt(DURATION_MESSAGE)
  durationMs: number;

  @Min(0, OUTCOME_BYTES_MESSAGE)
  @IsInt(OUTCOME_BYTES_MESSAGE)
  stdoutBytes: number;

  @Min(0, OUTCOME_BYTES_MESSAGE)
  @IsInt(OUTCOME_BYTES_MESSAGE)
  stderrBytes: number;

  @IsBoolean(TRUNCATED_MESSAGE)
  truncated: boolean;

  @Matches(SHA256_HEX_RE, OUTPUT_SHA_MESSAGE)
  @IsString(OUTPUT_SHA_MESSAGE)
  @IsNullable()
  outputSha256: string | null;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** The `PATCH /api/exclaves/:id/sudo` body: every field optional, `policy` gated to `always`. */
class SudoPolicyPatchDto extends Validator {
  @IsBoolean(ENABLED_MESSAGE)
  @IsOptional()
  enabled?: boolean;

  @IsEnum(SUDO_POLICIES, POLICY_MESSAGE)
  @IsOptional()
  policy?: SudoPolicy;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** The `POST .../sudo/revoke` body: `killInFlight` optional, default true. */
class SudoRevokeBodyDto extends Validator {
  // @Default(true) runs before the check (decorator order is bottom-up): an
  // absent killInFlight means true, an explicit non-boolean still fails.
  @IsBoolean(KILL_MESSAGE)
  @Default(true)
  killInFlight: boolean;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

const TARGET_MESSAGE = `target must be one of: ${BUILD_TARGETS.join(", ")}.`;

/**
 * The `sudo.execdDownloadToken` params: an optional target matching the
 * exclave's build target; the DTO only keeps garbage off the wire.
 */
class SudoExecdDownloadTokenParamsDto extends Validator {
  @IsIn(BUILD_TARGETS, TARGET_MESSAGE)
  @IsString(TARGET_MESSAGE)
  @IsOptional()
  target?: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

// --- public API ---------------------------------------------------------------------

/**
 * Validates `sudo.request` params. `timeoutMs` is clamped into
 * `SUDO_REQUEST_LIMITS` bounds instead of rejected; `basename(execPath)` must
 * equal `command` so the signed spec is self-consistent (the executor's
 * `prepare` resolves the pair, the grant signs it as-is).
 */
export function validateSudoRequestParams(params: unknown): SudoRequestParams {
  const value = parseSudoDto(SudoRequestParamsDto, params);
  if (basename(value.execPath) !== value.command) {
    throw new SudoError(
      "bad_request",
      `execPath basename "${basename(value.execPath)}" does not match command "${value.command}".`,
      { reason: "basename_mismatch" },
    );
  }
  return value;
}

/** Validates `sudo.status` params. */
export function validateSudoStatusParams(params: unknown): SudoStatusParams {
  return parseSudoDto(SudoStatusParamsDto, params);
}

/** Validates `sudo.report` params. */
export function validateSudoReportParams(params: unknown): SudoReportParams {
  return parseSudoDto(SudoReportParamsDto, params);
}

/** The validated `PATCH /api/exclaves/:id/sudo` body. */
export interface ValidatedPolicyPatch {
  enabled?: boolean;
  policy?: SudoPolicy;
}

/**
 * Validates the policy patch body. The DB CHECK and the wire admit
 * `approve`/`lease`, but only the auto-approve gate is open, so they answer
 * a named error instead of failing `IsEnum` (the TODO flow opens them).
 */
export function validatePolicyPatch(body: unknown): ValidatedPolicyPatch {
  const patch = parseSudoDto(SudoPolicyPatchDto, body);
  if (patch.policy !== undefined && patch.policy !== "always") {
    throw new SudoError("bad_request", "Only policy 'always' is enabled.", {
      reason: "policy_not_supported",
    });
  }
  return patch;
}

/** Validates the revoke body: `killInFlight` optional, default true. */
export function validateRevokeBody(body: unknown): { killInFlight: boolean } {
  return parseSudoDto(SudoRevokeBodyDto, body);
}

/** Validates `sudo.execdDownloadToken` params. */
export function validateSudoExecdDownloadTokenParams(
  params: unknown,
): SudoExecdDownloadTokenParams {
  return parseSudoDto(SudoExecdDownloadTokenParamsDto, params);
}

const BEFORE_CURSOR_MESSAGE =
  "before must be a base64url cursor of { createdAt, id } from a previous page.";

/** Encodes one page boundary as an opaque, padding-free base64url cursor. */
export function encodeCursor(cursor: SudoRequestsCursor): string {
  return Buffer.from(JSON.stringify(cursor), "utf8").toString("base64url");
}

/**
 * Decodes and validates a `before` param. Everything that is not a canonical
 * cursor — noise, non-JSON, a missing or empty `id`, a non-canonical ISO
 * `createdAt` — answers one named `bad_request`, so a broken paging loop
 * surfaces instead of silently restarting from the first page.
 */
export function parseBeforeCursor(raw: string): SudoRequestsCursor {
  const cursor = decodeCursor(raw);
  if (cursor === undefined) {
    throw new SudoError("bad_request", BEFORE_CURSOR_MESSAGE, { reason: "before" });
  }
  return cursor;
}

/**
 * The cursor the raw string hides, or `undefined` for anything malformed.
 *
 * Documented exception to the AGENTS.md validator rule: this is a byte-exact
 * base64url + canonical-ISO round-trip parser, not a field-shape check — the
 * `new Date(createdAt).toISOString() === createdAt` re-encode test has no
 * decorator equivalent, so it stays handwritten with a reason.
 */
function decodeCursor(raw: string): SudoRequestsCursor | undefined {
  // Byte-exact canonical form first: Node's base64url decoder silently
  // ignores `=` padding and non-alphabet bytes, so without this re-encode
  // check a padded or noise-injected cursor would decode to a valid value
  // and the pagination would silently continue from a non-canonical string.
  // `encodeCursor` always emits the padding-free canonical form, so a
  // legitimate cursor round-trips through this check unchanged.
  if (Buffer.from(raw, "base64url").toString("base64url") !== raw) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(raw, "base64url").toString("utf8"));
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null) return undefined;
  const { createdAt, id } = parsed as Record<string, unknown>;
  if (typeof createdAt !== "string" || typeof id !== "string" || id === "") return undefined;
  // Canonical ISO or nothing: `Date.parse` also accepts loose shapes whose
  // re-encoding would not match, and a cursor must round-trip byte-exact.
  if (!Number.isFinite(Date.parse(createdAt))) return undefined;
  if (new Date(createdAt).toISOString() !== createdAt) return undefined;
  return { createdAt, id };
}

/** `GET /api/sudo/requests` query params: filters, an opaque `(created_at, id)` cursor, a page cap. */
export interface SudoRequestsQuery {
  exclaveId?: string;
  status?: SudoRequestStatus;
  before?: SudoRequestsCursor;
  limit: number;
  /**
   * Detail read (F63): when present, the answer is the single full record
   * (with the complete `args` argv) for this request id instead of a page.
   */
  requestId?: string;
}

const LIMIT_FILTER_MESSAGE = `limit must be a whole number between 1 and ${MAX_REQUESTS_LIMIT}.`;

/**
 * The `GET /api/sudo/requests` query as one DTO (AGENTS.md). Field order is the
 * historical check order (requestId, status, limit); blank params read as
 * absent. `limit` is coerced after `@IsBlankAsAbsent`, so a blank value takes
 * the caller's default instead of becoming `0`; `status`/`requestId` messages
 * echo the raw param. `before` stays a documented exception (`decodeCursor`):
 * a byte-exact cursor round-trip has no decorator equivalent.
 */
class SudoRequestsQueryDto extends Validator {
  // IsBlankAsAbsent sits at the very bottom so an absent/blank param is omitted
  // before any check runs (the caller maps null to undefined).
  // Same bound as the params DTO's `requestId`; the id is only a lookup key
  // here, but it must not be unbounded.
  @MaxLength(MAX_REQUEST_ID_LENGTH, REQUEST_ID_MESSAGE)
  @IsNotEmpty(REQUEST_ID_MESSAGE)
  @IsString(REQUEST_ID_MESSAGE)
  @IsBlankAsAbsent()
  requestId?: string;

  @IsIn(SUDO_REQUEST_STATUSES, {
    message: (args) => `Unknown status filter "${String(args.value)}".`,
  })
  @IsString({ message: (args) => `Unknown status filter "${String(args.value)}".` })
  @IsBlankAsAbsent()
  status?: SudoRequestStatus;

  @Max(MAX_REQUESTS_LIMIT, LIMIT_FILTER_MESSAGE)
  @Min(1, LIMIT_FILTER_MESSAGE)
  @IsInt(LIMIT_FILTER_MESSAGE)
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString(LIMIT_FILTER_MESSAGE)
  @IsOptional()
  limit?: number;

  @IsString()
  @IsBlankAsAbsent()
  exclaveId?: string;
}

/**
 * Parses the audit-history query. Empty params are the client's honest "no
 * filter"; an unknown status, an out-of-range limit or a `before` that is not a
 * canonical cursor is a `bad_request`, not a silent default — a paging bug
 * must surface, not hide behind a cap.
 */
export function parseRequestsQuery(query: URLSearchParams): SudoRequestsQuery {
  const get = (name: string) => query.get(name) ?? undefined;
  const result = SudoRequestsQueryDto.validate({
    requestId: get("requestId"),
    status: get("status"),
    limit: get("limit"),
    exclaveId: get("exclaveId"),
  });
  if (!result.ok) badRequest(result.issues);
  const parsed = result.value;

  const beforeParam = query.get("before");
  return {
    ...(parsed.exclaveId !== undefined ? { exclaveId: parsed.exclaveId } : {}),
    ...(parsed.status !== undefined ? { status: parsed.status } : {}),
    ...(beforeParam !== null && beforeParam !== ""
      ? { before: parseBeforeCursor(beforeParam) }
      : {}),
    ...(parsed.requestId !== undefined ? { requestId: parsed.requestId } : {}),
    limit: parsed.limit ?? DEFAULT_REQUESTS_LIMIT,
  };
}
