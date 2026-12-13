import { basename } from "node:path";
import {
  SUDO_POLICIES,
  SUDO_REQUEST_LIMITS,
  SUDO_REQUEST_STATUSES,
  type SudoPolicy,
  type SudoReportParams,
  type SudoRequestParams,
  type SudoRequestStatus,
  type SudoStatusParams,
} from "@muzzle/protocol";
import {
  type ArrayOfOptions,
  type CompiledValidator,
  Custom,
  Default,
  IsArrayOf,
  IsBoolean,
  IsEnum,
  IsInt,
  IsNotEmpty,
  IsNullable,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  Min,
  MinLength,
  Transform,
  type ValidationIssue,
} from "@muzzle/validator";
import { compileDto } from "../../core/validation";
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
  maxProfileLength: MAX_PROFILE_LENGTH,
  minTimeoutMs: MIN_TIMEOUT_MS,
  maxTimeoutMs: MAX_TIMEOUT_MS,
  maxAllowedBins: MAX_ALLOWED_BINS,
  maxAllowedBinLength: MAX_ALLOWED_BIN_LENGTH,
} = SUDO_REQUEST_LIMITS;

/**
 * Audit-history query caps (`GET /api/sudo/requests`, cursor paging, no
 * COUNT). The page cap doubles as the payload cap (F63): list rows carry a
 * bounded args preview, not the argv, so 200 rows stay a small response.
 */
export const DEFAULT_REQUESTS_LIMIT = 200;
export const MAX_REQUESTS_LIMIT = 200;

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const HOST_ID_RE = /^[A-Za-z0-9_.-]+$/;
/** Unicode control category: NUL/C0, DEL and C1 never ride an argv path. */
const CONTROL_CHAR_RE = /\p{Cc}/u;
const MAX_SIGNAL_LENGTH = 64;

// --- messages (the 422 bodies and op error texts the tests assert) ------------

const COMMAND_MESSAGE = `command must be a non-empty string without "/" and at most ${MAX_COMMAND_LENGTH} chars.`;
const EXEC_PATH_MESSAGE = `execPath must be an absolute path without ".." or control chars, at most ${MAX_EXEC_PATH_LENGTH} chars.`;
const SHA256_MESSAGE = "binarySha256 must be a 64-char lowercase hex digest.";
const HOST_ID_MESSAGE = `hostId must be 8..${MAX_HOST_ID_LENGTH} chars of letters, digits, ".", "_" or "-".`;
const CALLER_UID_MESSAGE = "callerUid must be a whole number >= 1.";
const CWD_MESSAGE = `cwd must be an absolute path without ".." and at most ${MAX_CWD_LENGTH} chars.`;
const ARGS_MESSAGE = `args must be an array of at most ${MAX_ARGS} NUL-free strings (at most ${MAX_ARG_LENGTH} chars each).`;
const REASON_MESSAGE = `reason must be a non-empty string of at most ${MAX_REASON_LENGTH} chars.`;
const TIMEOUT_MESSAGE = "timeoutMs must be a whole number of milliseconds.";
const PROFILE_MESSAGE = `profile must be a string of at most ${MAX_PROFILE_LENGTH} chars.`;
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
const ALLOWED_BINS_MESSAGE = `allowedBins must be an array of at most ${MAX_ALLOWED_BINS} strings (at most ${MAX_ALLOWED_BIN_LENGTH} chars each).`;
const KILL_MESSAGE = "killInFlight must be a boolean.";

// --- custom predicates ----------------------------------------------------------

/** `command` is a bare binary name; the path lives in `execPath`, the gate matches on the name. */
function isBareName(value: unknown): boolean {
  return typeof value === "string" && !value.includes("/");
}

/** An absolute path without a `..` segment — the shape `cwd` and `execPath` share. */
function isAbsolutePath(value: unknown): value is string {
  return typeof value === "string" && value.startsWith("/") && !value.split("/").includes("..");
}

/** `execPath` adds the control-char ban on top of the absolute-path shape. */
function isExecPath(value: unknown): boolean {
  return isAbsolutePath(value) && !CONTROL_CHAR_RE.test(value);
}

/** `args` entries are NUL-free; the array shape itself is `IsArrayOf`'s job. */
function noNulArgs(value: unknown): boolean {
  if (!Array.isArray(value)) return true;
  return value.every((entry) => typeof entry !== "string" || !entry.includes("\0"));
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
};

const ALLOWED_BINS_SCOPE: ArrayOfOptions = {
  message: ALLOWED_BINS_MESSAGE,
  maxSize: MAX_ALLOWED_BINS,
  maxSizeMessage: ALLOWED_BINS_MESSAGE,
  itemMessage: ALLOWED_BINS_MESSAGE,
  itemMaxLength: MAX_ALLOWED_BIN_LENGTH,
  itemMaxLengthMessage: ALLOWED_BINS_MESSAGE,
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

function parseSudoDto<T>(validator: CompiledValidator<T>, raw: unknown): T {
  const result = validator.validate(raw);
  if (!result.ok) badRequest(result.issues);
  return result.value;
}

// --- DTOs ------------------------------------------------------------------------

/** The `sudo.request` op params; `requestId` doubles as the idempotency key. */
class SudoRequestParamsDto {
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

  @MaxLength(MAX_PROFILE_LENGTH, PROFILE_MESSAGE)
  @IsString(PROFILE_MESSAGE)
  @IsOptional()
  profile?: string;

  @Custom(noNulArgs, ARGS_MESSAGE)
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

  static readonly validator = compileDto(SudoRequestParamsDto);
}

/** The `sudo.status` op params: one request id, scoped to the calling exclave. */
class SudoStatusParamsDto {
  @MaxLength(MAX_REQUEST_ID_LENGTH, REQUEST_ID_MESSAGE)
  @IsNotEmpty(REQUEST_ID_MESSAGE)
  @IsString(REQUEST_ID_MESSAGE)
  requestId: string;

  static readonly validator = compileDto(SudoStatusParamsDto);
}

/** The `sudo.report` op params: the audit half of the request lifecycle. */
class SudoReportParamsDto {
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

  static readonly validator = compileDto(SudoReportParamsDto);
}

/** The `PATCH /api/exclaves/:id/sudo` body: every field optional, `policy` gated to v1. */
class SudoPolicyPatchDto {
  @IsBoolean(ENABLED_MESSAGE)
  @IsOptional()
  enabled?: boolean;

  @IsArrayOf("string", ALLOWED_BINS_SCOPE)
  @IsOptional()
  allowedBins?: string[];

  @IsEnum(SUDO_POLICIES, POLICY_MESSAGE)
  @IsOptional()
  policy?: SudoPolicy;

  static readonly validator = compileDto(SudoPolicyPatchDto);
}

/** The `POST .../sudo/revoke` body: `killInFlight` optional, default true. */
class SudoRevokeBodyDto {
  // @Default(true) runs before the check (decorator order is bottom-up): an
  // absent killInFlight means true, an explicit non-boolean still fails.
  @IsBoolean(KILL_MESSAGE)
  @Default(true)
  killInFlight: boolean;

  static readonly validator = compileDto(SudoRevokeBodyDto);
}

// --- public API ---------------------------------------------------------------------

/**
 * Validates `sudo.request` params. `timeoutMs` is clamped into
 * `SUDO_REQUEST_LIMITS` bounds instead of rejected; `basename(execPath)` must
 * equal `command` (the gate matches the allow-list on the bare name, so a
 * mismatched pair would pass the shape checks and fail the scope silently).
 */
export function validateSudoRequestParams(params: unknown): SudoRequestParams {
  const value = parseSudoDto(SudoRequestParamsDto.validator, params);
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
  return parseSudoDto(SudoStatusParamsDto.validator, params);
}

/** Validates `sudo.report` params. */
export function validateSudoReportParams(params: unknown): SudoReportParams {
  return parseSudoDto(SudoReportParamsDto.validator, params);
}

/** The v1-gated `PATCH /api/exclaves/:id/sudo` body. */
export interface ValidatedPolicyPatch {
  enabled?: boolean;
  allowedBins?: string[];
  policy?: SudoPolicy;
}

/**
 * Validates the policy patch body. The DB CHECK and the wire admit
 * `approve`/`lease`, but v1 opens only the auto-approve gate, so they answer
 * a named error instead of failing `IsEnum` (the TODO flow opens them).
 */
export function validatePolicyPatch(body: unknown): ValidatedPolicyPatch {
  const patch = parseSudoDto(SudoPolicyPatchDto.validator, body);
  if (patch.policy !== undefined && patch.policy !== "always") {
    throw new SudoError("bad_request", "Only policy 'always' is enabled in v1.", {
      reason: "policy_not_supported",
    });
  }
  return patch;
}

/** Validates the revoke body: `killInFlight` optional, default true. */
export function validateRevokeBody(body: unknown): { killInFlight: boolean } {
  return parseSudoDto(SudoRevokeBodyDto.validator, body);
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

/** The cursor the raw string hides, or `undefined` for anything malformed. */
function decodeCursor(raw: string): SudoRequestsCursor | undefined {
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

/**
 * Parses the audit-history query. Empty params are the client's honest "no
 * filter"; an unknown status, an out-of-range limit or a `before` that is not
 * a canonical cursor is a `bad_request`, not a silent default — a paging bug
 * must surface, not hide behind a cap.
 */
export function parseRequestsQuery(query: URLSearchParams): SudoRequestsQuery {
  const exclaveId = query.get("exclaveId");
  const statusParam = query.get("status");
  const beforeParam = query.get("before");
  const limitParam = query.get("limit");
  const requestIdParam = query.get("requestId");

  let requestId: string | undefined;
  if (requestIdParam !== null && requestIdParam !== "") {
    // Same bound as the params DTO's `requestId`; the id is only a lookup
    // key here, but it must not be unbounded.
    if (requestIdParam.length > MAX_REQUEST_ID_LENGTH) {
      throw new SudoError(
        "bad_request",
        `requestId must be a non-empty string of at most ${MAX_REQUEST_ID_LENGTH} chars.`,
        { reason: "requestId" },
      );
    }
    requestId = requestIdParam;
  }

  let status: SudoRequestStatus | undefined;
  if (statusParam !== null && statusParam !== "") {
    if (!(SUDO_REQUEST_STATUSES as readonly string[]).includes(statusParam)) {
      throw new SudoError("bad_request", `Unknown status filter "${statusParam}".`, {
        reason: "status",
      });
    }
    status = statusParam as SudoRequestStatus;
  }

  let limit = DEFAULT_REQUESTS_LIMIT;
  if (limitParam !== null && limitParam.trim() !== "") {
    const parsed = Number(limitParam);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > MAX_REQUESTS_LIMIT) {
      throw new SudoError(
        "bad_request",
        `limit must be a whole number between 1 and ${MAX_REQUESTS_LIMIT}.`,
        { reason: "limit" },
      );
    }
    limit = parsed;
  }

  return {
    ...(exclaveId !== null && exclaveId !== "" ? { exclaveId } : {}),
    ...(status !== undefined ? { status } : {}),
    ...(beforeParam !== null && beforeParam !== ""
      ? { before: parseBeforeCursor(beforeParam) }
      : {}),
    ...(requestId !== undefined ? { requestId } : {}),
    limit,
  };
}
