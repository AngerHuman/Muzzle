import {
  OPERATION_ID_RE,
  OPERATION_KINDS,
  OPERATION_LIMITS,
  type OperationKind,
  type OperationsCancelParams,
  type OperationsClaimParams,
  type OperationsGetParams,
  type OperationsWaitParams,
} from "@muzzle/protocol/operations";
import {
  IsIn,
  IsInt,
  IsNotEmpty,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
  STRICT_VALIDATE_OPTIONS,
  type ValidationIssue,
  Validator,
  type ValidatorClass,
} from "@muzzle/validator";
import { OperationsError } from "./types";

/**
 * The operations feature's validation: one compiled DTO per op params shape,
 * in the `@muzzle/validator` style of `features/sudo/validation.ts`. Every
 * violation throws `OperationsError("bad_request", <message>, { reason })` —
 * the field path is the machine `reason`, so the wire cannot drift into
 * different verdicts for the same frame.
 *
 * Decorator order is bottom-up: `@IsOptional()` sits BELOW the checks it
 * guards. STRICT options reject unknown keys — a typo like `operation_id`
 * must fail loudly rather than silently reading as an absent id.
 */

const OPERATION_ID_MESSAGE = "operationId must match op_<48 lowercase hex chars>.";
const WAIT_MS_MESSAGE = `waitMs must be a whole number of milliseconds between ${OPERATION_LIMITS.minWaitMs} and ${OPERATION_LIMITS.maxWaitMs}.`;
const KIND_MESSAGE = `kind must be one of: ${OPERATION_KINDS.join(", ")}.`;
const SUMMARY_MESSAGE = `summary must be a non-empty string of at most ${OPERATION_LIMITS.maxSummaryLength} chars.`;
const IDEMPOTENCY_KEY_MESSAGE = `idempotencyKey must be a non-empty string of at most ${OPERATION_LIMITS.maxIdempotencyKeyLength} chars.`;

/** The `operations.get` / `operations.claim` / `operations.cancel` params. */
class OperationIdParamsDto extends Validator {
  @Matches(OPERATION_ID_RE, OPERATION_ID_MESSAGE)
  @IsString(OPERATION_ID_MESSAGE)
  operationId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** The `operations.wait` params: the id plus an optional bounded wait slice. */
class OperationsWaitParamsDto extends Validator {
  @Matches(OPERATION_ID_RE, OPERATION_ID_MESSAGE)
  @IsString(OPERATION_ID_MESSAGE)
  operationId: string;

  @Max(OPERATION_LIMITS.maxWaitMs, WAIT_MS_MESSAGE)
  @Min(OPERATION_LIMITS.minWaitMs, WAIT_MS_MESSAGE)
  @IsInt(WAIT_MS_MESSAGE)
  @IsOptional()
  waitMs?: number;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** The kind field of the adapter-facing creation seam (PR 2/3 + tests). */
class OperationKindDto extends Validator {
  @IsIn(OPERATION_KINDS, KIND_MESSAGE)
  @IsString(KIND_MESSAGE)
  kind: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** The summary field of the adapter-facing creation seam. */
class OperationSummaryDto extends Validator {
  @MaxLength(OPERATION_LIMITS.maxSummaryLength, SUMMARY_MESSAGE)
  @IsNotEmpty(SUMMARY_MESSAGE)
  @IsString(SUMMARY_MESSAGE)
  summary: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** The idempotency key field of the adapter-facing creation seam. */
class OperationIdempotencyKeyDto extends Validator {
  @MaxLength(OPERATION_LIMITS.maxIdempotencyKeyLength, IDEMPOTENCY_KEY_MESSAGE)
  @IsNotEmpty(IDEMPOTENCY_KEY_MESSAGE)
  @IsString(IDEMPOTENCY_KEY_MESSAGE)
  idempotencyKey: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

// --- error lifting --------------------------------------------------------------------

/**
 * The first issue becomes the error: its message is the op ErrorMessage text,
 * and its field path the machine `reason`. A non-object input has no field,
 * so it answers `params`.
 */
function badRequest(issues: ValidationIssue[]): never {
  const [issue] = issues;
  const field = issue?.path.split("[")[0] ?? "";
  throw new OperationsError("bad_request", issue?.message ?? "Invalid input.", {
    reason: field === "" ? "params" : field,
  });
}

function parseOperationsDto<T>(Dto: ValidatorClass<T>, raw: unknown): T {
  const result = Dto.validate<T>(raw);
  if (!result.ok) badRequest(result.issues);
  return result.value;
}

// --- public API --------------------------------------------------------------------------

/** Validates `operations.get` params. */
export function validateOperationsGetParams(params: unknown): OperationsGetParams {
  return parseOperationsDto(OperationIdParamsDto, params);
}

/** Validates `operations.wait` params. */
export function validateOperationsWaitParams(params: unknown): OperationsWaitParams {
  return parseOperationsDto(OperationsWaitParamsDto, params);
}

/** Validates `operations.claim` params. */
export function validateOperationsClaimParams(params: unknown): OperationsClaimParams {
  return parseOperationsDto(OperationIdParamsDto, params);
}

/** Validates `operations.cancel` params. */
export function validateOperationsCancelParams(params: unknown): OperationsCancelParams {
  return parseOperationsDto(OperationIdParamsDto, params);
}

/**
 * Validates an operation kind at the adapter-facing creation seam. The
 * SQLite column admits any non-empty string (extensibility); THIS list is
 * the enforced enum, so an unknown kind fails here, never in the database.
 */
export function validateOperationKind(kind: unknown): OperationKind {
  return parseOperationsDto(OperationKindDto, { kind }).kind as OperationKind;
}

/** Validates the summary of the adapter-facing creation seam. */
export function validateOperationSummary(summary: unknown): string {
  return parseOperationsDto(OperationSummaryDto, { summary }).summary;
}

/** Validates the idempotency key of the adapter-facing creation seam. */
export function validateOperationIdempotencyKey(key: unknown): string {
  return parseOperationsDto(OperationIdempotencyKeyDto, { idempotencyKey: key }).idempotencyKey;
}
