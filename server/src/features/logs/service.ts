import type { Database } from "bun:sqlite";
import { OP_STATUSES } from "@muzzle/protocol";
import {
  CoerceNumber,
  Custom,
  IsBlankAsAbsent,
  IsIn,
  IsString,
  Transform,
} from "@muzzle/validator";
import { HttpError } from "../../core/errors";
import { compileDto } from "../../core/validation";
import { listOpLogs, type OpLogRecord, type OpLogStatus } from "./repository";

const DEFAULT_LIMIT = 200;
const MAX_LIMIT = 1000;

const STATUS_MESSAGE = (value: unknown) =>
  `Unknown status "${String(value)}"; expected "ok" or "err".`;
const BEFORE_MESSAGE = (value: unknown) =>
  `Invalid before "${String(value)}"; expected a positive integer cursor (an ops_log id).`;
const LIMIT_MESSAGE = (value: unknown) =>
  `Invalid limit "${String(value)}"; expected a positive integer.`;

/** `^\d{1,15}$` and >= 1, checked on the RAW string so the 400 echoes it verbatim. */
function isPositiveCursor(value: unknown): boolean {
  return typeof value === "string" && /^\d{1,15}$/.test(value) && Number(value) >= 1;
}

/** `^\d{1,7}$` and >= 1, checked on the RAW string so the 400 echoes it verbatim. */
function isPositiveLimit(value: unknown): boolean {
  return typeof value === "string" && /^\d{1,7}$/.test(value) && Number(value) >= 1;
}

/**
 * The `GET /api/logs` query as one DTO (AGENTS.md: query parsing goes through
 * @muzzle/validator). Field order is the historical error order (status, then
 * before, then limit); blank params read as absent. `before`/`limit` checks run
 * before `@CoerceNumber`, so their messages echo the raw string (`"00"`, not
 * `0`); `limit` is clamped to `MAX_LIMIT` after the integer check.
 */
class OpLogsQueryDto {
  // IsBlankAsAbsent sits at the very bottom so an absent/blank param is omitted
  // before any check runs (null was mapped to undefined by the caller).
  @IsIn(OP_STATUSES, { message: (args) => STATUS_MESSAGE(args.value) })
  @IsString({ message: (args) => STATUS_MESSAGE(args.value) })
  @IsBlankAsAbsent()
  status?: OpLogStatus;

  @CoerceNumber()
  @Custom(isPositiveCursor, { message: (args) => BEFORE_MESSAGE(args.value) })
  @IsString({ message: (args) => BEFORE_MESSAGE(args.value) })
  @IsBlankAsAbsent()
  before?: number;

  @Transform((value: never) => (typeof value === "number" ? Math.min(value, MAX_LIMIT) : value))
  @CoerceNumber()
  @Custom(isPositiveLimit, { message: (args) => LIMIT_MESSAGE(args.value) })
  @IsString({ message: (args) => LIMIT_MESSAGE(args.value) })
  @IsBlankAsAbsent()
  limit?: number;

  @IsString()
  @IsBlankAsAbsent()
  exclaveId?: string;

  @IsString()
  @IsBlankAsAbsent()
  method?: string;

  static readonly validator = compileDto(OpLogsQueryDto);
}

/**
 * Parses the `GET /api/logs` query string and returns the matching entries.
 *
 * Filters are validated rather than guessed: an unrecognized `status`, a
 * non-decimal `limit` or a bad `before` cursor answers `400` instead of
 * silently returning a wrong (apparently filtered/paged) list.
 *
 * `before` is the exclusive pagination cursor: the response contains only
 * rows with a smaller id. Callers that want to know whether older rows exist
 * request `limit + 1` and check the length — no COUNT query, no extra
 * protocol field.
 */
export function listOpLogsFromQuery(db: Database, url: URL): OpLogRecord[] {
  const params = url.searchParams;
  // `null` (absent param) maps to `undefined` so `@IsBlankAsAbsent` owns it.
  const result = OpLogsQueryDto.validator.validate({
    status: params.get("status") ?? undefined,
    before: params.get("before") ?? undefined,
    limit: params.get("limit") ?? undefined,
    exclaveId: params.get("exclaveId") ?? undefined,
    method: params.get("method") ?? undefined,
  });
  if (!result.ok) {
    throw new HttpError(400, result.issues[0]?.message ?? "Invalid query.");
  }
  const query = result.value;
  return listOpLogs(db, {
    exclaveId: query.exclaveId,
    method: query.method,
    status: query.status,
    before: query.before,
    limit: query.limit ?? DEFAULT_LIMIT,
  });
}
