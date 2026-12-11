/**
 * Parsing and validation for the admin request surface (historical contract:
 * `docs/archive/protocol-v1.md`, "Admin requests"; current surface:
 * `server/README.md` §8). Pure module: no socket, no database, unit-testable.
 *
 * The surface is deliberately tiny. Read-heavy work — log pages, session
 * history — belongs to REST, which already validates, pages and rate-limits
 * itself; the socket carries only what a live feed needs: a floor to stand on
 * (`resync`) and a tail filter to keep (`logs.watch`). Nothing here returns
 * rows, so nothing here needs page sizes or cursors.
 *
 * Deny-by-default: a frame with an unrecognized `type` parses to `null` and is
 * silently ignored (never an error frame — old and new clients coexist);
 * a recognized type with invalid fields answers `bad_request`. Nothing is
 * coerced: strings are never run through `Number()`, out-of-range ids are
 * rejected, not clamped.
 *
 * Every request may carry `reqId` (string ≤ 64 chars or a non-negative safe
 * integer). Answers that cannot be told apart by type alone — a `snapshot`
 * and an `admin.error` — echo it, so the caller correlates by id instead of
 * guessing from payload identity. A malformed `reqId` is itself a
 * `bad_request`, answered without an echo. That is why the id is validated on
 * its own, before the rest of the frame: a rejected filter still needs the
 * usable id to echo.
 */

import {
  ADMIN_RESYNC_MIN_INTERVAL_MS,
  type AdminReqId,
  EXCLAVE_ID_MAX_CHARS,
  OP_STATUSES,
  type OpLogStatus,
  REQ_ID_MAX_CHARS,
} from "@muzzle/protocol";
import {
  Custom,
  IsBlankAsAbsent,
  IsEnum,
  IsOptional,
  MaxLength,
  OmitWhen,
} from "@muzzle/validator";
import { compileDto } from "../../core/validation";
import { OPS_METHOD_CHARS } from "../logs";

export type { AdminReqId };
export { ADMIN_RESYNC_MIN_INTERVAL_MS, EXCLAVE_ID_MAX_CHARS, REQ_ID_MAX_CHARS };

/** Ops-log filter as the admin tail accepts it (`""`/`null` = all). */
export interface AdminLogFilter {
  exclaveId?: string;
  method?: string;
  status?: OpLogStatus;
}

export type AdminRequest =
  | { kind: "resync"; reqId?: AdminReqId }
  | { kind: "logs.watch"; filter: AdminLogFilter; reqId?: AdminReqId }
  | { kind: "logs.unwatch" };

export interface AdminRequestError {
  ok: false;
  /** The request `type` the error answers. */
  for: string;
  code: "bad_request";
  message: string;
  /** Present when the frame carried a usable reqId. */
  reqId?: AdminReqId;
}

export type ParsedAdminRequest = { ok: true; request: AdminRequest } | AdminRequestError;

const REQ_ID_MESSAGE = `reqId must be a string of 1..${REQ_ID_MAX_CHARS} chars or a non-negative integer.`;
const EXCLAVE_ID_MESSAGE = `logs.watch exclaveId must be a string of 1..${EXCLAVE_ID_MAX_CHARS} chars.`;
const STATUS_MESSAGE = 'logs.watch status must be "ok" or "err".';
const METHOD_MESSAGE = `logs.watch method must be a string of at most ${OPS_METHOD_CHARS} chars.`;

/**
 * A correlation id is caller-chosen; both JSON scalars that survive a
 * round-trip are accepted, anything else is a client bug. `null` means "not
 * set", an empty string does not.
 */
function isReqId(value: unknown): boolean {
  if (typeof value === "string") return value.length >= 1 && value.length <= REQ_ID_MAX_CHARS;
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

class ReqIdFrameDto {
  @Custom(isReqId, REQ_ID_MESSAGE)
  @OmitWhen((value) => value === null)
  @IsOptional()
  reqId?: AdminReqId;

  static readonly validator = compileDto(ReqIdFrameDto);
}

/**
 * `null` and `""` are the client's honest "all", not a filter, so the keys are
 * simply absent from the parsed filter. A non-blank value must still match.
 */
class WatchFilterDto {
  // IsBlankAsAbsent drops ""/null before the steps; a non-blank value then
  // only needs the type and the length cap, both enforced by MaxLength.
  @MaxLength(EXCLAVE_ID_MAX_CHARS, EXCLAVE_ID_MESSAGE)
  @IsBlankAsAbsent()
  exclaveId?: string;

  // The method cap is the storage cap (`method` is clipped to it on INSERT),
  // so a filter that long could never match a stored row anyway.
  @MaxLength(OPS_METHOD_CHARS, METHOD_MESSAGE)
  @IsBlankAsAbsent()
  method?: string;

  @IsEnum(OP_STATUSES, STATUS_MESSAGE)
  @IsBlankAsAbsent()
  status?: OpLogStatus;

  static readonly validator = compileDto(WatchFilterDto);
}

type ReadReqId = { ok: true; value?: AdminReqId } | { ok: false; message: string };

/** The `reqId` half of a frame: a malformed id must never be echoed back. */
function readReqId(payload: Record<string, unknown>): ReadReqId {
  const result = ReqIdFrameDto.validator.validate(payload);
  if (!result.ok) return { ok: false, message: result.issues[0]?.message ?? REQ_ID_MESSAGE };
  return { ok: true, value: result.value.reqId };
}

/**
 * `null` means "not an admin request" (unknown or missing `type`): ignore the
 * frame, do not answer.
 */
export function parseAdminRequest(payload: Record<string, unknown>): ParsedAdminRequest | null {
  const type = payload.type;

  if (type === "resync") {
    const reqId = readReqId(payload);
    if (!reqId.ok) return badRequest("resync", reqId.message);
    return {
      ok: true,
      request: { kind: "resync", ...(reqId.value === undefined ? {} : { reqId: reqId.value }) },
    };
  }

  if (type === "logs.watch") {
    const reqId = readReqId(payload);
    if (!reqId.ok) return badRequest("logs.watch", reqId.message);

    const filter = WatchFilterDto.validator.validate(payload);
    if (!filter.ok) {
      return badRequest("logs.watch", filter.issues[0]?.message ?? EXCLAVE_ID_MESSAGE, reqId.value);
    }

    return {
      ok: true,
      request: {
        kind: "logs.watch",
        filter: filter.value,
        ...(reqId.value === undefined ? {} : { reqId: reqId.value }),
      },
    };
  }

  if (type === "logs.unwatch") {
    return { ok: true, request: { kind: "logs.unwatch" } };
  }

  return null;
}

function badRequest(forType: string, message: string, reqId?: AdminReqId): AdminRequestError {
  return {
    ok: false,
    for: forType,
    code: "bad_request",
    message,
    ...(reqId === undefined ? {} : { reqId }),
  };
}
