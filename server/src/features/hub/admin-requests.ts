/**
 * Parsing and validation for the admin request surface (`docs/protocol-v1.md`,
 * "Admin requests"). Pure module: no socket, no database, unit-testable.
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
 * `bad_request`, answered without an echo.
 */

/** `ops_log.id` is a SQLite rowid; the cursor is a positive safe integer. */
export const EXCLAVE_ID_MAX_CHARS = 128;
export const REQ_ID_MAX_CHARS = 64;

/** Floor for `resync`: a snapshot read must not become a UI-driven SQL loop. */
export const ADMIN_RESYNC_MIN_INTERVAL_MS = 1_000;

/** Ops-log filter as the admin tail accepts it (`""`/`null` = all). */
export interface AdminLogFilter {
  exclaveId?: string;
  status?: "ok" | "err";
}

export type AdminReqId = string | number;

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

const INVALID = Symbol("invalid");

function isId(value: unknown): value is string {
  return typeof value === "string" && value.length >= 1 && value.length <= EXCLAVE_ID_MAX_CHARS;
}

/**
 * A correlation id is caller-chosen; both JSON scalars that survive a
 * round-trip are accepted, anything else is a client bug.
 */
function parseReqId(value: unknown): AdminReqId | undefined | typeof INVALID {
  if (value === undefined || value === null) return undefined;
  if (typeof value === "string" && value.length >= 1 && value.length <= REQ_ID_MAX_CHARS) {
    return value;
  }
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return value;
  return INVALID;
}

/**
 * `null` means "not an admin request" (unknown or missing `type`): ignore the
 * frame, do not answer.
 */
export function parseAdminRequest(payload: Record<string, unknown>): ParsedAdminRequest | null {
  const type = payload.type;

  if (type === "resync") {
    const reqId = parseReqId(payload.reqId);
    if (reqId === INVALID) return badRequest("resync", badReqIdMessage());
    return {
      ok: true,
      request: reqId === undefined ? { kind: "resync" } : { kind: "resync", reqId },
    };
  }

  if (type === "logs.watch") {
    const reqId = parseReqId(payload.reqId);
    if (reqId === INVALID) return badRequest("logs.watch", badReqIdMessage());

    const filter: AdminLogFilter = {};

    const exclaveId = payload.exclaveId;
    // `null` and `""` are the client's honest "all exclaves", not a filter.
    if (exclaveId !== undefined && exclaveId !== null && exclaveId !== "") {
      if (!isId(exclaveId)) {
        return badRequest("logs.watch", "logs.watch exclaveId must be a short string.", reqId);
      }
      filter.exclaveId = exclaveId;
    }

    const status = payload.status;
    if (status !== undefined && status !== null && status !== "") {
      if (status !== "ok" && status !== "err") {
        return badRequest("logs.watch", 'logs.watch status must be "ok" or "err".', reqId);
      }
      filter.status = status;
    }

    return {
      ok: true,
      request:
        reqId === undefined
          ? { kind: "logs.watch", filter }
          : { kind: "logs.watch", filter, reqId },
    };
  }

  if (type === "logs.unwatch") {
    return { ok: true, request: { kind: "logs.unwatch" } };
  }

  return null;
}

function badReqIdMessage(): string {
  return `reqId must be a string of 1..${REQ_ID_MAX_CHARS} chars or a non-negative integer.`;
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
