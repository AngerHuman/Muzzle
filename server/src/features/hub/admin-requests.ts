/**
 * Parsing and validation for the admin request surface (`docs/protocol-v1.md`,
 * "Admin requests"). Pure module: no socket, no database, unit-testable.
 *
 * Deny-by-default: a frame with an unrecognized `type` parses to `null` and is
 * silently ignored (never an error frame — old and new clients coexist);
 * a recognized type with invalid fields answers `bad_request`. Nothing is
 * coerced: strings are never run through `Number()`, out-of-range values are
 * rejected, not clamped.
 */

/** Sliding rate window for recognized request frames, mirroring ops. */
export const ADMIN_REQUEST_WINDOW_MS = 10_000;
export const ADMIN_REQUESTS_PER_WINDOW = 20;

/** Session history page size; kept identical to `GET /api/exclaves/:id/sessions`. */
export const ADMIN_SESSIONS_LIMIT = 100;

/** Log tail page size; `GET /api/logs` allows 1000, the tail caps tighter on purpose. */
export const ADMIN_LOG_PAGE_DEFAULT = 200;
export const ADMIN_LOG_PAGE_MAX = 500;

const EXCLAVE_ID_MAX_CHARS = 128;

/** Ops-log filter as the admin surface accepts it. */
export interface AdminLogFilter {
  exclaveId?: string;
  status?: "ok" | "err";
}

export type AdminRequest =
  | { kind: "resync" }
  | { kind: "sessions.get"; exclaveId: string }
  | { kind: "logs.subscribe"; filter: AdminLogFilter; limit: number }
  | { kind: "logs.more"; before: number; limit?: number }
  | { kind: "logs.unsubscribe" };

export interface AdminRequestError {
  ok: false;
  /** The request `type` the error answers. */
  for: string;
  code: "bad_request";
  message: string;
}

export type ParsedAdminRequest = { ok: true; request: AdminRequest } | AdminRequestError;

function isId(value: unknown, maxChars: number): value is string {
  return typeof value === "string" && value.length >= 1 && value.length <= maxChars;
}

/**
 * `null` means "not an admin request" (unknown or missing `type`): ignore the
 * frame, do not consume the rate window, do not answer.
 */
export function parseAdminRequest(payload: Record<string, unknown>): ParsedAdminRequest | null {
  const type = payload.type;

  if (type === "resync") return { ok: true, request: { kind: "resync" } };

  if (type === "sessions.get") {
    if (!isId(payload.exclaveId, EXCLAVE_ID_MAX_CHARS)) {
      return {
        ok: false,
        for: "sessions.get",
        code: "bad_request",
        message: "sessions.get requires an exclaveId string.",
      };
    }
    return { ok: true, request: { kind: "sessions.get", exclaveId: payload.exclaveId } };
  }

  if (type === "logs.subscribe") {
    const filter: AdminLogFilter = {};

    const exclaveId = payload.exclaveId;
    // `null` and `""` are the client's honest "all exclaves", not a filter.
    if (exclaveId !== undefined && exclaveId !== null && exclaveId !== "") {
      if (!isId(exclaveId, EXCLAVE_ID_MAX_CHARS)) {
        return badRequest("logs.subscribe", "logs.subscribe exclaveId must be a short string.");
      }
      filter.exclaveId = exclaveId;
    }

    const status = payload.status;
    if (status !== undefined && status !== null && status !== "") {
      if (status !== "ok" && status !== "err") {
        return badRequest("logs.subscribe", 'logs.subscribe status must be "ok" or "err".');
      }
      filter.status = status;
    }

    const limit = parseOptionalLimit(payload.limit, ADMIN_LOG_PAGE_DEFAULT);
    if (limit === INVALID) {
      return badRequest(
        "logs.subscribe",
        `logs.subscribe limit must be an integer 1..${ADMIN_LOG_PAGE_MAX}.`,
      );
    }
    return {
      ok: true,
      request: { kind: "logs.subscribe", filter, limit: limit ?? ADMIN_LOG_PAGE_DEFAULT },
    };
  }

  if (type === "logs.more") {
    const before = payload.before;
    if (typeof before !== "number" || !Number.isInteger(before) || before < 1) {
      return badRequest("logs.more", "logs.more requires a positive integer cursor.");
    }
    const limit = parseOptionalLimit(payload.limit, undefined);
    if (limit === INVALID) {
      return badRequest(
        "logs.more",
        `logs.more limit must be an integer 1..${ADMIN_LOG_PAGE_MAX}.`,
      );
    }
    return { ok: true, request: { kind: "logs.more", before, limit } };
  }

  if (type === "logs.unsubscribe") {
    return { ok: true, request: { kind: "logs.unsubscribe" } };
  }

  return null;
}

function badRequest(forType: string, message: string): AdminRequestError {
  return { ok: false, for: forType, code: "bad_request", message };
}

const INVALID = Symbol("invalid-limit");

/**
 * No coercion: `"10"` is invalid, `0` is invalid, `1.5` is invalid, `501` is
 * rejected rather than clamped — same posture as `GET /api/logs`.
 */
function parseOptionalLimit(
  value: unknown,
  fallback: number | undefined,
): number | typeof INVALID | undefined {
  if (value === undefined || value === null || value === "") return fallback;
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < 1 ||
    value > ADMIN_LOG_PAGE_MAX
  ) {
    return INVALID;
  }
  return value;
}

/**
 * Discards window entries older than `windowMs`. Returns the same array when
 * nothing was dropped (the common case; no allocation churn).
 */
export function pruneWindow(
  timestamps: number[],
  now: number,
  windowMs: number = ADMIN_REQUEST_WINDOW_MS,
): number[] {
  let firstFresh = 0;
  while (firstFresh < timestamps.length) {
    const stamp = timestamps[firstFresh];
    if (stamp === undefined || now - stamp < windowMs) break;
    firstFresh += 1;
  }
  return firstFresh === 0 ? timestamps : timestamps.slice(firstFresh);
}

export function windowExceeded(timestamps: number[]): boolean {
  return timestamps.length >= ADMIN_REQUESTS_PER_WINDOW;
}
