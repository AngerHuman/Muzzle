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

const EXCLAVE_ID_MAX_CHARS = 128;

export type AdminRequest = { kind: "resync" } | { kind: "sessions.get"; exclaveId: string };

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

  return null;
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
