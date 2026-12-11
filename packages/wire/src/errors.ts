/**
 * Stable wire-error codes for the v2 wire contract (10-byte header).
 *
 * Codes are strings on purpose: they travel in `bye` payloads and in logs,
 * and a new code never renumbers an existing one. Numeric close codes stay a
 * kernel concern and are derived via `wireErrorToCloseCode`.
 */

export type WireErrorCode =
  | "bad_frame"
  | "bad_version"
  | "bad_schema"
  | "unknown_type"
  | "too_large";

export interface WireErrorDetails {
  readonly [key: string]: unknown;
}

/**
 * A protocol violation detected by the pure codec. The kernel maps
 * `bad_*`/`unknown_type` to close 1002 and `too_large` to close 1009.
 */
export class WireError extends Error {
  constructor(
    readonly code: WireErrorCode,
    message: string = code,
    readonly details?: WireErrorDetails,
  ) {
    super(message);
    this.name = "WireError";
  }
}

export function isWireError(value: unknown): value is WireError {
  return value instanceof WireError;
}

/** Close code for the structural error class: 1002 protocol error. */
const CLOSE_PROTOCOL_ERROR = 1002;
/** Close code for the resource error class: 1009 message too big. */
const CLOSE_TOO_BIG = 1009;

/**
 * Maps a wire error to the close code the kernel uses when it aborts the
 * connection: `too_large` → 1009, every other structural code → 1002.
 */
export function wireErrorToCloseCode(error: WireError): 1002 | 1009 {
  return error.code === "too_large" ? CLOSE_TOO_BIG : CLOSE_PROTOCOL_ERROR;
}
