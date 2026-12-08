/**
 * Stable wire-error codes for the v2 wire contract (16-byte header).
 *
 * Codes are strings on purpose: they travel in `bye` payloads and in logs,
 * and a new code never renumbers an existing one. Numeric close codes stay a
 * kernel concern and are derived via `wireErrorToCloseCode`.
 */

export type WireErrorCode =
  | "bad_frame"
  | "bad_seq"
  | "bad_version"
  | "bad_schema"
  | "unknown_type"
  | "too_large"
  | "slow_consumer";

export interface WireErrorDetails {
  readonly [key: string]: unknown;
}

/**
 * A protocol violation detected by the pure codec. The kernel maps
 * `bad_*`/`unknown_type` to close 1002 and `too_large`/`slow_consumer` to
 * close 1009.
 */
export class WireError extends Error {
  constructor(
    readonly code: WireErrorCode,
    message: string = code,
    readonly retryable: boolean = false,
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
export const CLOSE_PROTOCOL_ERROR = 1002;
/** Close code for the resource error class: 1009 message too big. */
export const CLOSE_TOO_BIG = 1009;

/**
 * Maps a wire error to the close code the kernel uses when it aborts the
 * connection: `bad_frame`/`bad_seq`/`bad_version`/`bad_schema`/`unknown_type`
 * → 1002; `too_large`/`slow_consumer` → 1009.
 */
export function wireErrorToCloseCode(error: WireError | WireErrorCode): 1002 | 1009 {
  const code = typeof error === "string" ? error : error.code;
  switch (code) {
    case "too_large":
    case "slow_consumer":
      return CLOSE_TOO_BIG;
    default:
      return CLOSE_PROTOCOL_ERROR;
  }
}
