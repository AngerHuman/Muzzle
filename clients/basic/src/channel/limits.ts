import { DEFAULT_OPS_MAX_CONCURRENT } from "@muzzle/protocol/vocabulary";
import { OP_REQUEST_MAX_BYTES, OP_RESULT_MAX_BYTES } from "@muzzle/wire";
import type { ExclaveLimits } from "./types";

/**
 * Server defaults for the advertised ops limits; a valid v2 `welcome` mirrors
 * them. `maxOpFrameBytes` bounds the client's OUTBOUND op requests and mirrors
 * the Hub's welcome `limits.maxBody`, which the Hub clamps to the `Op` request
 * wire cap (`OP_REQUEST_MAX_BYTES`, 128 KiB — the inbound DoS boundary).
 * Inbound `OpResult` answers are bounded by the wire codec itself at
 * `OP_RESULT_MAX_BYTES` (256 KiB, exported here for reference); the welcome
 * does not advertise a separate result limit. `DEFAULT_OPS_MAX_CONCURRENT`
 * (@muzzle/protocol/vocabulary) is the Hub config default for `maxInflight` —
 * the shared owners, so the fallback can never drift from what the Hub
 * actually advertises.
 */
export const DEFAULT_LIMITS: ExclaveLimits = {
  maxOpFrameBytes: OP_REQUEST_MAX_BYTES,
  maxConcurrentOps: DEFAULT_OPS_MAX_CONCURRENT,
};

/**
 * The largest `OpResult` body the wire codec accepts (Hub -> exclave):
 * 256 KiB. Not advertised in the welcome — the codec enforces it on decode —
 * exported so client-side budget math can reference the same owner.
 */
export const MAX_OP_RESULT_BYTES = OP_RESULT_MAX_BYTES;

export function positiveNumber(value: unknown, fallback: number): number {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? value : fallback;
}

/**
 * Maps `welcome.limits` (v2 names: `maxBody`/`maxInflight`) onto the client's
 * limit vocabulary. Each advertised limit is validated independently; a bad
 * field falls back.
 */
export function parseLimits(raw: unknown): ExclaveLimits {
  const source =
    typeof raw === "object" && raw !== null && !Array.isArray(raw)
      ? (raw as Record<string, unknown>)
      : {};

  return {
    maxOpFrameBytes: positiveNumber(source.maxBody, DEFAULT_LIMITS.maxOpFrameBytes),
    maxConcurrentOps: positiveNumber(source.maxInflight, DEFAULT_LIMITS.maxConcurrentOps),
  };
}
