import { DEFAULT_OPS_MAX_CONCURRENT } from "@muzzle/protocol/vocabulary";
import { OP_FRAME_MAX_BYTES } from "@muzzle/wire";
import type { ExclaveLimits } from "./types";

/**
 * Server defaults for the advertised ops limits; a valid v2 `welcome` mirrors
 * them. Both values are the shared owners — `OP_FRAME_MAX_BYTES`
 * (@muzzle/wire, the frame cap the Hub clamps `maxBody` to) and
 * `DEFAULT_OPS_MAX_CONCURRENT` (@muzzle/protocol/vocabulary, the Hub config
 * default for `maxInflight`) — so the fallback can never drift from what the
 * Hub actually advertises.
 */
export const DEFAULT_LIMITS: ExclaveLimits = {
  maxOpFrameBytes: OP_FRAME_MAX_BYTES,
  maxConcurrentOps: DEFAULT_OPS_MAX_CONCURRENT,
};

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
