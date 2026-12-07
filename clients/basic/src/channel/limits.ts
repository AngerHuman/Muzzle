import type { ExclaveLimits } from "./types";

/** Server defaults for the advertised ops limits (`docs/protocol-v1.md`). */
export const DEFAULT_LIMITS: ExclaveLimits = {
  maxOpFrameBytes: 131_072,
  maxConcurrentOps: 4,
  opsPerWindow: 20,
  windowMs: 10_000,
  sessionStaleMs: 60_000,
};

export function positiveNumber(value: unknown, fallback: number): number {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? value : fallback;
}

/** Each advertised limit is validated independently; a bad field falls back. */
export function parseLimits(raw: unknown): ExclaveLimits {
  const source =
    typeof raw === "object" && raw !== null && !Array.isArray(raw)
      ? (raw as Record<string, unknown>)
      : {};

  return {
    maxOpFrameBytes: positiveNumber(source.maxOpFrameBytes, DEFAULT_LIMITS.maxOpFrameBytes),
    maxConcurrentOps: positiveNumber(source.maxConcurrentOps, DEFAULT_LIMITS.maxConcurrentOps),
    opsPerWindow: positiveNumber(source.opsPerWindow, DEFAULT_LIMITS.opsPerWindow),
    windowMs: positiveNumber(source.windowMs, DEFAULT_LIMITS.windowMs),
    sessionStaleMs: positiveNumber(source.sessionStaleMs, DEFAULT_LIMITS.sessionStaleMs),
  };
}
