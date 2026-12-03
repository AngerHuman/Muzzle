/**
 * Shared sliding-window primitives for the per-IP / per-exclave rate limiters
 * (auth failures, pairing attempts, ops window) — previously each feature
 * re-implemented the same prune-and-retry math.
 */

/**
 * Returns the entries of `map[key]` still inside the window and prunes the map
 * in place (deleting the key when nothing recent remains).
 */
export function recentInWindow(
  map: Map<string, number[]>,
  key: string,
  now: number,
  windowMs: number,
): number[] {
  const entries = map.get(key) ?? [];
  const recent = entries.filter((ts) => now - ts < windowMs);
  if (recent.length === 0) map.delete(key);
  else map.set(key, recent);
  return recent;
}

/** Window prune for a plain timestamp array (e.g. a global failure counter). */
export function pruneWindow(entries: number[], now: number, windowMs: number): number[] {
  return entries.filter((ts) => now - ts < windowMs);
}

/** Seconds until the oldest entry leaves the window; used in rate-limit responses. */
export function retryAfterSeconds(oldest: number, windowMs: number, now: number): number {
  return Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
}
