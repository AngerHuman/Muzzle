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

/**
 * Window prune for a null-prototype Record table (the ops composer's storage
 * shape, 0.10.12 DRY-08): the entries of `table[key]` still inside the window,
 * pruning the key when nothing recent remains. `Object.hasOwn` guards the
 * read so an absent key never sees an inherited member even if a table were
 * ever built with a prototype. Same sliding math as `recentInWindow`, adapted
 * to the Record storage shape.
 */
export function recentInTable(
  table: Record<string, number[]>,
  key: string,
  now: number,
  windowMs: number,
): number[] {
  const entries = Object.hasOwn(table, key) ? table[key] : undefined;
  const recent = (entries ?? []).filter((ts) => now - ts < windowMs);
  if (recent.length === 0) delete table[key];
  else table[key] = recent;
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

/**
 * The independent rate-limit domains (0.10.5 RC-1). Each domain owns its own
 * bounded bucket map: a burst of HTTP admin login failures must never lock
 * out a valid mTLS exclave from the same IP, a stale-cookie
 * `/api/auth/session` probe must not burn the pairing budget, and an expiring
 * execd download token must not touch the admin API budget. No domain shares
 * state with another. 0.10.10 T24b: `exclave_enroll` separates CSR enrollment
 * token guesses from both the mTLS handshake budget and the execd download
 * budget, so a flooded enrollment endpoint cannot lock out live exclaves.
 */
export const RATE_LIMIT_DOMAINS = [
  "auth_login",
  "admin_api_auth",
  "auth_pairing",
  "exclave_mtls_auth",
  "exclave_enroll",
  "execd_download",
] as const;

export type RateLimitDomain = (typeof RATE_LIMIT_DOMAINS)[number];

export interface RateLimitDomainConfig {
  /** Failures inside `windowMs` that trip the limit. */
  maxAttempts: number;
  /** Sliding window length in milliseconds. */
  windowMs: number;
  /** Hard cap on distinct keys held in memory (bounded map). */
  maxKeys: number;
}

/** The default per-domain budgets; the composition root may override them. */
export const DEFAULT_RATE_LIMIT_CONFIGS: Record<RateLimitDomain, RateLimitDomainConfig> = {
  auth_login: { maxAttempts: 8, windowMs: 60_000, maxKeys: 4096 },
  admin_api_auth: { maxAttempts: 8, windowMs: 60_000, maxKeys: 4096 },
  auth_pairing: { maxAttempts: 5, windowMs: 60_000, maxKeys: 4096 },
  exclave_mtls_auth: { maxAttempts: 8, windowMs: 60_000, maxKeys: 4096 },
  exclave_enroll: { maxAttempts: 8, windowMs: 60_000, maxKeys: 4096 },
  execd_download: { maxAttempts: 8, windowMs: 60_000, maxKeys: 4096 },
};

/**
 * One bounded sliding-window failure bucket keyed by client IP (or another
 * caller-chosen key). The map never grows past `maxKeys`: recording a new key
 * at the cap evicts the stalest keys first, and `sweep` drops keys whose
 * whole window has expired — a rotating-address flooder cannot grow memory
 * without bound.
 */
export class WindowRateLimiter {
  private readonly failures = new Map<string, number[]>();

  constructor(private readonly config: RateLimitDomainConfig) {}

  /** Seconds until the key may try again; `undefined` when the budget allows it. */
  retryAfter(key: string, now = Date.now()): number | undefined {
    const recent = recentInWindow(this.failures, key, now, this.config.windowMs);
    if (recent.length < this.config.maxAttempts) return undefined;
    return retryAfterSeconds(recent[0] ?? now, this.config.windowMs, now);
  }

  recordFailure(key: string, now = Date.now()): void {
    const recent = recentInWindow(this.failures, key, now, this.config.windowMs);
    this.failures.set(key, [...recent, now]);
    this.enforceBound();
  }

  clearFailures(key: string): void {
    this.failures.delete(key);
  }

  /** Distinct keys currently held (exposed for tests and diagnostics). */
  get keyCount(): number {
    return this.failures.size;
  }

  /**
   * Drops keys whose whole window expired and re-enforces the key cap.
   * Returns the number of keys dropped.
   */
  sweep(now = Date.now()): number {
    let dropped = 0;
    for (const [key, entries] of this.failures) {
      const recent = entries.filter((ts) => now - ts < this.config.windowMs);
      if (recent.length === 0) {
        this.failures.delete(key);
        dropped += 1;
      } else {
        this.failures.set(key, recent);
      }
    }
    this.enforceBound();
    return dropped;
  }

  /** Evicts the stalest keys (oldest most-recent failure) down to `maxKeys`. */
  private enforceBound(): void {
    if (this.failures.size <= this.config.maxKeys) return;
    const stalestFirst = [...this.failures.entries()].sort((left, right) => {
      const leftLast = left[1][left[1].length - 1] ?? 0;
      const rightLast = right[1][right[1].length - 1] ?? 0;
      return leftLast - rightLast;
    });
    while (this.failures.size > this.config.maxKeys) {
      const victim = stalestFirst.shift();
      if (victim === undefined) return;
      this.failures.delete(victim[0]);
    }
  }
}

/**
 * The registry of independent bounded domain buckets (0.10.5 RC-1). One
 * instance is shared by the whole server (Auth, pairing, the exclave mTLS
 * transport, the sudo/execd routes); the composition root arms the periodic
 * `sweep` so dead keys never pile up until restart.
 */
export class RateLimiterRegistry {
  private readonly limiters = new Map<RateLimitDomain, WindowRateLimiter>();

  constructor(
    configs: Record<RateLimitDomain, RateLimitDomainConfig> = DEFAULT_RATE_LIMIT_CONFIGS,
  ) {
    for (const domain of RATE_LIMIT_DOMAINS) {
      this.limiters.set(domain, new WindowRateLimiter(configs[domain]));
    }
  }

  retryAfter(domain: RateLimitDomain, key: string, now = Date.now()): number | undefined {
    return this.limiter(domain).retryAfter(key, now);
  }

  recordFailure(domain: RateLimitDomain, key: string, now = Date.now()): void {
    this.limiter(domain).recordFailure(key, now);
  }

  clearFailures(domain: RateLimitDomain, key: string): void {
    this.limiter(domain).clearFailures(key);
  }

  /** Sweeps every domain; returns the total number of keys dropped. */
  sweep(now = Date.now()): number {
    let dropped = 0;
    for (const limiter of this.limiters.values()) dropped += limiter.sweep(now);
    return dropped;
  }

  /** The bucket of one domain (tests and diagnostics). */
  limiter(domain: RateLimitDomain): WindowRateLimiter {
    const limiter = this.limiters.get(domain);
    if (limiter === undefined) throw new Error(`Unknown rate-limit domain: ${domain}`);
    return limiter;
  }
}
