import { pruneWindow, recentInWindow, retryAfterSeconds } from "../../core/ratelimit";

export const PAIRING_TTL_MS = 5 * 60 * 1000;
export const PAIRING_TTL_SECONDS = PAIRING_TTL_MS / 1000;

/** Hard cap so a runaway `bun run pair` loop cannot grow the map forever. */
const MAX_OUTSTANDING = 32;

/**
 * Six numeric digits, like Zeroclaw's default pairing code: short enough to
 * type by hand into the login page, long enough that the rate limits below
 * make guessing infeasible.
 */
export const PAIRING_CODE_DIGITS = 6;
const CODE_SPACE = 10 ** PAIRING_CODE_DIGITS;

/** Uniform 6-digit code: rejection sampling over 32 random bits, no modulo bias. */
function randomPairingCode(): string {
  const limit = Math.floor(0x1_0000_0000 / CODE_SPACE) * CODE_SPACE;
  let value = crypto.getRandomValues(new Uint32Array(1))[0] ?? 0;
  while (value >= limit) {
    value = crypto.getRandomValues(new Uint32Array(1))[0] ?? 0;
  }
  return String(value % CODE_SPACE).padStart(PAIRING_CODE_DIGITS, "0");
}

/**
 * Guess budgets for `consume`/`redeem`. Unlike a 32-byte token, a 6-digit code
 * has only 10^6 values, so a bad guess must be budgeted: per-IP sliding window
 * plus a global block after a burst of failures from anywhere. These budgets
 * are deliberately separate from the admin credential budget in `service.ts`
 * — spraying codes must not lock the operator out of `/api/auth/pair`.
 */
const MAX_FAILURES_PER_IP = 5;
const FAILURE_WINDOW_MS = 60_000;
const MAX_GLOBAL_FAILURES = 25;
const GLOBAL_BLOCK_MS = 60_000;

/**
 * Single-use pairing codes. They live in memory only: a restart invalidates
 * every outstanding code, which is acceptable for a five-minute login aid and
 * keeps them out of the database (same trade-off as OpenCode's pairing cache).
 *
 * Codes are issued by the server banner on startup (rotated every TTL) and by
 * `POST /api/auth/pair` (`bun run pair`); the browser redeems one on the login
 * page (`POST /api/auth/pair/redeem`), non-browser clients via
 * `POST /api/auth/pair/consume`.
 */
export class PairingCodes {
  private readonly codes = new Map<string, number>();
  private readonly failuresByIp = new Map<string, number[]>();
  /** Global failures as timestamps in the same sliding window (never a bare counter). */
  private globalFailures: number[] = [];
  private blockedUntil = 0;

  /** Called with the code on every successful consume (the banner uses it to rotate at once). */
  onConsume: ((code: string) => void) | undefined;

  issue(now = Date.now()): { code: string; expiresIn: number } {
    this.prune(now);

    if (this.codes.size >= MAX_OUTSTANDING) {
      const oldest = this.codes.keys().next();
      if (!oldest.done) this.codes.delete(oldest.value);
    }

    // The code space is only 10^6, so re-roll on collision: two live codes
    // must never be identical (a Map.set would silently overwrite one).
    let code = randomPairingCode();
    while (this.codes.has(code)) {
      code = randomPairingCode();
    }
    this.codes.set(code, now + PAIRING_TTL_MS);
    return { code, expiresIn: PAIRING_TTL_SECONDS };
  }

  /** Drops a code without redeeming it (banner rotation replaces the old one). */
  revoke(code: string): void {
    this.codes.delete(code);
  }

  /** Seconds until the caller may try again; `undefined` when the budget allows it. */
  retryAfter(ip: string, now = Date.now()): number | undefined {
    if (this.blockedUntil > now) {
      return Math.max(1, Math.ceil((this.blockedUntil - now) / 1000));
    }

    const attempts = this.recentFailures(ip, now);
    if (attempts.length < MAX_FAILURES_PER_IP) return undefined;
    const oldest = attempts[0] ?? now;
    return retryAfterSeconds(oldest, FAILURE_WINDOW_MS, now);
  }

  recordFailure(ip: string, now = Date.now()): void {
    const attempts = this.recentFailures(ip, now);
    this.failuresByIp.set(ip, [...attempts, now]);

    this.globalFailures = [...this.recentGlobalFailures(now), now];
    if (this.globalFailures.length >= MAX_GLOBAL_FAILURES) {
      this.blockedUntil = now + GLOBAL_BLOCK_MS;
      // The ban consumes the burst: after it expires the count starts from
      // zero, so one stray failure per minute cannot re-ban forever.
      this.globalFailures = [];
    }
  }

  /**
   * A successful redeem clears only the caller's per-IP budget. The global
   * window is deliberately NOT reset here: one operator's success must not
   * hand an ongoing brute-force a fresh 25-guess budget mid-window.
   */
  clearFailures(ip: string): void {
    this.failuresByIp.delete(ip);
  }

  /** Deletes the code whether or not it is still valid: one attempt per code. */
  consume(code: string, now = Date.now()): boolean {
    const expiresAt = this.codes.get(code);
    if (expiresAt === undefined) return false;

    this.codes.delete(code);
    if (expiresAt > now) {
      this.onConsume?.(code);
      return true;
    }
    return false;
  }

  private recentGlobalFailures(now: number): number[] {
    return pruneWindow(this.globalFailures, now, FAILURE_WINDOW_MS);
  }

  private recentFailures(ip: string, now: number): number[] {
    return recentInWindow(this.failuresByIp, ip, now, FAILURE_WINDOW_MS);
  }

  private prune(now: number): void {
    for (const [code, expiresAt] of this.codes) {
      if (expiresAt <= now) this.codes.delete(code);
    }
    // Dead IPs (one-off failures from a rotating address) must not pile up
    // in memory until restart: drop entries whose whole window has expired.
    for (const [ip, attempts] of this.failuresByIp) {
      if (attempts.every((timestamp) => now - timestamp >= FAILURE_WINDOW_MS)) {
        this.failuresByIp.delete(ip);
      }
    }
    this.globalFailures = this.recentGlobalFailures(now);
  }
}

/** `123456` → `123 456` for banners and the CLI; the API always uses the bare digits. */
export function formatPairingCode(code: string): string {
  const digits = code.replace(/\D/g, "");
  return digits.length === PAIRING_CODE_DIGITS
    ? `${digits.slice(0, 3)} ${digits.slice(3)}`
    : digits;
}

/**
 * Accepts `123456`, `123 456`, `123-456`; returns bare digits or `undefined`.
 * Anything longer than 32 chars or containing characters other than digits,
 * spaces and dashes is rejected before any scanning, so a huge body cannot be
 * regex-worked into a code.
 *
 * Documented exception to the AGENTS.md validator rule: this is domain
 * normalization (strip spaces/dashes to digits, then a 32-char pre-guard before
 * any scanning), not a field-shape check a DTO could express.
 */
export function normalizePairingCode(raw: string): string | undefined {
  if (raw.length > 32) return undefined;
  if (!/^[\d\s-]+$/.test(raw)) return undefined;
  const digits = raw.replace(/\D/g, "");
  return digits.length === PAIRING_CODE_DIGITS ? digits : undefined;
}
