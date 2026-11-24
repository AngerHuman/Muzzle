import { randomToken } from "../../core/crypto";

export const PAIRING_TTL_MS = 5 * 60 * 1000;
export const PAIRING_TTL_SECONDS = PAIRING_TTL_MS / 1000;

/** Hard cap so a runaway `bun run pair` loop cannot grow the map forever. */
const MAX_OUTSTANDING = 32;

/**
 * Single-use pairing codes. They live in memory only: a restart invalidates
 * every outstanding link, which is acceptable for a five-minute login aid and
 * keeps them out of the database (same trade-off as OpenCode's pairing cache).
 *
 * Codes are 32 random bytes, so guessing one is infeasible; that is why
 * `consume` has no rate limit of its own and why a bad guess is not recorded
 * against the shared admin credential budget — otherwise a stranger could lock
 * the operator out of `/api/auth/pair` by spraying codes.
 */
export class PairingCodes {
  private readonly codes = new Map<string, number>();

  issue(now = Date.now()): { code: string; expiresIn: number } {
    this.prune(now);

    if (this.codes.size >= MAX_OUTSTANDING) {
      const oldest = this.codes.keys().next();
      if (!oldest.done) this.codes.delete(oldest.value);
    }

    const code = randomToken(32);
    this.codes.set(code, now + PAIRING_TTL_MS);
    return { code, expiresIn: PAIRING_TTL_SECONDS };
  }

  /** Deletes the code whether or not it is still valid: one attempt per link. */
  consume(code: string, now = Date.now()): boolean {
    const expiresAt = this.codes.get(code);
    if (expiresAt === undefined) return false;

    this.codes.delete(code);
    return expiresAt > now;
  }

  private prune(now: number): void {
    for (const [code, expiresAt] of this.codes) {
      if (expiresAt <= now) this.codes.delete(code);
    }
  }
}
