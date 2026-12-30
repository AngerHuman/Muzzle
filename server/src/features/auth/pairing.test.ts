import { describe, expect, test } from "bun:test";
import { RateLimiterRegistry } from "../../core/ratelimit";
import {
  formatPairingCode,
  normalizePairingCode,
  PAIRING_CODE_DIGITS,
  PAIRING_TTL_MS,
  PairingCodes,
} from "./pairing";

describe("PairingCodes", () => {
  test("issues unique 6-digit codes that redeem once", () => {
    const pairing = new PairingCodes();
    const first = pairing.issue();
    const second = pairing.issue();

    expect(first.code).not.toBe(second.code);
    expect(first.code).toMatch(/^\d{6}$/);
    expect(first.expiresIn).toBe(PAIRING_TTL_MS / 1000);
    expect(pairing.consume(first.code)).toBe(true);
    expect(pairing.consume(first.code)).toBe(false);
    expect(pairing.consume(second.code)).toBe(true);
  });

  test("expired codes are rejected and pruned", () => {
    const pairing = new PairingCodes();
    const { code } = pairing.issue(1_000);

    expect(pairing.consume(code, 1_000 + PAIRING_TTL_MS)).toBe(false);

    const fresh = pairing.issue(1_000 + PAIRING_TTL_MS).code;
    expect(pairing.consume(fresh, 1_000 + PAIRING_TTL_MS)).toBe(true);
  });

  test("caps outstanding codes", () => {
    const pairing = new PairingCodes();
    const codes = Array.from({ length: 40 }, () => pairing.issue().code);

    // The oldest were evicted; the newest still work.
    expect(pairing.consume(codes[0] ?? "")).toBe(false);
    expect(pairing.consume(codes[39] ?? "")).toBe(true);
  });

  test("issued codes never collide with live ones (10^6 space, re-rolled)", () => {
    const pairing = new PairingCodes();
    const codes = Array.from({ length: 40 }, () => pairing.issue().code);
    expect(new Set(codes).size).toBe(codes.length);
  });

  test("the registry sweep drops failure entries whose whole window expired", () => {
    const registry = new RateLimiterRegistry();
    const pairing = new PairingCodes(registry);
    const now = 1_000_000;

    pairing.recordFailure("1.2.3.4", now);
    pairing.recordFailure("5.6.7.8", now + 1_000);
    expect(registry.limiter("auth_pairing").keyCount).toBe(2);

    // The periodic registry sweep (armed by the composition root) reaps the
    // dead keys; the pairing prune no longer owns per-IP failure entries.
    expect(registry.sweep(now + 61_000)).toBe(2);
    expect(registry.limiter("auth_pairing").keyCount).toBe(0);
  });

  test("revoke drops a code without redeeming it (banner rotation)", () => {
    const pairing = new PairingCodes();
    const { code } = pairing.issue();

    pairing.revoke(code);
    expect(pairing.consume(code)).toBe(false);
  });
});

describe("PairingCodes guess budgets", () => {
  test("five failures from one IP within a minute block the sixth", () => {
    const pairing = new PairingCodes();
    const now = 1_000_000;

    expect(pairing.retryAfter("1.2.3.4", now)).toBeUndefined();
    for (let attempt = 0; attempt < 5; attempt += 1) {
      pairing.recordFailure("1.2.3.4", now + attempt * 1_000);
    }

    const retryAfter = pairing.retryAfter("1.2.3.4", now + 5_000);
    expect(retryAfter).toBeGreaterThan(0);
    // Another IP is unaffected by this IP's budget.
    expect(pairing.retryAfter("5.6.7.8", now + 5_000)).toBeUndefined();
  });

  test("the per-IP window slides: failures older than a minute stop counting", () => {
    const pairing = new PairingCodes();
    const now = 1_000_000;

    for (let attempt = 0; attempt < 5; attempt += 1) {
      pairing.recordFailure("1.2.3.4", now + attempt * 1_000);
    }
    expect(pairing.retryAfter("1.2.3.4", now + 5_000)).toBeDefined();
    expect(pairing.retryAfter("1.2.3.4", now + 61_000)).toBeUndefined();
  });

  test("25 global failures block every IP for a minute", () => {
    const pairing = new PairingCodes();
    const now = 1_000_000;

    for (let attempt = 0; attempt < 25; attempt += 1) {
      pairing.recordFailure(`10.0.0.${attempt}`, now + attempt * 100);
    }

    expect(pairing.retryAfter("1.2.3.4", now + 3_000)).toBeGreaterThan(0);
    // The block lasts 60 s from the 25th failure (now + 2_400).
    expect(pairing.retryAfter("1.2.3.4", now + 63_000)).toBeUndefined();
  });

  test("global failures live in a sliding window: spread-out failures never ban", () => {
    const pairing = new PairingCodes();
    const now = 1_000_000;

    // 24 failures now, one more a minute later: the window has aged out the
    // first 24, so the count is 1, not 25 — no global ban.
    for (let attempt = 0; attempt < 24; attempt += 1) {
      pairing.recordFailure("10.0.0.1", now + attempt * 100);
    }
    pairing.recordFailure("10.0.0.2", now + 61_000);

    expect(pairing.retryAfter("1.2.3.4", now + 61_000)).toBeUndefined();
  });

  test("one failure after the ban expired does not re-ban (the ban consumed the burst)", () => {
    const pairing = new PairingCodes();
    const now = 1_000_000;

    for (let attempt = 0; attempt < 25; attempt += 1) {
      pairing.recordFailure(`10.0.0.${attempt}`, now + attempt * 100);
    }
    expect(pairing.retryAfter("9.9.9.9", now + 3_000)).toBeGreaterThan(0);

    // Ban expired; a single stray failure must not chain into a new ban.
    pairing.recordFailure("10.0.0.99", now + 63_000);
    expect(pairing.retryAfter("9.9.9.9", now + 63_500)).toBeUndefined();
  });

  test("a rate-limited attempt does not consume the code (routes check retryAfter first)", () => {
    const pairing = new PairingCodes();
    const now = 1_000_000;

    for (let attempt = 0; attempt < 5; attempt += 1) {
      pairing.recordFailure("1.2.3.4", now + attempt * 1_000);
    }
    expect(pairing.retryAfter("1.2.3.4", now + 5_000)).toBeDefined();

    // The route returns 429 before calling consume(), so the code is intact.
    const { code } = pairing.issue(now + 5_000);
    expect(pairing.consume(code, now + 5_000)).toBe(true);
  });

  test("a successful redeem clears only the caller's per-IP budget, not the global window", () => {
    const pairing = new PairingCodes();
    const now = 1_000_000;

    // 5 failures from the operator's IP trip its per-IP budget (and count as
    // 5 of the 25 global failures).
    for (let attempt = 0; attempt < 5; attempt += 1) {
      pairing.recordFailure("1.2.3.4", now + attempt * 100);
    }
    expect(pairing.retryAfter("1.2.3.4", now + 500)).toBeDefined();

    const { code } = pairing.issue(now + 500);
    expect(pairing.consume(code, now + 500)).toBe(true);
    pairing.clearFailures("1.2.3.4");

    // Per-IP budget of the redeeming IP is cleared...
    expect(pairing.retryAfter("1.2.3.4", now + 600)).toBeUndefined();
    // ...but the 5 global failures still count: 20 more from anywhere reach
    // 25 and trigger the global ban. (If clearFailures reset the global
    // window, 20 < 25 and there would be no ban.)
    for (let attempt = 0; attempt < 20; attempt += 1) {
      pairing.recordFailure(`10.0.0.${attempt}`, now + 600 + attempt * 100);
    }
    expect(pairing.retryAfter("9.9.9.9", now + 2_700)).toBeGreaterThan(0);
  });

  test("onConsume fires only on a successful redeem", () => {
    const pairing = new PairingCodes();
    const consumed: string[] = [];
    pairing.onConsume = (code) => consumed.push(code);

    expect(pairing.consume("000000")).toBe(false);
    expect(consumed).toEqual([]);

    const { code } = pairing.issue();
    expect(pairing.consume(code)).toBe(true);
    expect(consumed).toEqual([code]);
  });
});

describe("pairing code formatting", () => {
  test("formatPairingCode groups digits as XXX XXX", () => {
    expect(formatPairingCode("123456")).toBe("123 456");
    expect(PAIRING_CODE_DIGITS).toBe(6);
  });

  test("normalizePairingCode accepts digits, spaces and dashes", () => {
    expect(normalizePairingCode("123456")).toBe("123456");
    expect(normalizePairingCode("123 456")).toBe("123456");
    expect(normalizePairingCode("123-456")).toBe("123456");
    expect(normalizePairingCode("12345")).toBeUndefined();
    expect(normalizePairingCode("1234567")).toBeUndefined();
    expect(normalizePairingCode("abcdef")).toBeUndefined();
  });

  test("normalizePairingCode rejects garbage and oversized input before scanning", () => {
    // Letters anywhere: not a code, even if six digits hide inside.
    expect(normalizePairingCode("abc12def34ghi56")).toBeUndefined();
    expect(normalizePairingCode("http://127.0.0.1")).toBeUndefined();
    // Way over the 32-char cap: rejected without regex work.
    expect(normalizePairingCode(`1${"2".repeat(1_000_000)}`)).toBeUndefined();
    expect(normalizePairingCode(" ".repeat(40))).toBeUndefined();
  });
});
