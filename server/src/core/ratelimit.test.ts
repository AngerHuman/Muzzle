import { describe, expect, test } from "bun:test";
import {
  DEFAULT_RATE_LIMIT_CONFIGS,
  RateLimiterRegistry,
  recentInTable,
  WindowRateLimiter,
} from "./ratelimit";

describe("WindowRateLimiter", () => {
  test("trips after maxAttempts inside the window and recovers after it", () => {
    const limiter = new WindowRateLimiter({ maxAttempts: 3, windowMs: 60_000, maxKeys: 10 });
    const now = 1_000_000;
    expect(limiter.retryAfter("1.2.3.4", now)).toBeUndefined();
    limiter.recordFailure("1.2.3.4", now);
    limiter.recordFailure("1.2.3.4", now + 1_000);
    expect(limiter.retryAfter("1.2.3.4", now + 2_000)).toBeUndefined();
    limiter.recordFailure("1.2.3.4", now + 2_000);
    expect(limiter.retryAfter("1.2.3.4", now + 3_000)).toBeGreaterThan(0);
    // Another key is unaffected.
    expect(limiter.retryAfter("5.6.7.8", now + 3_000)).toBeUndefined();
    // After the window the budget recovers.
    expect(limiter.retryAfter("1.2.3.4", now + 61_000 + 3_000)).toBeUndefined();
  });

  test("the map is bounded: recording past maxKeys evicts the stalest keys", () => {
    const limiter = new WindowRateLimiter({ maxAttempts: 8, windowMs: 60_000, maxKeys: 3 });
    const now = 1_000_000;
    for (let index = 0; index < 10; index += 1) {
      limiter.recordFailure(`10.0.0.${index}`, now + index);
    }
    expect(limiter.keyCount).toBeLessThanOrEqual(3);
    // The most recent keys survive; the stalest were evicted.
    expect(limiter.retryAfter("10.0.0.9", now + 10)).toBeUndefined();
    expect(limiter.keyCount).toBe(3);
  });

  test("sweep drops keys whose whole window expired and keeps live ones", () => {
    const limiter = new WindowRateLimiter({ maxAttempts: 8, windowMs: 60_000, maxKeys: 100 });
    const now = 1_000_000;
    limiter.recordFailure("1.2.3.4", now);
    limiter.recordFailure("5.6.7.8", now + 59_000);
    expect(limiter.sweep(now + 61_000)).toBe(1);
    expect(limiter.keyCount).toBe(1);
    expect(limiter.sweep(now + 200_000)).toBe(1);
    expect(limiter.keyCount).toBe(0);
  });

  test("clearFailures resets only the named key", () => {
    const limiter = new WindowRateLimiter({ maxAttempts: 1, windowMs: 60_000, maxKeys: 10 });
    limiter.recordFailure("1.2.3.4");
    limiter.recordFailure("5.6.7.8");
    limiter.clearFailures("1.2.3.4");
    expect(limiter.retryAfter("1.2.3.4")).toBeUndefined();
    expect(limiter.retryAfter("5.6.7.8")).toBeGreaterThan(0);
  });
});

describe("RateLimiterRegistry", () => {
  test("domains are fully independent", () => {
    const registry = new RateLimiterRegistry();
    const now = 1_000_000;
    for (let attempt = 0; attempt < 8; attempt += 1) {
      registry.recordFailure("auth_login", "1.2.3.4", now + attempt);
    }
    expect(registry.retryAfter("auth_login", "1.2.3.4", now + 10)).toBeGreaterThan(0);
    for (const domain of [
      "admin_api_auth",
      "auth_pairing",
      "exclave_mtls_auth",
      "execd_download",
    ] as const) {
      expect(registry.retryAfter(domain, "1.2.3.4", now + 10)).toBeUndefined();
    }
  });

  test("every domain is bounded and sweepable", () => {
    const registry = new RateLimiterRegistry({
      ...DEFAULT_RATE_LIMIT_CONFIGS,
      auth_login: { maxAttempts: 8, windowMs: 60_000, maxKeys: 2 },
    });
    const now = 1_000_000;
    for (let index = 0; index < 5; index += 1) {
      registry.recordFailure("auth_login", `10.0.0.${index}`, now);
    }
    expect(registry.limiter("auth_login").keyCount).toBeLessThanOrEqual(2);
    expect(registry.sweep(now + 61_000)).toBeGreaterThan(0);
    expect(registry.limiter("auth_login").keyCount).toBe(0);
  });

  test("an unknown domain fails loudly", () => {
    const registry = new RateLimiterRegistry();
    expect(() => registry.limiter("nope" as never)).toThrow(/Unknown rate-limit domain/);
  });
});

describe("recentInTable — the Record-shaped window (DRY-08)", () => {
  test("prunes expired entries and drops the key when nothing recent remains", () => {
    const table: Record<string, number[]> = Object.create(null);
    const now = 1_000_000;
    table.ex_1 = [now - 70_000, now - 30_000, now - 1_000];
    const recent = recentInTable(table, "ex_1", now, 60_000);
    expect(recent).toEqual([now - 30_000, now - 1_000]);
    expect(table.ex_1).toEqual([now - 30_000, now - 1_000]);

    // Everything expired: the key is deleted, not left as an empty array.
    expect(recentInTable(table, "ex_1", now + 120_000, 60_000)).toEqual([]);
    expect(Object.hasOwn(table, "ex_1")).toBe(false);
  });

  test("an absent key reads as empty without creating an entry", () => {
    const table: Record<string, number[]> = Object.create(null);
    expect(recentInTable(table, "ex_missing", 1_000, 60_000)).toEqual([]);
    expect(Object.hasOwn(table, "ex_missing")).toBe(false);
  });

  test("the Object.hasOwn guard never sees an inherited member", () => {
    // A table built WITH a prototype must not read inherited entries.
    const proto = { inherited: [1, 2, 3] };
    const table: Record<string, number[]> = Object.create(proto);
    expect(recentInTable(table, "inherited", 1_000, 60_000)).toEqual([]);
    expect(Object.hasOwn(table, "inherited")).toBe(false);
  });
});
