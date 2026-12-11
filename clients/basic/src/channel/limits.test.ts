import { describe, expect, test } from "bun:test";
import { DEFAULT_LIMITS, parseLimits, positiveNumber } from "./limits";

describe("positiveNumber", () => {
  test("accepts finite positives and rejects everything else", () => {
    expect(positiveNumber(5, 1)).toBe(5);
    expect(positiveNumber(0.5, 1)).toBe(0.5);
    for (const value of [undefined, null, 0, -1, Number.NaN, Number.POSITIVE_INFINITY, "20", {}]) {
      expect(positiveNumber(value, 7)).toBe(7);
    }
  });
});

describe("parseLimits", () => {
  test("the defaults mirror the server's advertised limits", () => {
    expect(DEFAULT_LIMITS).toEqual({
      maxOpFrameBytes: 131_072,
      maxConcurrentOps: 4,
      opsPerWindow: 20,
      windowMs: 10_000,
    });
    expect(parseLimits(undefined)).toEqual(DEFAULT_LIMITS);
    expect(parseLimits(null)).toEqual(DEFAULT_LIMITS);
    expect(parseLimits([])).toEqual(DEFAULT_LIMITS);
    expect(parseLimits("nonsense")).toEqual(DEFAULT_LIMITS);
  });

  test("a full welcome.limits set is adopted under the v2 names", () => {
    const advertised = {
      maxBody: 1_024,
      maxInflight: 2,
      opsPerWindow: 5,
      windowMs: 2_000,
      sendWindowBytes: 0,
      eventWindow: 0,
    };
    expect(parseLimits(advertised)).toEqual({
      maxOpFrameBytes: 1_024,
      maxConcurrentOps: 2,
      opsPerWindow: 5,
      windowMs: 2_000,
    });
  });

  test("each field validates on its own: a bad one falls back, the rest stick", () => {
    expect(
      parseLimits({
        maxBody: 2_048,
        maxInflight: 0,
        opsPerWindow: "9",
        windowMs: Number.NaN,
      }),
    ).toEqual({
      maxOpFrameBytes: 2_048,
      maxConcurrentOps: DEFAULT_LIMITS.maxConcurrentOps,
      opsPerWindow: DEFAULT_LIMITS.opsPerWindow,
      windowMs: DEFAULT_LIMITS.windowMs,
    });
  });

  test("unknown fields are ignored", () => {
    expect(parseLimits({ maxBody: 4_096, surprise: true })).toEqual({
      ...DEFAULT_LIMITS,
      maxOpFrameBytes: 4_096,
    });
  });
});
