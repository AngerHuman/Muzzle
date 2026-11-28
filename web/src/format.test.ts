import { describe, expect, test } from "bun:test";
import { formatBytes, formatDate, formatRelative, pluralize, tokenSuffix } from "./format";

describe("formatRelative", () => {
  test("invalid date renders a dash", () => {
    expect(formatRelative("not-a-date")).toBe("—");
  });

  test("recent timestamps are relative", () => {
    const fiveMinutesAgo = new Date(Date.now() - 5 * 60 * 1000).toISOString();
    expect(formatRelative(fiveMinutesAgo)).toBe("5m ago");
  });

  test("old timestamps fall back to a date", () => {
    const old = "2020-01-15T10:00:00.000Z";
    expect(formatRelative(old)).toBe(formatDate(old));
  });
});

describe("formatBytes", () => {
  test("formats common sizes", () => {
    expect(formatBytes(0)).toBe("—");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(109_576_192)).toBe("105 MB");
  });
});

describe("formatRelative branches", () => {
  test("just now for <60s", () => {
    expect(formatRelative(new Date(Date.now() - 10 * 1000).toISOString())).toBe("just now");
  });

  test("hours and days", () => {
    expect(formatRelative(new Date(Date.now() - 3 * 3600 * 1000).toISOString())).toBe("3h ago");
    expect(formatRelative(new Date(Date.now() - 2 * 86400 * 1000).toISOString())).toBe("2d ago");
  });
});

describe("formatBytes edge cases", () => {
  test("GB and invalid input", () => {
    expect(formatBytes(5 * 1024 ** 3)).toBe("5.0 GB");
    expect(formatBytes(Number.NaN)).toBe("—");
    expect(formatBytes(-5)).toBe("—");
  });
});

describe("tokenSuffix / pluralize", () => {
  test("tokenSuffix keeps the last 8 chars", () => {
    expect(tokenSuffix("ex_live_0123456789abcdef")).toBe("…89abcdef");
    expect(pluralize(1, "exclave")).toBe("1 exclave");
    expect(pluralize(3, "exclave")).toBe("3 exclaves");
  });
});
