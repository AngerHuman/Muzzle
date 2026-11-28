import { describe, expect, test } from "bun:test";
import { formatBytes, formatDate, formatRelative } from "./format";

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
