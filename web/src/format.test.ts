import { describe, expect, test } from "bun:test";
import {
  formatByteCount,
  formatBytes,
  formatDate,
  formatDuration,
  formatGrantExpiry,
  formatLogTime,
  formatRelative,
  isoOf,
  tokenSuffix,
} from "./format";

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

describe("formatDate / isoOf", () => {
  test("a string the browser cannot parse is a dash, not a RangeError", () => {
    // Intl.DateTimeFormat throws on an invalid date; a broken row must cost
    // one cell, not the page.
    expect(formatDate("not a date")).toBe("—");
    expect(formatDate("")).toBe("—");
    expect(formatDate("2026-11-28T10:00:00.000Z")).toBe("Nov 28, 2026");
  });

  test("isoOf normalises what it can and refuses the rest", () => {
    expect(isoOf("2026-11-28T10:00:00+02:00")).toBe("2026-11-28T08:00:00.000Z");
    expect(isoOf("not a date")).toBeNull();
    expect(isoOf("")).toBeNull();
    expect(isoOf(null)).toBeNull();
    expect(isoOf(undefined)).toBeNull();
  });
});

describe("tokenSuffix", () => {
  test("tokenSuffix keeps the last 8 chars", () => {
    expect(tokenSuffix("ex_live_0123456789abcdef")).toBe("…89abcdef");
  });
});

describe("formatDuration", () => {
  test("null is the not-reported dash, never a zero", () => {
    expect(formatDuration(null)).toBe("—");
  });

  test("ms under a second, one decimal under a minute, minutes beyond", () => {
    expect(formatDuration(0)).toBe("0 ms");
    expect(formatDuration(842)).toBe("842 ms");
    expect(formatDuration(1_200)).toBe("1.2 s");
    expect(formatDuration(59_999)).toBe("60.0 s");
    expect(formatDuration(61_000)).toBe("1m 1s");
    expect(formatDuration(125_000)).toBe("2m 5s");
  });
});

describe("formatByteCount", () => {
  test("zero is a real measurement, null is the dash", () => {
    expect(formatByteCount(null)).toBe("—");
    expect(formatByteCount(0)).toBe("0 B");
    expect(formatByteCount(512)).toBe("512 B");
    expect(formatByteCount(2048)).toBe("2.0 KB");
  });
});

describe("formatLogTime", () => {
  const now = new Date(2026, 11, 12, 15, 30, 0); // Dec 12 2026, 15:30 local

  test("today reads as a crisp HH:MM:SS", () => {
    expect(formatLogTime(new Date(2026, 11, 12, 9, 5, 3).toISOString(), now)).toBe("09:05:03");
  });

  test("older reads as MMM D HH:MM", () => {
    expect(formatLogTime(new Date(2026, 11, 10, 9, 5, 3).toISOString(), now)).toBe("Dec 10 09:05");
    expect(formatLogTime(new Date(2026, 0, 5, 23, 59, 0).toISOString(), now)).toBe("Jan 5 23:59");
  });

  test("an unparseable instant is a dash", () => {
    expect(formatLogTime("not-a-date", now)).toBe("—");
  });
});

describe("formatGrantExpiry", () => {
  const now = Date.parse("2026-12-12T10:00:00.000Z");

  test("a future expiry counts down, never reads as an age", () => {
    expect(formatGrantExpiry("2026-12-12T10:00:42.000Z", now)).toBe("in 42s");
    expect(formatGrantExpiry("2026-12-12T10:03:00.000Z", now)).toBe("in 3m");
    expect(formatGrantExpiry("2026-12-12T12:00:00.000Z", now)).toBe("in 2h");
    expect(formatGrantExpiry("2026-12-15T10:00:00.000Z", now)).toBe("in 3d");
  });

  test("a past expiry reads expired; an invalid instant reads as a dash", () => {
    expect(formatGrantExpiry("2026-12-12T09:59:59.000Z", now)).toBe("expired");
    expect(formatGrantExpiry("2026-12-12T10:00:00.000Z", now)).toBe("expired");
    expect(formatGrantExpiry("not-a-date", now)).toBe("—");
  });
});
