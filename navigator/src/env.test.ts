/**
 * Unit tests for the navigator env parsing helpers (navigator/src/env.ts) —
 * the DTO-validated env contract main.ts uses (AGENTS.md: no handwritten
 * typeof/.trim()/Number checks at the call sites). Pins the semantics:
 * blank/whitespace/junk optional paths read as undefined, blank/invalid
 * control hosts fall back to loopback, and present values are trimmed.
 */
import { describe, expect, test } from "bun:test";
import { envControlHost, envControlToken, envOptionalPath, envPort } from "./env";

describe("envPort", () => {
  test("parses a valid port", () => {
    expect(envPort("9300", 1)).toBe(9300);
    expect(envPort("1", 9300)).toBe(1);
    expect(envPort("65535", 9300)).toBe(65535);
  });

  test("trims surrounding whitespace", () => {
    expect(envPort(" 9444 ", 1)).toBe(9444);
  });

  test("falls back on absent, blank, junk and out-of-range values", () => {
    expect(envPort(undefined, 9300)).toBe(9300);
    expect(envPort("", 9300)).toBe(9300);
    expect(envPort("   ", 9300)).toBe(9300);
    expect(envPort("abc", 9300)).toBe(9300);
    expect(envPort("12.5", 9300)).toBe(9300);
    expect(envPort("0", 9300)).toBe(9300);
    expect(envPort("-1", 9300)).toBe(9300);
    expect(envPort("65536", 9300)).toBe(9300);
    expect(envPort("99999999999999999999", 9300)).toBe(9300);
  });
});

describe("envControlToken", () => {
  test("returns the token when present and non-empty", () => {
    expect(envControlToken("s3cret")).toBe("s3cret");
  });

  test("returns null when absent or empty (caller exits fail-closed)", () => {
    expect(envControlToken(undefined)).toBeNull();
    expect(envControlToken("")).toBeNull();
  });
});

describe("envOptionalPath", () => {
  test("returns the trimmed value when present", () => {
    expect(envOptionalPath("/tmp/key.pem")).toBe("/tmp/key.pem");
    expect(envOptionalPath("  /tmp/key.pem  ")).toBe("/tmp/key.pem");
    expect(envOptionalPath("0.0.0.0")).toBe("0.0.0.0");
  });

  test("reads absent, blank and whitespace-only values as undefined", () => {
    expect(envOptionalPath(undefined)).toBeUndefined();
    expect(envOptionalPath("")).toBeUndefined();
    expect(envOptionalPath("   ")).toBeUndefined();
    expect(envOptionalPath("\t\n")).toBeUndefined();
  });
});

describe("envControlHost", () => {
  test("returns the trimmed host when present and valid", () => {
    expect(envControlHost("0.0.0.0")).toBe("0.0.0.0");
    expect(envControlHost("10.0.0.5")).toBe("10.0.0.5");
    expect(envControlHost("  10.0.0.5  ")).toBe("10.0.0.5");
    expect(envControlHost("navigator.internal")).toBe("navigator.internal");
  });

  test("falls back to loopback on absent, blank, whitespace-only and over-long values", () => {
    expect(envControlHost(undefined)).toBe("127.0.0.1");
    expect(envControlHost("")).toBe("127.0.0.1");
    expect(envControlHost("   ")).toBe("127.0.0.1");
    expect(envControlHost("a".repeat(256))).toBe("127.0.0.1");
  });

  test("accepts a host at the length cap", () => {
    const host = "a".repeat(255);
    expect(envControlHost(host)).toBe(host);
  });
});
