import { describe, expect, test } from "bun:test";
import { BROWSER_PROFILE_NAME_RE } from "./browser-dto";
import { MEDIA_SHA256_RE } from "./egress-policy";
import { SHA256_HEX_RE as UPDATE_SHA256_HEX_RE } from "./update";
import {
  BASE64URL_RE,
  ID_SEGMENT_RE,
  ID_SEGMENT_SOURCE,
  NAVIGATE_URL_RE,
  SHA256_HEX_LENGTH,
  SHA256_HEX_RE,
  SPKI_PIN_RE,
  UUID_RE,
} from "./wire-shapes";

describe("wire-shapes: canonical wire shape regexes", () => {
  test("ID_SEGMENT_RE accepts minted id shapes and rejects path-hostile ones", () => {
    for (const ok of [
      "bs_550e8400-e29b-41d4-a716-446655440000",
      "ex_abc123",
      "bp_x",
      "a",
      "A.b-c_d",
    ]) {
      expect(ID_SEGMENT_RE.test(ok)).toBe(true);
    }
    for (const bad of [
      "",
      ".hidden",
      "..",
      ".staging",
      "-lead",
      "_lead",
      "a b",
      "a/b",
      "a".repeat(65),
    ]) {
      expect(ID_SEGMENT_RE.test(bad)).toBe(false);
    }
  });

  test("ID_SEGMENT_SOURCE embeds into larger patterns without anchors", () => {
    const embedded = new RegExp(`^\\.(new|old)-(${ID_SEGMENT_SOURCE})-([0-9a-f]{8})$`);
    expect(embedded.test(".new-bp_abc-1a2b3c4d")).toBe(true);
    expect(embedded.test(".old-..-1a2b3c4d")).toBe(false);
  });

  test("SHA256_HEX_RE is exactly 64 lowercase hex chars", () => {
    expect(SHA256_HEX_LENGTH).toBe(64);
    expect(SHA256_HEX_RE.test("a".repeat(64))).toBe(true);
    expect(SHA256_HEX_RE.test("A".repeat(64))).toBe(false);
    expect(SHA256_HEX_RE.test("a".repeat(63))).toBe(false);
    expect(SHA256_HEX_RE.test("a".repeat(65))).toBe(false);
    expect(SHA256_HEX_RE.test("g".repeat(64))).toBe(false);
  });

  test("UUID_RE matches the randomUUID shape only", () => {
    expect(UUID_RE.test("550e8400-e29b-41d4-a716-446655440000")).toBe(true);
    expect(UUID_RE.test("550E8400-e29b-41d4-a716-446655440000")).toBe(false);
    expect(UUID_RE.test("550e8400e29b41d4a716446655440000")).toBe(false);
  });

  test("NAVIGATE_URL_RE accepts https origins with path/query/fragment and rejects the rest", () => {
    for (const ok of [
      "https://example.com",
      "https://example.com:8443",
      "https://example.com/path?q=1#frag",
      "https://sub.example.co.uk/a/b/c",
    ]) {
      expect(NAVIGATE_URL_RE.test(ok)).toBe(true);
    }
    for (const bad of [
      "http://example.com",
      "https://user:pass@example.com",
      "https://example.com/a b",
      "https://example.com/\u0000",
      "https://example.com/\u007f",
      "https://[::1]/",
      "ftp://example.com",
      "example.com",
    ]) {
      expect(NAVIGATE_URL_RE.test(bad)).toBe(false);
    }
  });

  test("SPKI_PIN_RE matches only the canonical 32-byte sha256/<base64> pin shape", () => {
    // The base64 of exactly 32 bytes: 43 chars + one '=' pad (44 total).
    expect(SPKI_PIN_RE.test("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")).toBe(true);
    expect(SPKI_PIN_RE.test("sha256/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG=")).toBe(true);
    // Non-canonical pins describe a digest length that cannot exist.
    expect(SPKI_PIN_RE.test("sha256/AAAA")).toBe(false); // far too short
    expect(SPKI_PIN_RE.test("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")).toBe(false); // 43 chars, unpadded
    expect(SPKI_PIN_RE.test("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==")).toBe(false); // 44 chars + 2 pads
    expect(SPKI_PIN_RE.test("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")).toBe(false); // 44 chars + 1 pad
    expect(SPKI_PIN_RE.test("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==")).toBe(false); // 42 chars + 2 pads (31 bytes)
    expect(SPKI_PIN_RE.test("sha256/")).toBe(false);
    expect(SPKI_PIN_RE.test("SHA256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")).toBe(false);
    expect(SPKI_PIN_RE.test("sha256/AA AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")).toBe(false);
    expect(SPKI_PIN_RE.test("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA-_")).toBe(false); // base64url alphabet
  });

  test("BASE64URL_RE is the strict unpadded base64url alphabet", () => {
    expect(BASE64URL_RE.test("abc-DEF_123")).toBe(true);
    expect(BASE64URL_RE.test("abc+DEF/123")).toBe(false);
    expect(BASE64URL_RE.test("abc=")).toBe(false);
    expect(BASE64URL_RE.test("")).toBe(false);
  });

  test("the protocol module aliases are the same regex objects", () => {
    expect(BROWSER_PROFILE_NAME_RE).toBe(ID_SEGMENT_RE);
    expect(MEDIA_SHA256_RE).toBe(SHA256_HEX_RE);
    expect(UPDATE_SHA256_HEX_RE).toBe(SHA256_HEX_RE);
  });
});
