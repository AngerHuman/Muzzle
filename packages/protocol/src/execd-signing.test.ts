import { describe, expect, test } from "bun:test";
import {
  EXECD_RELEASE_PUBLIC_KEY_PEM,
  EXECD_RELEASE_SIGN_ALG,
  EXECD_SIGNATURE_B64_RE,
  EXECD_SIGNATURE_HEADER,
  EXECD_SUMS_ASSET_NAME,
  execdSignatureAssetName,
} from "./execd-signing";

/**
 * Pure shape tests for the execd release-signing trust anchor (T24a). No
 * node:crypto here on purpose: this subpath must stay runtime-pure, so the
 * pinned key is checked with browser-safe primitives only (atob).
 */
describe("execd release signing constants (T24a)", () => {
  test("the algorithm is ed25519 and the sums asset name is pinned", () => {
    expect(EXECD_RELEASE_SIGN_ALG).toBe("ed25519");
    expect(EXECD_SUMS_ASSET_NAME).toBe("sha256sums.txt");
    expect(EXECD_SIGNATURE_HEADER).toBe("x-execd-signature");
  });

  test("the signature asset naming rule is <asset>.sig", () => {
    expect(execdSignatureAssetName("sha256sums.txt")).toBe("sha256sums.txt.sig");
    expect(execdSignatureAssetName("muzzle-execd-2.1.0-linux-x64")).toBe(
      "muzzle-execd-2.1.0-linux-x64.sig",
    );
  });

  test("the pinned public key is a well-formed ed25519 SPKI PEM", () => {
    const lines = EXECD_RELEASE_PUBLIC_KEY_PEM.split("\n");
    expect(lines[0]).toBe("-----BEGIN PUBLIC KEY-----");
    expect(lines.at(-1)).toBe("-----END PUBLIC KEY-----");
    // An ed25519 SPKI DER is exactly 44 bytes: the 12-byte RFC 8410 prefix
    // (302a300506032b6570032100) + the 32-byte raw key.
    const der = atob(lines.slice(1, -1).join(""));
    expect(der.length).toBe(44);
    const prefix = [...der.slice(0, 12)].map((c) => c.charCodeAt(0));
    expect(prefix).toEqual([
      0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]);
  });

  test("the signature base64 shape accepts a raw 64-byte ed25519 signature only", () => {
    // 64 bytes -> 88 base64 chars ending in "==".
    const valid = `${"A".repeat(86)}==`;
    expect(EXECD_SIGNATURE_B64_RE.test(valid)).toBe(true);
    expect(EXECD_SIGNATURE_B64_RE.test("A".repeat(88))).toBe(false);
    expect(EXECD_SIGNATURE_B64_RE.test(`${"A".repeat(86)}=`)).toBe(false);
    expect(EXECD_SIGNATURE_B64_RE.test("not base64!!")).toBe(false);
    expect(EXECD_SIGNATURE_B64_RE.test("")).toBe(false);
    // No url-safe alphabet: the assets carry standard base64.
    expect(EXECD_SIGNATURE_B64_RE.test(`${"-".repeat(86)}==`)).toBe(false);
  });
});
