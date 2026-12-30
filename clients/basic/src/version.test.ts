import { describe, expect, test } from "bun:test";
import { MAX_PRODUCT_VERSION_LENGTH } from "@muzzle/protocol/vocabulary";
import {
  BUILD_VERSION,
  EMBEDDED_VERSION,
  embeddedVersion,
  isVersionInvocation,
  normalizeVersion,
  UNKNOWN_VERSION,
} from "./version";

/**
 * The compiled binary cannot read `version.txt`, so its version is whatever the
 * Hub embedded at build time. These tests pin the resolution order and the
 * `unknown` fallback: an empty string on the wire (or on `--version`'s stdout)
 * is the failure this guards against.
 */

describe("embeddedVersion", () => {
  test("prefers the Hub-embedded MUZZLE_EMBED_VERSION", () => {
    expect(embeddedVersion({ MUZZLE_EMBED_VERSION: "0.2.0", MUZZLE_VERSION: "9.9.9" })).toBe(
      "0.2.0",
    );
  });

  test("falls back to the plain MUZZLE_VERSION of a local build", () => {
    expect(embeddedVersion({ MUZZLE_VERSION: "0.2.0" })).toBe("0.2.0");
  });

  test("trims, and reads an empty value as not embedded", () => {
    expect(embeddedVersion({ MUZZLE_EMBED_VERSION: "  0.2.0  " })).toBe("0.2.0");
    expect(embeddedVersion({ MUZZLE_EMBED_VERSION: "   ", MUZZLE_VERSION: "0.2.0" })).toBe("0.2.0");
    expect(embeddedVersion({})).toBe("");
  });

  test("drops a value that is not a product SemVer and falls through", () => {
    // A hand-edited `MUZZLE_EMBED_VERSION` must not reach the wire as-is, and
    // must not keep the binary from starting either.
    expect(embeddedVersion({ MUZZLE_EMBED_VERSION: "v1.0.0" })).toBe("");
    expect(embeddedVersion({ MUZZLE_EMBED_VERSION: "garbage", MUZZLE_VERSION: "0.2.0" })).toBe(
      "0.2.0",
    );
    expect(embeddedVersion({ MUZZLE_EMBED_VERSION: "1.0", MUZZLE_VERSION: "latest" })).toBe("");
  });
});

describe("normalizeVersion", () => {
  test("keeps a trimmed product SemVer and drops anything else", () => {
    expect(normalizeVersion(" 0.2.0 ")).toBe("0.2.0");
    expect(normalizeVersion("0.2.0-rc.1+build.7")).toBe("0.2.0-rc.1+build.7");
    expect(normalizeVersion("0.2")).toBe("");
    expect(normalizeVersion("unknown")).toBe("");
    expect(normalizeVersion("")).toBe("");
    expect(normalizeVersion(undefined)).toBe("");
  });

  test("drops an overlong version — the shared length cap applies here too (DRY-05)", () => {
    // 0.10.13: the client validates with the shared ProductVersionDto, so the
    // Hub's MAX_PRODUCT_VERSION_LENGTH cap governs build-env versions as well
    // (previously the client's local DTO had no MaxLength at all).
    const overlong = `1.0.0+${"x".repeat(MAX_PRODUCT_VERSION_LENGTH)}`;
    expect(overlong.length).toBeGreaterThan(MAX_PRODUCT_VERSION_LENGTH);
    expect(normalizeVersion(overlong)).toBe("");
    // ...and the fallback chain still finds the next valid source.
    expect(embeddedVersion({ MUZZLE_EMBED_VERSION: overlong, MUZZLE_VERSION: "0.2.0" })).toBe(
      "0.2.0",
    );
  });
});

describe("BUILD_VERSION", () => {
  test("never reports an empty string", () => {
    expect(BUILD_VERSION).toBe(EMBEDDED_VERSION || UNKNOWN_VERSION);
    expect(BUILD_VERSION.length).toBeGreaterThan(0);
  });
});

describe("isVersionInvocation", () => {
  test("only the explicit flag counts", () => {
    expect(isVersionInvocation(["--version"])).toBe(true);
    expect(isVersionInvocation(["--sudo-gate", "--version"])).toBe(true);
    expect(isVersionInvocation([])).toBe(false);
    expect(isVersionInvocation(["--sudo-gate"])).toBe(false);
    expect(isVersionInvocation(["-v"])).toBe(false);
  });
});
