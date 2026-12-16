import { describe, expect, test } from "bun:test";
import {
  BUILD_VERSION,
  EMBEDDED_VERSION,
  embeddedVersion,
  isVersionInvocation,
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
