import { describe, expect, test } from "bun:test";
import {
  DENIED_INJECT_ENV_NAMES,
  DENIED_INJECT_ENV_PREFIXES,
  ENV_VAR_RE,
  isAllowedInjectEnvVar,
  isDeniedInjectEnvVar,
  MAX_INJECT_ENV_FIELDS,
  MAX_PRODUCT_VERSION_LENGTH,
  PRODUCT_VERSION_RE,
  SOURCE_ENV_NAME_MAX_LENGTH,
  SOURCE_ENV_NAME_RE,
} from "./vocabulary";

/**
 * The `secrets.inject` env-name policy: syntax first, then the denylist for the
 * names a child's loader, runtime, shell or TLS stack reads for itself. The Hub
 * enforces it on the wire; the list lives here so it cannot drift.
 */

describe("inject env var syntax", () => {
  test("accepts shell-safe identifiers", () => {
    for (const name of ["TOKEN", "_TOKEN", "A", "LI_PASS", "API_KEY", "NODE_ENV", "MY_PATH"]) {
      expect(ENV_VAR_RE.test(name)).toBe(true);
    }
  });

  test("rejects a leading digit, punctuation, spaces, empties and overlong names", () => {
    for (const name of ["1BAD", "-BAD", "BAD-NAME", "BAD NAME", "", "A".repeat(257)]) {
      expect(ENV_VAR_RE.test(name)).toBe(false);
    }
    expect(ENV_VAR_RE.test("A".repeat(256))).toBe(true);
  });
});

describe("inject env var denylist", () => {
  test("denies the loader prefixes on an exact prefix match only", () => {
    for (const name of ["LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES"]) {
      expect(isDeniedInjectEnvVar(name)).toBe(true);
    }
    // Names that merely contain the letters stay legal, and so does a
    // lower-case lookalike: env names are case-sensitive and the loaders read
    // the upper-case forms only.
    for (const name of ["MY_LD_VAR", "LDVAR", "BUILD_ID", "LD", "ld_preload"]) {
      expect(isDeniedInjectEnvVar(name)).toBe(false);
    }
  });

  test("denies the reserved exact names, prototype members included", () => {
    for (const name of DENIED_INJECT_ENV_NAMES) {
      expect(isDeniedInjectEnvVar(name)).toBe(true);
      expect(isAllowedInjectEnvVar(name)).toBe(false);
    }
    expect(DENIED_INJECT_ENV_PREFIXES).toEqual(["LD_", "DYLD_"]);
    // `__proto__` and `constructor` pass the syntax, so the denylist is what
    // refuses them.
    for (const name of ["__proto__", "constructor", "prototype"]) {
      expect(ENV_VAR_RE.test(name)).toBe(true);
      expect(isAllowedInjectEnvVar(name)).toBe(false);
    }
  });

  test("keeps ordinary secret names allowed", () => {
    for (const name of ["TOKEN", "LI_PASS", "API_KEY", "MY_LD_VAR", "MY_PATH", "NODE_ENV"]) {
      expect(isDeniedInjectEnvVar(name)).toBe(false);
      expect(isAllowedInjectEnvVar(name)).toBe(true);
    }
  });

  test("allowed means syntactically valid and not denied", () => {
    expect(isAllowedInjectEnvVar("1BAD")).toBe(false);
    expect(isAllowedInjectEnvVar("LD_PRELOAD")).toBe(false);
    expect(isAllowedInjectEnvVar("PATH")).toBe(false);
    expect(isAllowedInjectEnvVar("")).toBe(false);
  });
});

describe("inject env map limit", () => {
  test("MAX_INJECT_ENV_FIELDS is 16", () => {
    expect(MAX_INJECT_ENV_FIELDS).toBe(16);
  });
});

/**
 * The source-config env-name rule: the same alphabet as the inject rule, but
 * capped at 128 chars because these names live in the source's bounded config
 * column. The server's config-schema validation and the web console's submit
 * validation both read this one pattern.
 */
describe("source-config env name syntax", () => {
  test("accepts shell-safe identifiers up to 128 chars", () => {
    for (const name of ["TOKEN", "_TOKEN", "A", "LI_PASS", "API_KEY", "A".repeat(128)]) {
      expect(SOURCE_ENV_NAME_RE.test(name)).toBe(true);
    }
    expect(SOURCE_ENV_NAME_MAX_LENGTH).toBe(128);
    // The cap constant and the pattern cannot drift: the longest accepted
    // name is exactly SOURCE_ENV_NAME_MAX_LENGTH chars.
    expect(SOURCE_ENV_NAME_RE.test("A".repeat(SOURCE_ENV_NAME_MAX_LENGTH))).toBe(true);
  });

  test("rejects a leading digit, punctuation, spaces, empties and 129+ chars", () => {
    for (const name of [
      "1BAD",
      "-BAD",
      "BAD-NAME",
      "BAD NAME",
      "",
      "A".repeat(129),
      "A".repeat(256),
    ]) {
      expect(SOURCE_ENV_NAME_RE.test(name)).toBe(false);
    }
  });

  test("stays deliberately tighter than the inject cap, which is unchanged", () => {
    // The two caps govern different surfaces and must not be merged: a name
    // the inject rule accepts can still be too long for source config.
    const name = "A".repeat(256);
    expect(ENV_VAR_RE.test(name)).toBe(true);
    expect(SOURCE_ENV_NAME_RE.test(name)).toBe(false);
    expect(ENV_VAR_RE.test("A".repeat(257))).toBe(false);
  });
});

/**
 * The one product SemVer shape: `version.txt`, `/api/health`, the embedded
 * exclave version and `Attest.binaryVersion` all validate against this pattern,
 * so producer and consumers cannot drift apart.
 */

describe("product version shape", () => {
  test("accepts the SemVer this product emits", () => {
    for (const version of ["0.1.5", "0.2.0", "10.0.0", "0.2.0-rc.1", "0.2.0-rc.1+build.7"]) {
      expect(PRODUCT_VERSION_RE.test(version)).toBe(true);
    }
  });

  test("rejects a v prefix, a partial version, leading zeros and tag-ish names", () => {
    for (const version of ["", "v0.2.0", "0.2", "0.2.0.1", "01.2.3", "latest", "0.2.0\n0.2.1"]) {
      expect(PRODUCT_VERSION_RE.test(version)).toBe(false);
    }
  });

  test("caps a product version at 64 characters", () => {
    expect(MAX_PRODUCT_VERSION_LENGTH).toBe(64);
  });
});
