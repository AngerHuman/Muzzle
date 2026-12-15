import { describe, expect, test } from "bun:test";
import {
  DENIED_INJECT_ENV_NAMES,
  DENIED_INJECT_ENV_PREFIXES,
  ENV_VAR_RE,
  isAllowedInjectEnvVar,
  isDeniedInjectEnvVar,
  MAX_INJECT_ENV_FIELDS,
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
