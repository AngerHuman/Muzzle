import { describe, expect, test } from "bun:test";
import {
  BROWSER_PIDS_LIMIT,
  BROWSER_RUNTIME_HEADROOM_BYTES,
  BROWSER_SESSION_MEMORY_BYTES,
  BROWSER_SHM_SIZE_BYTES,
  compareProductVersions,
  DEFAULT_API_PORT,
  DEFAULT_BROWSER_MAX_SESSIONS,
  DEFAULT_EXCLAVE_TCP_PORT,
  DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT,
  DENIED_INJECT_ENV_NAMES,
  DENIED_INJECT_ENV_PREFIXES,
  E2E_API_PORT,
  E2E_EXCLAVE_TCP_PORT,
  E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT,
  ENV_VAR_RE,
  formatDockerMemory,
  isAllowedInjectEnvVar,
  isDeniedInjectEnvVar,
  MAX_INJECT_ENV_FIELDS,
  MAX_PRODUCT_VERSION_LENGTH,
  navigatorMemoryBytes,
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

  test("0.10.4 T8: compareProductVersions orders huge components without precision loss", () => {
    // Regression: Number() rounded both sides to the same double above
    // MAX_SAFE_INTEGER and the ordering collapsed.
    const huge = "9007199254740993";
    const huger = "9007199254740994";
    expect(compareProductVersions(`${huge}.0.0`, `${huger}.0.0`)).toBeLessThan(0);
    expect(compareProductVersions(`${huger}.0.0`, `${huge}.0.0`)).toBeGreaterThan(0);
    expect(compareProductVersions(`${huge}.0.0`, `${huge}.0.0`)).toBe(0);
    expect(compareProductVersions("1.0.0", `${huge}.0.0`)).toBeLessThan(0);
    expect(compareProductVersions(`1.0.0-${huge}`, `1.0.0-${huger}`)).toBeLessThan(0);
    // Ordinary ordering is unchanged.
    expect(compareProductVersions("0.2.0-rc.1", "0.2.0")).toBeLessThan(0);
    expect(compareProductVersions("0.10.0", "0.9.0")).toBeGreaterThan(0);
    expect(compareProductVersions("nightly", "0.2.0")).toBeNull();
  });

  test("0.10.4 review: numerically-equal prerelease identifiers keep comparing", () => {
    // Regression: the both-numeric branch returned compareNumericStrings'
    // result directly, so "01" vs "1" (equal after leading-zero stripping)
    // returned 0 early and short-circuited the remaining identifiers.
    expect(compareProductVersions("1.0.0-01.a", "1.0.0-1.b")).toBeLessThan(0);
    expect(compareProductVersions("1.0.0-1.b", "1.0.0-01.a")).toBeGreaterThan(0);
    expect(compareProductVersions("1.0.0-01.a", "1.0.0-1.a")).toBe(0);
    // Identifiers that differ only by leading zeros compare equal.
    expect(compareProductVersions("1.0.0-01", "1.0.0-1")).toBe(0);
  });
});

/**
 * F28: the shared local/e2e port sets and the navigator memory formula are the
 * single source of truth for the server config, compose file, web dev server,
 * pairing script and e2e harness — these tests pin the values so they cannot
 * drift silently.
 */

describe("shared port defaults (F28)", () => {
  test("local default port set", () => {
    expect(DEFAULT_API_PORT).toBe(8081);
    expect(DEFAULT_EXCLAVE_TCP_PORT).toBe(8443);
    expect(DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT).toBe(9444);
  });

  test("e2e override port set", () => {
    expect(E2E_API_PORT).toBe(18081);
    expect(E2E_EXCLAVE_TCP_PORT).toBe(18443);
    expect(E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT).toBe(19444);
  });

  test("e2e ports do not collide with local defaults", () => {
    const local = new Set([
      DEFAULT_API_PORT,
      DEFAULT_EXCLAVE_TCP_PORT,
      DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT,
    ]);
    for (const p of [E2E_API_PORT, E2E_EXCLAVE_TCP_PORT, E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT]) {
      expect(local.has(p)).toBe(false);
    }
  });
});

describe("navigator memory formula (F28)", () => {
  test("constant sanity", () => {
    expect(BROWSER_SESSION_MEMORY_BYTES).toBe(2 * 1024 * 1024 * 1024);
    expect(BROWSER_RUNTIME_HEADROOM_BYTES).toBe(2 * 1024 * 1024 * 1024);
    expect(DEFAULT_BROWSER_MAX_SESSIONS).toBe(3);
    expect(BROWSER_SHM_SIZE_BYTES).toBe(1024 * 1024 * 1024);
    expect(BROWSER_PIDS_LIMIT).toBe(512);
  });

  test("default cap 3 => 8 GB", () => {
    expect(navigatorMemoryBytes(DEFAULT_BROWSER_MAX_SESSIONS)).toBe(8 * 1024 * 1024 * 1024);
    expect(formatDockerMemory(navigatorMemoryBytes(DEFAULT_BROWSER_MAX_SESSIONS))).toBe("8g");
  });

  test("raised cap 4 => 10 GB", () => {
    expect(navigatorMemoryBytes(4)).toBe(10 * 1024 * 1024 * 1024);
    expect(formatDockerMemory(navigatorMemoryBytes(4))).toBe("10g");
  });

  test("cap 1 => 4 GB, cap 2 => 6 GB", () => {
    expect(formatDockerMemory(navigatorMemoryBytes(1))).toBe("4g");
    expect(formatDockerMemory(navigatorMemoryBytes(2))).toBe("6g");
  });

  test("formatDockerMemory picks the largest exact unit", () => {
    expect(formatDockerMemory(6 * 1024 * 1024 * 1024)).toBe("6g");
    expect(formatDockerMemory(512 * 1024 * 1024)).toBe("512m");
    expect(formatDockerMemory(256 * 1024)).toBe("256k");
    expect(formatDockerMemory(1536 * 1024 * 1024)).toBe("1536m");
    expect(formatDockerMemory(0)).toBe("0");
  });

  test("shm size formats as 1gb for compose", () => {
    expect(formatDockerMemory(BROWSER_SHM_SIZE_BYTES)).toBe("1g");
  });
});
