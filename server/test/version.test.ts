import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { PRODUCT_VERSION_RE as SHARED_PRODUCT_VERSION_RE } from "@muzzle/protocol/vocabulary";
import {
  buildCommit,
  compareSemver,
  isBinaryVersionOutdated,
  PRODUCT_VERSION,
  PRODUCT_VERSION_FILE,
  PRODUCT_VERSION_RE,
  parseProductVersion,
  readProductVersion,
} from "../src/core/version";

const REPO_ROOT = join(import.meta.dir, "..", "..");

function repoFile(path: string): string {
  return readFileSync(join(REPO_ROOT, path), "utf8");
}

/**
 * `version.txt` is the product version's single source of truth: the Hub, the
 * console (through `/api/health`) and every exclave binary derive from it. The
 * release plumbing has to agree with it too, or a tag/CHANGELOG/image would
 * publish a version the running Hub does not report.
 */

describe("version.txt", () => {
  test("is one SemVer line and is what the Hub loaded", () => {
    const raw = readFileSync(PRODUCT_VERSION_FILE, "utf8");
    expect(raw.trim().split("\n")).toHaveLength(1);
    expect(raw).toBe(`${PRODUCT_VERSION}\n`);
    expect(PRODUCT_VERSION_RE.test(PRODUCT_VERSION)).toBe(true);
  });

  test("is the repository-root file the module points at", () => {
    expect(PRODUCT_VERSION_FILE).toBe(join(REPO_ROOT, "version.txt"));
  });

  test("release-please reads the same file as its version", () => {
    const config = JSON.parse(repoFile("release-please-config.json")) as {
      packages?: Record<
        string,
        {
          "version-file"?: string;
          "changelog-path"?: string;
          "bump-minor-pre-major"?: boolean;
          "bump-patch-for-minor-pre-major"?: boolean;
        }
      >;
    };
    expect(config.packages?.["."]).toMatchObject({
      "version-file": "version.txt",
      "changelog-path": "CHANGELOG.md",
      // Pre-1.0, a breaking change releases a minor (0.1.5 → 0.2.0) instead of
      // jumping to 1.0.0; a feature is still a minor, not a patch.
      "bump-minor-pre-major": true,
    });
    expect(config.packages?.["."]?.["bump-patch-for-minor-pre-major"]).not.toBe(true);

    const manifest = JSON.parse(repoFile(".release-please-manifest.json")) as Record<
      string,
      string
    >;
    // The manifest is the last released version, so the next release PR is the
    // bump from it — never a jump over the file the Hub serves today.
    expect(manifest["."]).toBe(PRODUCT_VERSION);
  });

  test("the CHANGELOG names the pending release, never a version behind the file", () => {
    const top = repoFile("CHANGELOG.md")
      .split("\n")
      .find((line) => line.startsWith("## "));
    // Both hand-written (`## 0.2.0`) and release-please's linked form
    // (`## [0.2.0](…compare…) (2026-01-01)`) have to name a version.
    const named = /^##\s+\[?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/.exec(top ?? "");
    expect(named?.[1]).toBeDefined();

    // The consolidated 0.2.0 section documents the *next* release, so it is
    // allowed to lead version.txt until the release PR lands — but it may
    // never trail it, which would mean a shipped version went undocumented.
    const order = compareSemver(named?.[1] ?? "", PRODUCT_VERSION);
    expect(order).not.toBeNull();
    expect(order).toBeGreaterThanOrEqual(0);
  });

  test("rejects anything that is not one SemVer", () => {
    for (const raw of [
      "",
      "0.2",
      "v0.2.0",
      "0.2.0.1",
      "latest",
      "0.2.0\n0.2.1",
      "01.2.3",
      // Longer than any product version may be (see MAX_PRODUCT_VERSION_LENGTH).
      `1.0.0+${"x".repeat(80)}`,
    ]) {
      expect(() => parseProductVersion(raw)).toThrow("expected a SemVer");
    }
    expect(parseProductVersion("  0.2.0  ")).toBe("0.2.0");
    expect(parseProductVersion("0.2.0-rc.1+build.7")).toBe("0.2.0-rc.1+build.7");
  });

  test("validates against the shared product-version vocabulary pattern", () => {
    // One pattern for `version.txt`, `/api/health` and `Attest.binaryVersion`:
    // the server keeps no private copy that could accept a version the rest of
    // the product rejects.
    expect(PRODUCT_VERSION_RE).toBe(SHARED_PRODUCT_VERSION_RE);
  });

  test("readProductVersion names the file it could not parse", () => {
    expect(() => readProductVersion(join(REPO_ROOT, "package.json"))).toThrow("package.json");
  });
});

describe("docs/versioning.md", () => {
  const doc = repoFile("docs/versioning.md");

  test("the version.txt pointer uses a placeholder or the live PRODUCT_VERSION", () => {
    // A hardcoded version here goes stale on the next release-please bump
    // (which touches only version.txt/CHANGELOG, never this doc); the
    // placeholder never does.
    const pointers = [...doc.matchAll(/version\.txt\s*->\s*(X\.Y\.Z|v?\d+\.\d+\.\d+)/g)];
    expect(pointers.length).toBeGreaterThan(0);
    for (const pointer of pointers) {
      const named = pointer[1] ?? "";
      expect(named === "X.Y.Z" || named === PRODUCT_VERSION).toBe(true);
    }
  });

  test("current/latest-release claims name no SemVer behind PRODUCT_VERSION", () => {
    for (const line of doc.split("\n")) {
      // execd carries its own independent SemVer (clients/execd/version.txt,
      // released on its own cadence), so its mentions are out of scope for
      // the product-version guard.
      if (!/current|latest/i.test(line) || /execd/i.test(line)) continue;
      for (const match of line.matchAll(/v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/g)) {
        const named = match[1] ?? "";
        const order = compareSemver(named, PRODUCT_VERSION);
        expect(
          order,
          `stale current-version claim "${named}" in docs/versioning.md: ${line.trim()}`,
        ).not.toBe(-1);
      }
    }
  });
});

describe("buildCommit", () => {
  test("reads MUZZLE_COMMIT, trimmed", () => {
    expect(buildCommit({ MUZZLE_COMMIT: " abc1234 " })).toBe("abc1234");
  });

  test("falls back to dev outside an image", () => {
    expect(buildCommit({})).toBe("dev");
    expect(buildCommit({ MUZZLE_COMMIT: "   " })).toBe("dev");
  });

  test("a value that is not a commit reference reads as dev, never as given", () => {
    expect(buildCommit({ MUZZLE_COMMIT: "not a commit" })).toBe("dev");
    expect(buildCommit({ MUZZLE_COMMIT: "a".repeat(65) })).toBe("dev");
    // The image's own default and a release tag both pass through untouched.
    expect(buildCommit({ MUZZLE_COMMIT: "unknown" })).toBe("unknown");
    expect(buildCommit({ MUZZLE_COMMIT: "v0.2.0" })).toBe("v0.2.0");
  });
});

describe("compareSemver", () => {
  test("orders by major, minor and patch", () => {
    expect(compareSemver("0.1.5", "0.2.0")).toBe(-1);
    expect(compareSemver("0.2.0", "0.1.5")).toBe(1);
    expect(compareSemver("0.2.0", "0.2.0")).toBe(0);
    expect(compareSemver("1.0.0", "0.99.99")).toBe(1);
    expect(compareSemver("0.10.0", "0.9.0")).toBe(1);
  });

  test("a pre-release ranks below its release", () => {
    expect(compareSemver("0.2.0-rc.1", "0.2.0")).toBe(-1);
    expect(compareSemver("0.2.0", "0.2.0-rc.1")).toBe(1);
    expect(compareSemver("0.2.0-rc.1", "0.2.0-rc.2")).toBe(-1);
    expect(compareSemver("0.2.0-rc.2", "0.2.0-rc.10")).toBe(-1);
  });

  test("build metadata never changes precedence", () => {
    expect(compareSemver("0.2.0+build.1", "0.2.0+build.2")).toBe(0);
  });

  test("a value that is not SemVer has no order", () => {
    for (const value of ["", "unknown", "1.0", "v0.2.0", "test"]) {
      expect(compareSemver(value, PRODUCT_VERSION)).toBeNull();
    }
  });
});

describe("isBinaryVersionOutdated", () => {
  test("true only for a binary older than the Hub", () => {
    expect(isBinaryVersionOutdated("0.1.4", "0.1.5")).toBe(true);
    expect(isBinaryVersionOutdated("0.0.9", "0.1.5")).toBe(true);
    expect(isBinaryVersionOutdated("0.1.5", "0.1.5")).toBe(false);
    expect(isBinaryVersionOutdated("0.2.0", "0.1.5")).toBe(false);
  });

  test("a missing or unparseable version is never outdated", () => {
    for (const value of [null, undefined, "", "unknown", "test", "1.0"]) {
      expect(isBinaryVersionOutdated(value, "0.1.5")).toBe(false);
    }
  });

  test("compares against the running product version by default", () => {
    expect(isBinaryVersionOutdated("0.0.1")).toBe(true);
    // Equal (or newer) than this Hub: no badge, whatever the version happens to be.
    expect(isBinaryVersionOutdated(PRODUCT_VERSION)).toBe(false);
  });
});
