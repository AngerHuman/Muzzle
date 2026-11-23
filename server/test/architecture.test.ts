import { describe, expect, test } from "bun:test";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";

const SRC = resolve(import.meta.dir, "../src");
const IMPORT_RE = /\b(?:from|import)\s*\(?\s*["']([^"']+)["']/g;

type ViolationCode =
  | "core-to-feature"
  | "core-to-composition"
  | "feature-to-composition"
  | "deep-feature-import";

interface Violation {
  code: ViolationCode;
  file: string;
  specifier: string;
  target: string;
}

type FileKind =
  | { kind: "core" }
  | { kind: "feature"; feature: string }
  | { kind: "composition" }
  | { kind: "other" };

function listTypeScriptFiles(dir: string): string[] {
  const files: string[] = [];

  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...listTypeScriptFiles(path));
    } else if (entry.isFile() && entry.name.endsWith(".ts")) {
      files.push(path);
    }
  }

  return files;
}

function normalize(relativePath: string): string {
  return relativePath
    .split(sep)
    .join("/")
    .replace(/\.(ts|tsx|mts|cts|js|mjs|cjs)$/u, "")
    .replace(/\/index$/u, "");
}

function classify(relativePath: string): FileKind {
  const segments = relativePath.split("/");
  if (segments[0] === "core") return { kind: "core" };
  if (segments[0] === "features" && segments[1]) {
    return { kind: "feature", feature: segments[1] };
  }
  if (relativePath === "app" || relativePath === "index" || relativePath === "seed") {
    return { kind: "composition" };
  }
  return { kind: "other" };
}

function importSpecifiers(source: string): string[] {
  const specifiers: string[] = [];
  for (const match of source.matchAll(IMPORT_RE)) {
    const specifier = match[1];
    if (specifier) specifiers.push(specifier);
  }
  return specifiers;
}

/**
 * The exact rule enforced here:
 *
 * 1. A file in `features/<A>/` may import another feature only through
 *    `features/<B>/index.ts` (`../<B>` or `../<B>/index.ts`). Deep imports such
 *    as `../<B>/service` are violations, including type-only imports.
 * 2. Nothing under `core/` may import `features/*` or the composition files
 *    (`app.ts`, `index.ts`, `seed.ts`). Core points inward only.
 * 3. A feature may not import `app.ts`, `index.ts` or `seed.ts`; composition
 *    depends on features, never the other way around.
 */
function scanViolations(): Violation[] {
  const violations: Violation[] = [];

  for (const file of listTypeScriptFiles(SRC)) {
    const fileRelative = normalize(relative(SRC, file));
    const owner = classify(fileRelative);
    const source = readFileSync(file, "utf8");

    for (const specifier of importSpecifiers(source)) {
      if (!specifier.startsWith(".")) continue;

      const target = normalize(relative(SRC, resolve(dirname(file), specifier)));
      const targetKind = classify(target);

      if (owner.kind === "core") {
        if (targetKind.kind === "feature") {
          violations.push({ code: "core-to-feature", file: fileRelative, specifier, target });
        }
        if (targetKind.kind === "composition") {
          violations.push({ code: "core-to-composition", file: fileRelative, specifier, target });
        }
      }

      if (owner.kind === "feature") {
        if (targetKind.kind === "composition") {
          violations.push({
            code: "feature-to-composition",
            file: fileRelative,
            specifier,
            target,
          });
        }
        if (targetKind.kind === "feature" && targetKind.feature !== owner.feature) {
          const allowed = `features/${targetKind.feature}`;
          if (target !== allowed) {
            violations.push({ code: "deep-feature-import", file: fileRelative, specifier, target });
          }
        }
      }
    }
  }

  return violations;
}

function violationsOf(code: ViolationCode): Violation[] {
  return scanViolations().filter((violation) => violation.code === code);
}

describe("architecture: feature-sliced boundaries", () => {
  test("features import other features only through their index.ts", () => {
    expect(violationsOf("deep-feature-import")).toEqual([]);
  });

  test("core does not import features or composition", () => {
    expect([...violationsOf("core-to-feature"), ...violationsOf("core-to-composition")]).toEqual(
      [],
    );
  });

  test("features do not import the composition root", () => {
    expect(violationsOf("feature-to-composition")).toEqual([]);
  });

  test("every feature exposes a public index.ts", () => {
    const featuresDir = join(SRC, "features");
    const featureNames = readdirSync(featuresDir, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name);

    expect(featureNames.length).toBeGreaterThan(0);
    for (const name of featureNames) {
      expect(existsSync(join(featuresDir, name, "index.ts"))).toBe(true);
    }
  });
});
