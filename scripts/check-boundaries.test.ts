import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";

/**
 * The dependency-graph rules of the Move A contract consolidation,
 * enforced cheaply (no new dependencies, `bun test` + `Bun.Glob`):
 *
 * 1. `e2e/` never imports the web console (`../web/…`) — the e2e harness reads
 *    wire contracts from `@muzzle/protocol`, not from UI modules.
 * 2. `packages/protocol/src/` stays runtime-pure outside `x509.ts`/`index.ts`
 *    and the test files: no `node:*`/`bun:*` and no `server/`/`clients`/`web`
 *    imports in product code, so every subpath stays browser-safe (the root
 *    barrel is exempt because of x509).
 * 3. `web/src/` never imports the `@muzzle/protocol` root (it would pull
 *    `node:crypto` through `x509`) and never imports `server/`/`clients/`.
 * 4. Every `server/src/features/<feature>/repository.ts` never imports
 *    `./validation` or `./routes` (the DB layer must not depend on the layers
 *    above it).
 * 5. `clients/basic/src/egress/` is deployed SELF-CONTAINED (the browser-e2e
 *    image copies only that directory, see e2e/browser/Dockerfile), so no
 *    file in it may import a relative specifier that escapes the tree
 *    (`../…`). A cross-tree import here is a packaging bug that only shows
 *    up as "Cannot find module" inside the image.
 */

const REPO_ROOT = resolve(import.meta.dir, "..");

function listFiles(pattern: string): string[] {
  return [...new Bun.Glob(pattern).scanSync(REPO_ROOT)].map((file) => join(REPO_ROOT, file));
}

/** Every module specifier an import / re-export / dynamic import touches. */
function importSpecifiers(source: string): string[] {
  const specifiers: string[] = [];
  const re = /(?:\bfrom|\bimport)\s*\(?\s*["']([^"']+)["']/g;
  for (const match of source.matchAll(re)) {
    const specifier = match[1];
    if (specifier !== undefined) specifiers.push(specifier);
  }
  return specifiers;
}

function specifiersOf(file: string): string[] {
  return importSpecifiers(readFileSync(file, "utf8"));
}

describe("boundaries: e2e does not import web", () => {
  test("no e2e file imports ../web/", () => {
    const offenders = listFiles("e2e/**/*.ts").filter((file) =>
      specifiersOf(file).some((spec) => /^\.\.(\/\.\.)*\/web\//.test(spec)),
    );
    expect(offenders).toEqual([]);
  });
});

describe("boundaries: protocol subpaths are runtime-pure", () => {
  test("no node:/bun: or server/clients/web imports outside x509.ts and index.ts", () => {
    const offenders = listFiles("packages/protocol/src/**/*.ts")
      .filter((file) => !file.endsWith(".test.ts"))
      .filter((file) => basename(file) !== "x509.ts" && basename(file) !== "index.ts")
      .filter((file) =>
        specifiersOf(file).some(
          (spec) =>
            spec.startsWith("node:") ||
            spec.startsWith("bun:") ||
            /^(server|clients|web)\//.test(spec),
        ),
      );
    expect(offenders).toEqual([]);
  });
});

describe("boundaries: web does not import the protocol root or server internals", () => {
  test("web/src only uses protocol subpaths, never server/ or clients/", () => {
    const offenders = listFiles("web/src/**/*.{ts,tsx}").filter((file) =>
      specifiersOf(file).some(
        (spec) => spec === "@muzzle/protocol" || /^(server|clients)\//.test(spec),
      ),
    );
    expect(offenders).toEqual([]);
  });
});

describe("boundaries: feature repositories stay below validation/routes", () => {
  test("no repository.ts imports ./validation or ./routes", () => {
    const offenders = listFiles("server/src/features/*/repository.ts").filter((file) =>
      specifiersOf(file).some((spec) => spec === "./validation" || spec === "./routes"),
    );
    expect(offenders).toEqual([]);
  });
});

describe("boundaries: the egress tree is self-contained", () => {
  test("no clients/basic/src/egress file imports from outside the tree", () => {
    // The tree is copied wholesale into the browser-e2e exclave image and
    // deployed on its own — a relative import escaping it (../…) resolves
    // to a file the image does not contain.
    const offenders = listFiles("clients/basic/src/egress/**/*.ts").filter((file) =>
      specifiersOf(file).some((spec) => spec.startsWith("../")),
    );
    expect(offenders).toEqual([]);
  });
});
