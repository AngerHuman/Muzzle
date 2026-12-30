#!/usr/bin/env bun
/**
 * Coverage manifest gate (no percentage thresholds).
 *
 * lcov records are only produced for modules the test run loaded, so the gate
 * asserts something stronger and more stable than a number: every product file
 * under `server/src/**`, `clients/basic/src/**`, `clients/execd/src/**`,
 * `navigator/src/**`, `packages/protocol/src/**`, `packages/validator/src/**`,
 * `packages/wire/src/**`, `packages/tunnel/src/**` and `web/src/**` has an
 * `SF` record.
 * Files that exist but were never loaded (dead code, missing tests) fail the
 * gate by name. Percentages are printed as advisory output only.
 *
 * `clients/basic/src/index.ts`, `navigator/src/main.ts` and
 * `web/src/frontend.tsx` are the entry-point exemptions: they are executed
 * exclusively as spawned/built artifacts (compiled binary / compose service /
 * navigator entry point / the browser bundle mounted from `web/src/index.html`
 * by `bun run build:web`), which `bun test` cannot instrument.
 */

import { readdirSync, readFileSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";

interface RecordStats {
  linesFound: number;
  linesHit: number;
  functionsFound: number;
  functionsHit: number;
}

const repoRoot = resolve(import.meta.dir, "..");
const lcovPath = resolve(process.cwd(), process.argv[2] ?? "coverage/lcov.info");

const PRODUCT_ROOTS = [
  "server/src",
  "clients/basic/src",
  "clients/execd/src",
  "navigator/src",
  "packages/protocol/src",
  "packages/validator/src",
  "packages/wire/src",
  "packages/tunnel/src",
  "web/src",
] as const;
/**
 * Entry-point exemption: executed only as a spawned/built artifact, never
 * loaded by `bun test` (see the header comment).
 */
const E2E_ONLY = new Set([
  "clients/basic/src/index.ts",
  "navigator/src/main.ts",
  "web/src/frontend.tsx",
]);
/**
 * Interfaces and type aliases only: the re-export is `export type { … }`, so
 * the module is erased at compile time and no test can ever load it.
 */
const TYPES_ONLY = new Set([
  "packages/validator/src/types.ts",
  "server/src/core/browser-policy.ts",
]);

function toPosix(path: string): string {
  return path.split(sep).join("/");
}

function walk(root: string): string[] {
  const files: string[] = [];

  for (const entry of readdirSync(join(repoRoot, root), { withFileTypes: true })) {
    const path = `${root}/${entry.name}`;
    if (entry.isDirectory()) {
      files.push(...walk(path));
    } else if (
      entry.isFile() &&
      /\.(ts|tsx)$/.test(entry.name) &&
      !entry.name.endsWith(".test.ts") &&
      !entry.name.endsWith(".test.tsx")
    ) {
      // TypeScript product files only: styles, fonts, images and HTML
      // (web/src) can never carry an lcov SF record.
      files.push(path);
    }
  }

  return files;
}

function parseLcov(text: string): Map<string, RecordStats> {
  const records = new Map<string, RecordStats>();
  let current: { path: string; stats: RecordStats } | undefined;

  for (const line of text.split("\n")) {
    if (line.startsWith("SF:")) {
      const raw = line.slice(3).trim();
      current = {
        path: toPosix(isAbsolute(raw) ? relative(repoRoot, raw) : raw.replace(/^\.\//, "")),
        stats: { linesFound: 0, linesHit: 0, functionsFound: 0, functionsHit: 0 },
      };
      continue;
    }
    if (!current) continue;

    const value = Number(line.slice(line.indexOf(":") + 1));
    if (line.startsWith("LF:")) current.stats.linesFound = value;
    else if (line.startsWith("LH:")) current.stats.linesHit = value;
    else if (line.startsWith("FNF:")) current.stats.functionsFound = value;
    else if (line.startsWith("FNH:")) current.stats.functionsHit = value;
    else if (line === "end_of_record") {
      records.set(current.path, current.stats);
      current = undefined;
    }
  }

  return records;
}

function percentage(hit: number, found: number): string {
  return found === 0 ? "n/a" : `${((hit / found) * 100).toFixed(1)}%`;
}

function advisory(
  label: string,
  records: Map<string, RecordStats>,
  productFiles: Set<string>,
  prefix: string,
): void {
  let linesFound = 0;
  let linesHit = 0;
  let functionsFound = 0;
  let functionsHit = 0;

  for (const [path, stats] of records) {
    if (!productFiles.has(path) || !path.startsWith(prefix)) continue;
    linesFound += stats.linesFound;
    linesHit += stats.linesHit;
    functionsFound += stats.functionsFound;
    functionsHit += stats.functionsHit;
  }

  console.log(
    `  ${label.padEnd(8)} lines ${percentage(linesHit, linesFound).padStart(6)}` +
      ` (${linesHit}/${linesFound})   functions ${percentage(functionsHit, functionsFound).padStart(
        6,
      )} (${functionsHit}/${functionsFound})`,
  );
}

function main(): void {
  let text: string;
  try {
    text = readFileSync(lcovPath, "utf8");
  } catch {
    console.error(`coverage manifest: cannot read ${lcovPath}`);
    console.error("run `bun run test:coverage` first");
    process.exit(1);
  }

  const records = parseLcov(text);
  const product = PRODUCT_ROOTS.flatMap(walk).sort();
  const productFiles = new Set(product);

  const missing = product.filter(
    (path) => !records.has(path) && !E2E_ONLY.has(path) && !TYPES_ONLY.has(path),
  );
  if (missing.length > 0) {
    console.error("coverage manifest: product files without an lcov SF record:");
    for (const path of missing) console.error(`  - ${path}`);
    console.error(
      `\n${missing.length} missing file(s). Add a test that loads the module, or document a real exemption (e2e-only, type-only).`,
    );
    process.exit(1);
  }

  console.log(`coverage manifest: ${product.length} product files present in lcov`);
  console.log(
    `entry-point exemption: ${[...E2E_ONLY].join(", ")} (spawned/built artifact; not instrumentable by bun test)`,
  );
  console.log(
    `type-only exemption: ${[...TYPES_ONLY].join(", ")} (erased at compile time; never loaded)`,
  );
  console.log("advisory percentages (no threshold is enforced):");
  advisory("product", records, productFiles, "");
  advisory("server", records, productFiles, "server/src/");
  advisory("client", records, productFiles, "clients/basic/src/");
}

main();
