#!/usr/bin/env bun
/**
 * Coverage manifest gate (0.10.10 T9b ratchet).
 *
 * lcov records are only produced for modules the test run loaded, so the gate
 * asserts something stronger and more stable than a number: every product file
 * under `server/src/**`, `clients/basic/src/**`, `clients/execd/src/**`,
 * `navigator/src/**`, `packages/protocol/src/**`, `packages/validator/src/**`,
 * `packages/wire/src/**`, `packages/tunnel/src/**`, `packages/node-kit/src/**`
 * and `web/src/**` has an
 * `SF` record — and, since 0.10.10, at least one hit line (`LH > 0`): a file
 * that is imported but never executed is dead weight the manifest alone would
 * not catch. On top of the per-file floor, the PRODUCT-wide lines-hit
 * percentage must not drop below `MIN_PRODUCT_LINES_HIT_PCT` — a ratchet that
 * only ever moves UP (lower it never; raise it when the suite grows).
 * Files that exist but were never loaded (dead code, missing tests) fail the
 * gate by name.
 *
 * `clients/basic/src/index.ts`, `navigator/src/main.ts` and
 * `web/src/frontend.tsx` are the entry-point exemptions: they are executed
 * exclusively as spawned/built artifacts (compiled binary / compose service /
 * navigator entry point / the browser bundle mounted from `web/src/index.html`
 * by `bun run build:web`), which `bun test` cannot instrument.
 *
 * E2E_ONLY review (0.10.10 T9b, re-confirmed): all three entries are still
 * entry points with import-time side effects (process.exit paths, top-level
 * bootstrap, DOM mount) — importing them in a test would run the artifact, not
 * test it. `clients/basic/src/index.ts` additionally performs network
 * enrollment at startup since 0.10.10, which no unit test may trigger.
 * TYPES_ONLY entries are erased at compile time (`export type` only), so no
 * test can ever load them; `server/test/coverage-manifest.test.ts` side-effect
 * imports the declaration-only modules that CAN be loaded, keeping the
 * exemption list minimal. `*.d.ts` declaration files (e.g. the
 * `core/sql/*.sql.d.ts` shims for `.sql` text imports) are excluded from the
 * walk entirely: they are compile-time erased and never loaded at runtime, so
 * no lcov `SF` record can ever exist for them and no test can produce one.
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
  "packages/node-kit/src",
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

/**
 * The PRODUCT-wide lines-hit percentage floor (0.10.10 T9b ratchet). Set from
 * the measured suite result when the ratchet landed (92.7% at 0.10.10, floored
 * at 92 to absorb run-to-run variance); ONLY EVER RAISE it — lowering the
 * floor to make a regression pass is exactly what the gate exists to prevent.
 * Per-file `LH > 0` above is the hard floor; this percentage is the
 * fleet-level backstop.
 */
const MIN_PRODUCT_LINES_HIT_PCT = 92;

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
      !entry.name.endsWith(".d.ts") &&
      !entry.name.endsWith(".test.ts") &&
      !entry.name.endsWith(".test.tsx")
    ) {
      // TypeScript product files only: styles, fonts, images and HTML
      // (web/src) can never carry an lcov SF record. Declaration files
      // (*.d.ts) are compile-time erased and never loaded at runtime, so
      // they are excluded here rather than exempted per file.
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

  // 0.10.10 T9b: a loaded file with zero hit lines is dead weight — the SF
  // record alone would let it through.
  const neverExecuted = product.filter((path) => {
    const stats = records.get(path);
    return stats !== undefined && stats.linesFound > 0 && stats.linesHit === 0;
  });
  if (neverExecuted.length > 0) {
    console.error("coverage manifest: product files loaded but never executed (LH = 0):");
    for (const path of neverExecuted) console.error(`  - ${path}`);
    console.error(
      `\n${neverExecuted.length} file(s) with no hit lines. Add a test that executes the module, or document a real exemption.`,
    );
    process.exit(1);
  }

  // 0.10.10 T9b: the PRODUCT-wide lines-hit floor (ratchet — only ever up).
  let productFound = 0;
  let productHit = 0;
  for (const [path, stats] of records) {
    if (!productFiles.has(path)) continue;
    productFound += stats.linesFound;
    productHit += stats.linesHit;
  }
  const productPct = productFound === 0 ? 0 : (productHit / productFound) * 100;
  if (productPct < MIN_PRODUCT_LINES_HIT_PCT) {
    console.error(
      `coverage manifest: product lines-hit ${productPct.toFixed(1)}% is below the ratchet floor ` +
        `${MIN_PRODUCT_LINES_HIT_PCT}% (${productHit}/${productFound}). ` +
        "Add tests; do not lower the floor.",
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
  console.log(
    `product lines-hit floor: ${productPct.toFixed(1)}% (ratchet minimum ${MIN_PRODUCT_LINES_HIT_PCT}%)`,
  );
  console.log("advisory percentages (per-tree breakdown):");
  advisory("product", records, productFiles, "");
  advisory("server", records, productFiles, "server/src/");
  advisory("client", records, productFiles, "clients/basic/src/");
}

main();
