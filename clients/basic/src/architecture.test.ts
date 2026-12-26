import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";

/**
 * Exclave-client module-boundary gate (ticket 9dc6e), analogous to
 * server/test/architecture.test.ts. It enforces the structural rules that
 * the 0.9.12 splits (13c4b EgressManager split, 2d9ab TcpApi split, 7af39
 * F22 pool registry) made true, over the non-test modules of
 * `clients/basic/src/api` and `clients/basic/src/egress`:
 *
 * 1. The egress tree is deployed SELF-CONTAINED (the browser-e2e image copies
 *    only that directory, see e2e/browser/Dockerfile), so no egress module
 *    may import a relative specifier that escapes the tree (`../…`).
 *    Complements scripts/check-boundaries.test.ts with transpiler-based
 *    scanning that also sees type-only imports and re-exports.
 * 2. Inside the egress tree the facade sits on top: no module other than
 *    `manager.ts` imports `./manager`.
 * 3. Inside the api tree the facade sits on top: no `tcp-*` helper imports
 *    `./tcp` (the TcpApi facade).
 * 4. The api → egress edge is concentrated in `tcp-egress-lifecycle.ts`
 *    (the grant-secrecy owner); no other api module imports `../egress/*`.
 * 5. No manual pre-F22 pool counters outside the canonical registry
 *    (`egress/pool-registry.ts`): `availableCount`/`pendingCount` are derived
 *    by iterating canonical entries, never hand-mutated elsewhere.
 * 6. No import cycles among the api and egress modules.
 *
 * Imports are scanned with `Bun.Transpiler.scanImports` on both the raw
 * source and a copy with type-only imports revived, so `import type` and
 * `export ... from` edges are enforced exactly like runtime ones.
 */

const SRC = resolve(import.meta.dir);
const TRANSPILER = new Bun.Transpiler({ loader: "ts" });

/** The module trees this gate scans (relative to clients/basic/src). */
const SCOPED_TREES = ["api", "egress"] as const;

interface Violation {
  rule: string;
  file: string;
  specifier: string;
  target: string;
}

interface ModuleEdge {
  file: string;
  specifier: string;
  target: string;
}

function listTypeScriptFiles(dir: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...listTypeScriptFiles(path));
    } else if (entry.isFile() && entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts")) {
      files.push(path);
    }
  }
  return files;
}

function scopedFiles(): string[] {
  return SCOPED_TREES.flatMap((tree) => listTypeScriptFiles(join(SRC, tree)));
}

function normalize(relativePath: string): string {
  return relativePath
    .split(sep)
    .join("/")
    .replace(/\.(ts|tsx|mts|cts|js|mjs|cjs)$/u, "")
    .replace(/\/index$/u, "");
}

/**
 * `scanImports` erases type-only imports because the transpiler drops them.
 * Boundary rules apply to types too, so a copy of the source where
 * `import type` / `export type` and `{ type X }` specifiers are written as
 * runtime imports is scanned as well; the AST still ignores comments/strings.
 */
function reviveTypeImports(source: string): string {
  return source
    .replace(/\b(import|export)(\s+)type(?=\s*[{*]|\s+[A-Za-z_$][\w$]*\s+from\b)/gu, "$1$2")
    .replace(
      /\b(import|export)\s*(\{[^}]*\})\s*from/gu,
      (_match, keyword: string, names: string) =>
        `${keyword} ${names.replace(/\btype(?=\s+[A-Za-z_$])/gu, "")} from`,
    );
}

function importPaths(source: string): string[] {
  const paths = new Set<string>();
  for (const imported of TRANSPILER.scanImports(source)) paths.add(imported.path);
  for (const imported of TRANSPILER.scanImports(reviveTypeImports(source))) {
    paths.add(imported.path);
  }
  return [...paths];
}

/** Removes comments while preserving strings, so lexical bans ignore prose. */
function stripComments(source: string): string {
  let result = "";
  let index = 0;
  let state: "code" | "line-comment" | "block-comment" | "string" = "code";
  let quote = "";

  while (index < source.length) {
    const char = source[index] ?? "";
    const next = source[index + 1] ?? "";

    if (state === "line-comment") {
      if (char === "\n") {
        state = "code";
        result += char;
      }
      index += 1;
      continue;
    }
    if (state === "block-comment") {
      if (char === "*" && next === "/") {
        state = "code";
        index += 2;
        continue;
      }
      index += 1;
      continue;
    }
    if (state === "string") {
      result += char;
      if (char === "\\") {
        result += next;
        index += 2;
        continue;
      }
      if (char === quote) state = "code";
      index += 1;
      continue;
    }

    if (char === "/" && next === "/") {
      state = "line-comment";
      index += 2;
      continue;
    }
    if (char === "/" && next === "*") {
      state = "block-comment";
      index += 2;
      continue;
    }
    if (char === "'" || char === '"' || char === "`") {
      state = "string";
      quote = char;
    }
    result += char;
    index += 1;
  }

  return result;
}

/** Every relative import edge of the scoped non-test modules. */
function moduleEdges(): ModuleEdge[] {
  const edges: ModuleEdge[] = [];
  for (const file of scopedFiles()) {
    const fileRelative = normalize(relative(SRC, file));
    for (const specifier of importPaths(readFileSync(file, "utf8"))) {
      if (!specifier.startsWith(".")) continue;
      const target = normalize(relative(SRC, resolve(dirname(file), specifier)));
      edges.push({ file: fileRelative, specifier, target });
    }
  }
  return edges;
}

function importViolations(rule: string, accept: (edge: ModuleEdge) => boolean): Violation[] {
  return moduleEdges()
    .filter((edge) => !accept(edge))
    .map((edge) => ({ rule, ...edge }));
}

function describeViolations(violations: Violation[]): string[] {
  return violations.map(
    (violation) =>
      `${violation.file} imports ${violation.target} (${violation.specifier}): ${violation.rule}`,
  );
}

function inTree(file: string, tree: string): boolean {
  return file === tree || file.startsWith(`${tree}/`);
}

/** Rotation-invariant cycle key so duplicate cycles collapse. */
function cycleKey(cycle: string[]): string {
  const nodes = cycle.slice(0, -1);
  let best = nodes.join(" → ");
  for (let index = 1; index < nodes.length; index += 1) {
    const rotated = [...nodes.slice(index), ...nodes.slice(0, index)].join(" → ");
    if (rotated < best) best = rotated;
  }
  return best;
}

function findImportCycles(): string[][] {
  const edges = new Map<string, Set<string>>();
  for (const file of scopedFiles()) {
    edges.set(normalize(relative(SRC, file)), new Set());
  }
  for (const edge of moduleEdges()) {
    // Targets outside the scoped trees are leaves and cannot close a cycle.
    if (edges.has(edge.target)) edges.get(edge.file)?.add(edge.target);
  }

  const WHITE = 0;
  const GRAY = 1;
  const BLACK = 2;
  const color = new Map<string, number>([...edges.keys()].map((node) => [node, WHITE]));
  const stack: string[] = [];
  const cycles: string[][] = [];
  const seen = new Set<string>();

  const visit = (node: string): void => {
    color.set(node, GRAY);
    stack.push(node);
    for (const next of [...(edges.get(node) ?? [])].sort()) {
      const state = color.get(next) ?? WHITE;
      if (state === GRAY) {
        const cycle = [...stack.slice(stack.indexOf(next)), next];
        const key = cycleKey(cycle);
        if (!seen.has(key)) {
          seen.add(key);
          cycles.push(cycle);
        }
      } else if (state === WHITE) {
        visit(next);
      }
    }
    stack.pop();
    color.set(node, BLACK);
  };

  for (const node of edges.keys()) {
    if ((color.get(node) ?? WHITE) === WHITE) visit(node);
  }
  return cycles;
}

/** Mutation of a binding: `x =`, `x +=`, `x++`, ... but not `x ==`, `x =>`, `x >=`. */
const MUTATION_TAIL = String.raw`\s*(?:\+\+|--|\+=|-=|(?<![=!<>])=(?![=>]))`;

describe("architecture: exclave client module boundaries", () => {
  test("the egress tree is self-contained (no ../ imports)", () => {
    const violations = importViolations("egress-tree-escape", (edge) => {
      if (!inTree(edge.file, "egress")) return true;
      return !edge.specifier.startsWith("../");
    });
    expect(describeViolations(violations)).toEqual([]);
  });

  test("no egress module other than the facade imports manager.ts", () => {
    const violations = importViolations("egress-upward-import", (edge) => {
      if (!inTree(edge.file, "egress") || edge.file === "egress/manager") return true;
      return edge.target !== "egress/manager";
    });
    expect(describeViolations(violations)).toEqual([]);
  });

  test("no tcp-* helper imports the TcpApi facade (tcp.ts)", () => {
    const violations = importViolations("api-upward-import", (edge) => {
      if (!inTree(edge.file, "api") || edge.file === "api/tcp") return true;
      return edge.target !== "api/tcp";
    });
    expect(describeViolations(violations)).toEqual([]);
  });

  test("the api -> egress edge lives only in tcp-egress-lifecycle.ts", () => {
    // tcp-egress-lifecycle.ts owns the per-session EgressManager registry and
    // the egress grant (GRANT SECRECY); the edge must not spread to other
    // api modules.
    const violations = importViolations("api-to-egress-import", (edge) => {
      if (!inTree(edge.file, "api") || edge.file === "api/tcp-egress-lifecycle") return true;
      return !inTree(edge.target, "egress");
    });
    expect(describeViolations(violations)).toEqual([]);
  });

  test("no manual pre-F22 pool counters outside the canonical registry", () => {
    // availableCount/pendingCount derive from the iterable entries in
    // egress/pool-registry.ts (F22). Every other egress module must only
    // read them — a hand-mutated counter can drift from the real connections.
    const COUNTER_RE = new RegExp(`\\b(?:availableCount|pendingCount)${MUTATION_TAIL}`, "u");
    const offenders: string[] = [];
    for (const file of scopedFiles()) {
      const fileRelative = normalize(relative(SRC, file));
      if (!inTree(fileRelative, "egress") || fileRelative === "egress/pool-registry") continue;
      const source = stripComments(readFileSync(file, "utf8"));
      if (COUNTER_RE.test(source)) offenders.push(fileRelative);
    }
    expect(offenders).toEqual([]);
  });

  test("api and egress modules form no import cycles", () => {
    expect(findImportCycles().map((cycle) => cycle.join(" → "))).toEqual([]);
  });
});
