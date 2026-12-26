import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";

/**
 * Navigator module-boundary gate (ticket 9dc6e), analogous to
 * server/test/architecture.test.ts. It enforces the structural rules that
 * the 0.9.12 splits (6f274 SessionService extraction, fd6e5 egress-ingress
 * split, c849c F22 ingress registry) made true:
 *
 * 1. `egress/*` (the :9444 data plane) never imports the control plane
 *    (`sessions.ts`, `session-service.ts`, `control-api.ts`) or the
 *    composition root (`main.ts`) or its own facade (`egress-ingress.ts`).
 * 2. `egress-ingress.ts` (the data-plane facade) stays off the control plane.
 * 3. `sessions.ts` (low-level browser operations) stays downward: no facade,
 *    edge, ingress or composition imports.
 * 4. `session-service.ts` (the stateful facade) does not depend on the HTTP
 *    edge (`control-api.ts`) or the composition root.
 * 5. `control-api.ts` (the HTTPS edge) depends on the SessionService facade,
 *    never on the data plane (`egress-ingress.ts`, `egress/*`) or `main.ts`.
 * 6. No setter-based dependency injection remains anywhere (the pre-6f274
 *    `setEgressIngress`/`setArtifactStore`/`setProfileStore` module setters).
 * 7. No module-level mutable registries: no top-level `new Map(...)` binding
 *    and no top-level `let`/`var` `new Set(...)` binding in any module
 *    (read-only top-level `const Set` lookup tables stay allowed; mutable
 *    state lives in the SessionService instance or the ingress classes).
 * 8. `main.ts` is the composition root: no module imports it, and it is the
 *    only module that constructs the root objects (SessionService,
 *    EgressIngress, ArtifactStore, ProfileStore).
 * 9. No manual pre-F22 ingress counters outside the canonical registry
 *    modules (`egress/conn-registry.ts`, `egress/session-pool.ts`): counts
 *    are derived by iterating canonical state, never hand-mutated.
 * 10. No import cycles among navigator modules.
 *
 * Imports are scanned with `Bun.Transpiler.scanImports` on both the raw
 * source and a copy with type-only imports revived, so `import type` and
 * `export ... from` edges are enforced exactly like runtime ones.
 */

const SRC = resolve(import.meta.dir);
const TRANSPILER = new Bun.Transpiler({ loader: "ts" });

interface Violation {
  rule: string;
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

interface ModuleEdge {
  file: string;
  specifier: string;
  target: string;
}

/** Every relative import edge between non-test navigator modules. */
function moduleEdges(): ModuleEdge[] {
  const edges: ModuleEdge[] = [];
  for (const file of listTypeScriptFiles(SRC)) {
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

const CONTROL_PLANE = new Set(["sessions", "session-service", "control-api", "main"]);

function isEgressModule(file: string): boolean {
  return file.startsWith("egress/");
}

function isDataPlane(file: string): boolean {
  return file === "egress-ingress" || isEgressModule(file);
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
  for (const file of listTypeScriptFiles(SRC)) {
    edges.set(normalize(relative(SRC, file)), new Set());
  }
  for (const edge of moduleEdges()) {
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

function mutationRegex(names: readonly string[]): RegExp {
  return new RegExp(`\\b(?:${names.join("|")})${MUTATION_TAIL}`, "u");
}

describe("architecture: navigator module boundaries", () => {
  test("egress/* never imports the control plane, the facade or the composition root", () => {
    const violations = importViolations("egress-upward-import", (edge) => {
      if (!isEgressModule(edge.file)) return true;
      return !CONTROL_PLANE.has(edge.target) && edge.target !== "egress-ingress";
    });
    expect(describeViolations(violations)).toEqual([]);
  });

  test("the egress-ingress facade stays off the control plane", () => {
    const violations = importViolations("ingress-facade-to-control-plane", (edge) => {
      if (edge.file !== "egress-ingress") return true;
      return !CONTROL_PLANE.has(edge.target);
    });
    expect(describeViolations(violations)).toEqual([]);
  });

  test("sessions.ts stays downward (no facade, edge, ingress or main imports)", () => {
    const violations = importViolations("sessions-upward-import", (edge) => {
      if (edge.file !== "sessions") return true;
      return (
        !CONTROL_PLANE.has(edge.target) &&
        edge.target !== "egress-ingress" &&
        !isEgressModule(edge.target)
      );
    });
    expect(describeViolations(violations)).toEqual([]);
  });

  test("session-service.ts does not depend on the edge or the composition root", () => {
    const violations = importViolations("facade-to-edge-import", (edge) => {
      if (edge.file !== "session-service") return true;
      return edge.target !== "control-api" && edge.target !== "main";
    });
    expect(describeViolations(violations)).toEqual([]);
  });

  test("control-api.ts depends on the facade, never on the data plane or main", () => {
    const violations = importViolations("edge-to-data-plane-import", (edge) => {
      if (edge.file !== "control-api") return true;
      return !isDataPlane(edge.target) && edge.target !== "main";
    });
    expect(describeViolations(violations)).toEqual([]);
  });

  test("no setter-based dependency injection remains", () => {
    // The pre-6f274 pattern: module-level `setEgressIngress` / `setArtifactStore`
    // / `setProfileStore` style setters that late-bound shared singletons.
    // Dependencies are constructor-injected (SessionServiceDeps) now.
    const SETTER_RE = /\bset(?:EgressIngress|ArtifactStore|ProfileStore|SessionService)\b/u;
    const offenders: string[] = [];
    for (const file of listTypeScriptFiles(SRC)) {
      const source = stripComments(readFileSync(file, "utf8"));
      if (SETTER_RE.test(source)) offenders.push(normalize(relative(SRC, file)));
    }
    expect(offenders).toEqual([]);
  });

  test("no module-level mutable registries (state lives in instances)", () => {
    // A top-level `new Map(...)` binding is always a mutable registry; a
    // top-level `let`/`var` `new Set(...)` binding is mutable state. Read-only
    // top-level `const Set` lookup tables (role tables etc.) stay allowed.
    const MAP_RE = /^(?:const|let|var)\s+[\w$]+\s*(?::[^=\n]+)?=\s*new Map\s*(?:<[^>\n]*>)?\s*\(/mu;
    const MUTABLE_SET_RE =
      /^(?:let|var)\s+[\w$]+\s*(?::[^=\n]+)?=\s*new Set\s*(?:<[^>\n]*>)?\s*\(/mu;
    const offenders: string[] = [];
    for (const file of listTypeScriptFiles(SRC)) {
      const source = stripComments(readFileSync(file, "utf8"));
      if (MAP_RE.test(source) || MUTABLE_SET_RE.test(source)) {
        offenders.push(normalize(relative(SRC, file)));
      }
    }
    expect(offenders).toEqual([]);
  });

  test("main.ts is the composition root: nothing imports it", () => {
    const violations = importViolations(
      "imports-composition-root",
      (edge) => edge.target !== "main",
    );
    expect(describeViolations(violations)).toEqual([]);
  });

  test("main.ts is the only module that constructs the root objects", () => {
    // SessionService, EgressIngress, ArtifactStore and ProfileStore are
    // constructed exactly once, in main.ts, and injected from there.
    const CONSTRUCT_RE = /new (?:SessionService|EgressIngress|ArtifactStore|ProfileStore)\s*\(/u;
    const offenders: string[] = [];
    for (const file of listTypeScriptFiles(SRC)) {
      const fileRelative = normalize(relative(SRC, file));
      if (fileRelative === "main") continue;
      const source = stripComments(readFileSync(file, "utf8"));
      if (CONSTRUCT_RE.test(source)) offenders.push(fileRelative);
    }
    expect(offenders).toEqual([]);
  });

  test("no manual pre-F22 ingress counters outside the canonical registries", () => {
    // preTlsCount/preAuthCount derive from the iterable book set in
    // egress/conn-registry.ts; the per-session pool counts derive in
    // egress/session-pool.ts. Every other module must only read them.
    const CANONICAL = new Set(["egress/conn-registry", "egress/session-pool"]);
    const COUNTER_RE = mutationRegex([
      "preTlsCount",
      "preAuthCount",
      "preTlsConns",
      "preAuthConns",
      "pendingCount",
      "availableCount",
      "readyCount",
      "activeCount",
      "activeMediaCount",
    ]);
    const offenders: string[] = [];
    for (const file of listTypeScriptFiles(SRC)) {
      const fileRelative = normalize(relative(SRC, file));
      if (!isDataPlane(fileRelative) || CANONICAL.has(fileRelative)) continue;
      const source = stripComments(readFileSync(file, "utf8"));
      if (COUNTER_RE.test(source)) offenders.push(fileRelative);
    }
    expect(offenders).toEqual([]);
  });

  test("navigator modules form no import cycles", () => {
    expect(findImportCycles().map((cycle) => cycle.join(" → "))).toEqual([]);
  });
});
