import { describe, expect, test } from "bun:test";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";

const SRC = resolve(import.meta.dir, "../src");
const TRANSPILER = new Bun.Transpiler({ loader: "ts" });

type ViolationCode =
  | "core-to-feature"
  | "core-to-composition"
  | "feature-to-composition"
  | "deep-feature-import"
  | "source-owner-import"
  | "layer-violation";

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

type Layer = "routes" | "service" | "repository";

/** Layer 3 → 2 → 1: a layer may import only the layer directly below it. */
const ALLOWED_LAYER_IMPORTS: Record<Layer, ReadonlySet<Layer>> = {
  routes: new Set<Layer>(["service"]),
  service: new Set<Layer>(["repository"]),
  repository: new Set<Layer>(),
};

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

function layerOf(relativePath: string): Layer | undefined {
  const name = relativePath.split("/").pop();
  if (name === "routes" || name === "service" || name === "repository") return name;
  return undefined;
}

/**
 * `scanImports` erases type-only imports because the transpiler drops them.
 * Deep imports are forbidden for types too, so a copy of the source where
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
 * 4. Inside a feature layers go one way: `routes.ts` → `service.ts` →
 *    `repository.ts`. `index.ts` is a barrel and is exempt; other files
 *    (`validation.ts`, `types.ts`, `ops.ts`, `build.ts`, transports) are exempt
 *    from the layer rule but still participate in cycle detection.
 * 5. `features/sources` — the feature that owns password-provider drivers — is
 *    imported by no other feature, not even through its barrel and not even for
 *    types. Everything a consumer needs is declared in
 *    `core/providers/port.ts` and injected from the composition root. This is
 *    what makes a second provider a change to `features/sources` alone: without
 *    the rule the dependency comes back silently, because a single one-way edge
 *    from `external` to `sources` forms no cycle and no deep import.
 */
function scanViolations(): Violation[] {
  const violations: Violation[] = [];

  for (const file of listTypeScriptFiles(SRC)) {
    const fileRelative = normalize(relative(SRC, file));
    const owner = classify(fileRelative);
    const ownerLayer = layerOf(fileRelative);
    const source = readFileSync(file, "utf8");

    for (const specifier of importPaths(source)) {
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
          if (targetKind.feature === "sources") {
            violations.push({ code: "source-owner-import", file: fileRelative, specifier, target });
          }
        }
        if (ownerLayer && targetKind.kind === "feature" && targetKind.feature === owner.feature) {
          const targetLayer = layerOf(target);
          if (
            targetLayer &&
            targetLayer !== ownerLayer &&
            !ALLOWED_LAYER_IMPORTS[ownerLayer].has(targetLayer)
          ) {
            violations.push({ code: "layer-violation", file: fileRelative, specifier, target });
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

function describeViolations(violations: Violation[]): string[] {
  return violations.map(
    (violation) =>
      `${violation.file} imports ${violation.target} (${violation.specifier}): ${violation.code}`,
  );
}

interface FeatureGraph {
  nodes: string[];
  edges: Map<string, Set<string>>;
}

function featureGraph(): FeatureGraph {
  const edges = new Map<string, Set<string>>();
  const featuresDir = join(SRC, "features");
  const nodes = readdirSync(featuresDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();

  for (const node of nodes) edges.set(node, new Set());

  for (const file of listTypeScriptFiles(featuresDir)) {
    const fileRelative = normalize(relative(SRC, file));
    const owner = classify(fileRelative);
    if (owner.kind !== "feature") continue;

    for (const specifier of importPaths(readFileSync(file, "utf8"))) {
      if (!specifier.startsWith(".")) continue;

      const target = normalize(relative(SRC, resolve(dirname(file), specifier)));
      const targetKind = classify(target);
      if (targetKind.kind !== "feature") continue;
      if (targetKind.feature === owner.feature) continue;

      edges.get(owner.feature)?.add(targetKind.feature);
    }
  }

  return { nodes, edges };
}

/** Rotates a cycle to its lexicographically smallest form so duplicates collapse. */
function cycleKey(cycle: string[]): string {
  const nodes = cycle.slice(0, -1);
  let best = nodes.join(" → ");

  for (let index = 1; index < nodes.length; index += 1) {
    const rotated = [...nodes.slice(index), ...nodes.slice(0, index)].join(" → ");
    if (rotated < best) best = rotated;
  }

  return best;
}

function findFeatureCycles(): string[][] {
  const { nodes, edges } = featureGraph();
  const WHITE = 0;
  const GRAY = 1;
  const BLACK = 2;
  const color = new Map<string, number>(nodes.map((node) => [node, WHITE]));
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

  for (const node of nodes) {
    if ((color.get(node) ?? WHITE) === WHITE) visit(node);
  }

  return cycles;
}

/** Removes comments while preserving strings, so a lexical SQL ban ignores prose. */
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

const SQL_CALL_RE = /\bdb\.(?:query|exec)\s*\(|\.prepare\s*\(/u;
const ROUTE_TX_RE = /\.transaction\s*\(/u;

function sqlOutsideRepositories(): string[] {
  const featuresDir = join(SRC, "features");
  return listTypeScriptFiles(featuresDir)
    .filter((file) => basename(file) !== "repository.ts" && !file.endsWith(".test.ts"))
    .filter((file) => {
      const text = stripComments(readFileSync(file, "utf8"));
      if (SQL_CALL_RE.test(text)) return true;
      return basename(file) === "routes.ts" && ROUTE_TX_RE.test(text);
    })
    .map((file) => normalize(relative(SRC, file)))
    .sort();
}

describe("architecture: feature-sliced boundaries", () => {
  test("features import other features only through their index.ts", () => {
    expect(describeViolations(violationsOf("deep-feature-import"))).toEqual([]);
  });

  test("core does not import features or composition", () => {
    expect(
      describeViolations([
        ...violationsOf("core-to-feature"),
        ...violationsOf("core-to-composition"),
      ]),
    ).toEqual([]);
  });

  test("features do not import the composition root", () => {
    expect(describeViolations(violationsOf("feature-to-composition"))).toEqual([]);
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

  test("inside a feature, routes → service → repository only", () => {
    expect(describeViolations(violationsOf("layer-violation"))).toEqual([]);
  });

  // The provider-owning feature must reach consumers through core's port, never
  // through its own barrel. A single one-way import is neither a deep import nor
  // a cycle, so nothing else here would notice it coming back.
  test("no feature other than sources imports the provider-owning feature", () => {
    expect(describeViolations(violationsOf("source-owner-import"))).toEqual([]);
  });

  test("SQL lives only in features/*/repository.ts", () => {
    expect(sqlOutsideRepositories()).toEqual([]);
  });

  test("features do not form import cycles", () => {
    expect(findFeatureCycles().map((cycle) => cycle.join(" → "))).toEqual([]);
  });
});

describe("architecture: server/web contract constants", () => {
  // The source-config field types used to live in both workspaces and were
  // scraped here for parity; since they live in @muzzle/protocol and the web
  // imports them, the compiler is the parity guard.

  // web is a separate workspace and cannot import server internals, so the
  // pairing code length lives in both places; this test keeps them in sync.
  test("web login code length matches the server pairing code length", () => {
    const serverSource = readFileSync(join(SRC, "features/auth/pairing.ts"), "utf8");
    const webSource = readFileSync(
      resolve(import.meta.dir, "../../web/src/pages/LoginPage.tsx"),
      "utf8",
    );
    const serverDigits = /PAIRING_CODE_DIGITS\s*=\s*(\d+)/u.exec(serverSource)?.[1];
    const webDigits = /CODE_DIGITS\s*=\s*(\d+)/u.exec(webSource)?.[1];
    expect(serverDigits).toBeDefined();
    expect(webDigits).toBe(serverDigits);
  });
});

describe("architecture: neutral ops core", () => {
  // The audit-policy contract in core/ops.ts and the generic hub code must
  // stay feature-neutral: no feature method names may leak into them. All
  // update-specific behavior lives in features/exclaves/update-ops.ts.
  // core/db.ts is the one deliberate exception: the one-time purge migration
  // of legacy per-chunk rows must name the method it deletes.
  test("core/ops.ts and the generic hub files name no update.* methods", () => {
    const files = [
      "core/ops.ts",
      ...listTypeScriptFiles(join(SRC, "features/hub"))
        .map((file) => relative(SRC, file))
        .filter((file) => !file.endsWith(".test.ts")),
    ];
    const offenders: string[] = [];
    for (const file of files) {
      const source = readFileSync(join(SRC, file), "utf8");
      if (/update\.(check|fetch)/u.test(source)) offenders.push(file);
    }
    expect(offenders).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Mechanical invariant gates (0.10.10 T9b)
//
// Lexical tripwires over server/src production code: each ban has an explicit
// allowlist whose entries carry the documented reason (AGENTS.md "documented
// exceptions"). A new violation fails the gate by file:line; an allowlist
// entry is a reviewed exception, not a blind spot.
// ---------------------------------------------------------------------------

/** Production (non-test) TypeScript files under `dir`, relative to SRC (extension kept). */
function productionFiles(dir: string): string[] {
  return listTypeScriptFiles(dir)
    .filter((file) => !file.endsWith(".test.ts"))
    .map((file) => relative(SRC, file).split(sep).join("/"))
    .sort();
}

/** Line number (1-based) of `index` within `source`. */
function lineOf(source: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < source.length; i += 1) {
    if (source[i] === "\n") line += 1;
  }
  return line;
}

/** `file:line` entries for every file matching `re` (comments stripped). */
function patternViolations(files: string[], re: RegExp): string[] {
  const global = new RegExp(re.source, re.flags.includes("g") ? re.flags : `${re.flags}g`);
  const violations: string[] = [];
  for (const file of files) {
    const text = stripComments(readFileSync(join(SRC, file), "utf8"));
    for (const match of text.matchAll(global)) {
      violations.push(`${file}:${lineOf(text, match.index ?? 0)}`);
    }
  }
  return violations.sort();
}

const RAW_RESPONSE_EXCEPTIONS: Record<string, string> = {
  "features/browser/routes.ts":
    "streaming reverse-proxy pass-through: upstream body/headers are forwarded verbatim",
  "features/browser/navigator-client.ts":
    "streaming reverse-proxy pass-through: upstream body/headers are forwarded verbatim",
  "features/static/routes.ts": "static file and HEAD answers",
};

const HANDWRITTEN_VALIDATION_EXCEPTIONS: Record<string, string> = {
  "features/sessions/routes.ts":
    "@OmitWhen predicate inside the @muzzle/validator DSL, not a handwritten check",
};

describe("architecture: mechanical invariant gates (0.10.10 T9b)", () => {
  const all = productionFiles(SRC);

  test("no raw new Response outside the HTTP helper home and documented exceptions", () => {
    // core/http is the reviewed helper home (json/errorJson/empty/attachment/
    // finalizeResponse); feature code must go through those helpers.
    const files = all.filter(
      (file) => !file.startsWith("core/http/") && !(file in RAW_RESPONSE_EXCEPTIONS),
    );
    expect(patternViolations(files, /\bnew Response\s*\(/u)).toEqual([]);
  });

  test("no SQL json_extract over secret value columns", () => {
    // Extracting presence metadata (presence_json/fields) is fine; pulling the
    // secret VALUE itself through SQL would bypass the decryption path.
    expect(
      patternViolations(
        all,
        /json_extract\(\s*[\w.]+\s*\.\s*(?:data|value|plaintext|ciphertext)\b/u,
      ),
    ).toEqual([]);
  });

  test("no handwritten input validation in feature routes outside documented exceptions", () => {
    const routes = all.filter(
      (file) =>
        /^features\/[^/]+\/routes\.ts$/u.test(file) && !(file in HANDWRITTEN_VALIDATION_EXCEPTIONS),
    );
    const patterns = [
      /\btypeof\s+[\w.[\]]+\s*[!=]==?/u,
      /\bNumber\.is(?:Integer|Finite|NaN|SafeInteger)\s*\(/u,
      /\.test\s*\(/u,
    ];
    const violations = patterns.flatMap((re) => patternViolations(routes, re));
    expect(violations.sort()).toEqual([]);
  });

  test("feature validation modules go through @muzzle/validator", () => {
    const featuresDir = join(SRC, "features");
    const offenders: string[] = [];
    for (const entry of readdirSync(featuresDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const validation = join(featuresDir, entry.name, "validation.ts");
      if (!existsSync(validation)) continue;
      if (!readFileSync(validation, "utf8").includes("@muzzle/validator")) {
        offenders.push(`features/${entry.name}/validation.ts`);
      }
    }
    expect(offenders.sort()).toEqual([]);
  });
});
