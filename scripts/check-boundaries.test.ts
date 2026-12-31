import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";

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
    // to a file the image does not contain. Test files are excluded: they
    // are not copied into the image (clients/basic/src/architecture.test.ts
    // scans non-test files only, same rule).
    const offenders = listFiles("clients/basic/src/egress/**/*.ts")
      .filter((file) => !file.endsWith(".test.ts"))
      .filter((file) => specifiersOf(file).some((spec) => spec.startsWith("../")));
    expect(offenders).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Mechanical invariant gates, repo-wide (0.10.10 T9b). Each ban has an explicit
// allowlist whose entries carry the documented reason; a new violation fails
// the gate by path.
// ---------------------------------------------------------------------------

/** Repo-relative posix path of an absolute file under REPO_ROOT. */
function repoPath(file: string): string {
  return file
    .slice(REPO_ROOT.length + 1)
    .split("\\")
    .join("/");
}

/**
 * Private-key material must never be committed. The allowlist is exactly the
 * reviewed set of PUBLIC test vectors (generated for tests, known to anyone
 * with repo access); any new file carrying key material fails the gate and
 * forces a deliberate allowlist decision.
 */
const PRIVATE_KEY_VECTOR_FILES: Record<string, string> = {
  "clients/basic/src/config.test.ts": "public test vector (config parsing fixture)",
  "packages/protocol/src/csr.test.ts": "public test vector (CSR round-trip fixture)",
  "packages/protocol/src/x509.test.ts": "public test vector (x509 fixture)",
  "e2e/execd-golden.test.ts": "public test vector (execd grant-envelope golden vector)",
  "server/test/tls-cert.test.ts": "public test vector (TLS fixture)",
  "server/test/x509.test.ts": "public test vector (x509 fixture)",
  "server/test/fixtures/rsa-selfsigned.key": "public test vector (RSA fixture key)",
};

describe("boundaries: no private key material in the repository", () => {
  test("no BEGIN PRIVATE KEY outside the reviewed public test vectors", () => {
    const patterns = [
      "**/*.ts",
      "**/*.tsx",
      "**/*.js",
      "**/*.json",
      "**/*.md",
      "**/*.pem",
      "**/*.key",
      "**/*.sh",
      "**/*.yml",
      "**/*.yaml",
      "**/*.txt",
    ];
    const skipped = /^(node_modules|\.git|docs\/archive|coverage|dist)\//;
    const offenders: string[] = [];
    for (const pattern of patterns) {
      for (const file of listFiles(pattern)) {
        const rel = repoPath(file);
        if (skipped.test(rel)) continue;
        if (rel in PRIVATE_KEY_VECTOR_FILES) continue;
        let text: string;
        try {
          text = readFileSync(file, "utf8");
        } catch {
          continue; // binary asset matched by an extension glob
        }
        if (/-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/u.test(text)) offenders.push(rel);
      }
    }
    expect([...new Set(offenders)].sort()).toEqual([]);
  });
});

describe("boundaries: no ...process.env spread into a spawned subprocess", () => {
  test("no Bun.spawn/Bun.spawnSync options hand the subprocess the whole parent env", () => {
    // The rule is spawn-scoped (0.10.10 T9b): a compromised or malicious build
    // script must not read Hub credentials straight from its environment, so a
    // spawn gets an explicit allowlist instead of `...process.env`. Spreading
    // process.env into a plain data record (e.g. a path resolver's env) is not
    // a subprocess env and is out of scope. Harnesses (scripts/, e2e/) are
    // tooling, not production code.
    const roots = [
      "server/src/**/*.ts",
      "clients/basic/src/**/*.ts",
      "clients/execd/src/**/*.ts",
      "navigator/src/**/*.ts",
      "packages/*/src/**/*.ts",
      "web/src/**/*.{ts,tsx}",
    ];
    const offenders: string[] = [];
    for (const pattern of roots) {
      for (const file of listFiles(pattern)) {
        if (file.endsWith(".test.ts") || file.endsWith(".test.tsx")) continue;
        const rel = repoPath(file);
        const text = stripComments(readFileSync(file, "utf8"));
        for (const name of ["Bun.spawn", "Bun.spawnSync"]) {
          for (const call of findCalls(text, name)) {
            if (/\.\.\.\s*process\.env\b/u.test(call.args)) {
              offenders.push(`${rel} ${name} spreads process.env into the child env`);
            }
          }
        }
      }
    }
    expect([...new Set(offenders)].sort()).toEqual([]);
  });
});

/**
 * The argument text of the call whose open paren sits at `openIndex`:
 * depth- and quote-aware, so nested calls and parens inside strings do not
 * confuse the scan.
 */
function callArguments(source: string, openIndex: number): string {
  let depth = 0;
  let quote = "";
  let index = openIndex;
  while (index < source.length) {
    const char = source[index] ?? "";
    if (quote !== "") {
      if (char === "\\") {
        index += 2;
        continue;
      }
      if (char === quote) quote = "";
      index += 1;
      continue;
    }
    if (char === "'" || char === '"' || char === "`") {
      quote = char;
      index += 1;
      continue;
    }
    if (char === "(") depth += 1;
    else if (char === ")") {
      depth -= 1;
      if (depth === 0) return source.slice(openIndex + 1, index);
    }
    index += 1;
  }
  return source.slice(openIndex + 1);
}

/** Every `name(` call site in `source` as {index, args}. */
function findCalls(source: string, name: string): Array<{ index: number; args: string }> {
  const calls: Array<{ index: number; args: string }> = [];
  const re = new RegExp(`\\b${name}\\s*\\(`, "gu");
  for (const match of source.matchAll(re)) {
    const index = match.index ?? 0;
    calls.push({ index, args: callArguments(source, index + match[0].length - 1) });
  }
  return calls;
}

/** Strips line and block comments while preserving strings (lexical scans). */
function stripComments(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//gu, "").replace(/\/\/[^\n]*/gu, "");
}

describe("boundaries: no sync file creation without an explicit mode", () => {
  test("production writes are umask-independent (explicit mode on every creation)", () => {
    // Safe-write homes carry explicit modes already; the gate fails any NEW
    // creation-flag write that relies on the process umask. Harnesses
    // (scripts/, e2e/) are out of scope.
    const roots = [
      "server/src/**/*.ts",
      "clients/basic/src/**/*.ts",
      "clients/execd/src/**/*.ts",
      "navigator/src/**/*.ts",
      "packages/*/src/**/*.ts",
      "web/src/**/*.{ts,tsx}",
    ];
    const offenders: string[] = [];
    for (const pattern of roots) {
      for (const file of listFiles(pattern)) {
        if (file.endsWith(".test.ts") || file.endsWith(".test.tsx")) continue;
        const rel = repoPath(file);
        const text = stripComments(readFileSync(file, "utf8"));
        for (const call of findCalls(text, "writeFileSync")) {
          if (!/\bmode\b/u.test(call.args)) {
            offenders.push(`${rel} writeFileSync without an explicit mode`);
          }
        }
        for (const call of findCalls(text, "openSync")) {
          const creation = /["'](?:w|wx|w\+|a|ax|a\+)["']/u.test(call.args);
          const hasMode =
            /\bmode\b/u.test(call.args) ||
            /0o[0-7]+/u.test(call.args) ||
            /\bO_[A-Z_]+/u.test(call.args);
          if (creation && !hasMode) {
            offenders.push(`${rel} openSync creation flag without an explicit mode`);
          }
        }
      }
    }
    expect([...new Set(offenders)].sort()).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Docker packaging parity (0.10.13 T40/T45 follow-ups). Every image stage that runs
// `bun install --frozen-lockfile` must carry ALL workspace manifests (Bun
// resolves the whole workspace graph from bun.lock — a missing manifest fails
// the install), every workspace a copied source tree imports at runtime
// must have its sources copied into the SAME stage (workspace exports point at
// ./src, so a missing source tree surfaces as a runtime "Cannot find module"),
// and the runtime stage must carry the operator entrypoints exec'd into the
// container (REQUIRED_FINAL_STAGE_COPIES) together with the sources their
// relative imports reach. Adding a workspace package or entrypoint without
// these COPY lines breaks the Docker builds; this gate fails by
// Dockerfile / stage / package instead.
// ---------------------------------------------------------------------------

const DOCKERFILES = [
  "server/Dockerfile",
  "navigator/Dockerfile",
  "e2e/browser/Dockerfile",
] as const;

/**
 * Host sources the FINAL (runtime) stage of an image must copy, beyond what
 * the import scan proves: operator entrypoints exec'd into the running
 * container. 0.10.13 T45: `docker exec -it muzzle bun run pair` needs
 * scripts/pair.ts in the server image (the root package.json `pair` script
 * runs `bun scripts/pair.ts` from /app).
 */
const REQUIRED_FINAL_STAGE_COPIES: Record<string, string[]> = {
  "server/Dockerfile": ["scripts/pair.ts"],
};

/**
 * Workspace filters the FINAL stage's `bun install` must include so the
 * operator entrypoints above actually RESOLVE their workspace imports inside
 * the image: bun links workspace dependencies per-workspace, so a script at
 * /app/scripts resolves @muzzle/* only through the scripts workspace's own
 * node_modules links. 0.10.13 T45: pair.ts imports
 * @muzzle/protocol/vocabulary — without `--filter @muzzle/scripts` the
 * container fails with "Cannot find module" at exec time.
 */
const REQUIRED_FINAL_STAGE_INSTALL_FILTERS: Record<string, string[]> = {
  "server/Dockerfile": ["@muzzle/scripts"],
};

/** Workspace package name -> repo-relative directory (from the root manifest). */
function workspaceDirs(): Map<string, string> {
  const root = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")) as {
    workspaces?: string[];
  };
  const dirs = new Map<string, string>();
  for (const dir of root.workspaces ?? []) {
    const manifest = JSON.parse(readFileSync(join(REPO_ROOT, dir, "package.json"), "utf8")) as {
      name?: string;
    };
    if (manifest.name !== undefined) dirs.set(manifest.name, dir);
  }
  return dirs;
}

interface DockerStage {
  name: string;
  copySources: string[];
  installs: boolean;
  installLines: string[];
}

/** The build stages of one Dockerfile with their host-side COPY sources. */
function dockerStages(dockerfile: string): DockerStage[] {
  // Join line continuations so multi-line RUN/COPY instructions parse as one.
  const text = readFileSync(join(REPO_ROOT, dockerfile), "utf8").replace(/\\\r?\n/g, " ");
  const stages: DockerStage[] = [];
  let current: DockerStage | undefined;
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    const from = /^FROM\s+(\S+)(?:\s+[Aa][Ss]\s+(\S+))?/.exec(line);
    if (from !== null) {
      current = {
        name: from[2] ?? from[1] ?? "?",
        copySources: [],
        installs: false,
        installLines: [],
      };
      stages.push(current);
      continue;
    }
    if (current === undefined) continue;
    if (/^RUN\s+.*\bbun install\b/.test(line)) {
      current.installs = true;
      current.installLines.push(line);
    }
    const copy = /^COPY\s+(.+)$/.exec(line);
    if (copy === null) continue;
    const tokens = (copy[1] ?? "").split(/\s+/);
    if ((tokens[0] ?? "").startsWith("--from=")) continue; // stage-internal, not host
    // The last token is the destination; the rest are host sources.
    current.copySources.push(...tokens.slice(0, -1));
  }
  return stages;
}

/** Runtime TypeScript files under one copied host path (node_modules excluded). */
function copiedSourceFiles(source: string): string[] {
  const abs = join(REPO_ROOT, source);
  if (!existsSync(abs)) return [];
  if (statSync(abs).isFile()) {
    return /\.(ts|tsx)$/.test(abs) ? [abs] : [];
  }
  return [...new Bun.Glob("**/*.{ts,tsx}").scanSync(abs)]
    .filter((file) => !file.split("/").includes("node_modules"))
    .map((file) => join(abs, file));
}

describe("boundaries: Docker images carry the whole workspace graph", () => {
  test("every install stage copies every workspace manifest", () => {
    const workspaces = workspaceDirs();
    for (const dockerfile of DOCKERFILES) {
      for (const stage of dockerStages(dockerfile)) {
        if (!stage.installs) continue;
        for (const [name, dir] of workspaces) {
          const copied = stage.copySources.some(
            (src) => src === dir || src === `${dir}/package.json`,
          );
          expect(
            copied,
            `${dockerfile} stage "${stage.name}" runs bun install without the ${name} manifest (${dir}/package.json)`,
          ).toBe(true);
        }
      }
    }
  });

  test("every workspace a copied tree imports has its sources in the same stage", () => {
    const workspaces = workspaceDirs();
    for (const dockerfile of DOCKERFILES) {
      for (const stage of dockerStages(dockerfile)) {
        const imported = new Set<string>();
        for (const source of stage.copySources) {
          for (const file of copiedSourceFiles(source)) {
            // Tests never execute inside the images; only runtime imports can
            // break them, so test/e2e files are out of scope here.
            if (/\.(test|e2e)\.(ts|tsx)$/.test(file)) continue;
            for (const spec of importSpecifiers(stripComments(readFileSync(file, "utf8")))) {
              if (!spec.startsWith("@muzzle/")) continue;
              imported.add(spec.split("/").slice(0, 2).join("/"));
            }
          }
        }
        for (const name of imported) {
          const dir = workspaces.get(name);
          if (dir === undefined) continue;
          const copied = stage.copySources.some(
            (src) => src === dir || src.startsWith(`${dir}/src`),
          );
          expect(
            copied,
            `${dockerfile} stage "${stage.name}" copies sources importing ${name} but not ${dir}/src`,
          ).toBe(true);
        }
      }
    }
  });

  test("the runtime stage copies the operator entrypoints and their relative imports", () => {
    for (const [dockerfile, required] of Object.entries(REQUIRED_FINAL_STAGE_COPIES)) {
      const stages = dockerStages(dockerfile);
      const final = stages[stages.length - 1];
      expect(final, `${dockerfile} has no build stages`).toBeDefined();
      if (final === undefined) continue;
      for (const source of required) {
        expect(
          final.copySources.includes(source),
          `${dockerfile} runtime stage misses the operator entrypoint ${source}`,
        ).toBe(true);
        // A required script's RELATIVE imports must resolve into sources the
        // same stage copies (pair.ts reaches ../server/src/features/auth/pairing).
        if (!/\.(ts|tsx)$/.test(source)) continue;
        const text = stripComments(readFileSync(join(REPO_ROOT, source), "utf8"));
        for (const spec of importSpecifiers(text)) {
          if (!spec.startsWith(".")) continue;
          const resolved = join(REPO_ROOT, dirname(source), spec);
          const candidates = [
            resolved,
            `${resolved}.ts`,
            `${resolved}.tsx`,
            join(resolved, "index.ts"),
          ];
          const covered = final.copySources.some((src) => {
            const abs = join(REPO_ROOT, src);
            return candidates.some((c) => c === abs || c.startsWith(`${abs}/`));
          });
          expect(
            covered,
            `${dockerfile} runtime stage copies ${source} but not its relative import ${spec}`,
          ).toBe(true);
        }
      }
    }
  });

  test("the runtime stage install links the workspaces its entrypoints import", () => {
    for (const [dockerfile, filters] of Object.entries(REQUIRED_FINAL_STAGE_INSTALL_FILTERS)) {
      const stages = dockerStages(dockerfile);
      const final = stages[stages.length - 1];
      expect(final, `${dockerfile} has no build stages`).toBeDefined();
      if (final === undefined) continue;
      const install = final.installLines.join(" ");
      expect(install.length > 0, `${dockerfile} runtime stage runs no bun install`).toBe(true);
      for (const filter of filters) {
        expect(
          install.includes(`--filter ${filter}`),
          `${dockerfile} runtime install misses --filter ${filter}; its operator entrypoints would fail with "Cannot find module" at exec time`,
        ).toBe(true);
      }
    }
  });
});
