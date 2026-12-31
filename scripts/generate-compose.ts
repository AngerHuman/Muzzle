/**
 * Renders the checked-in compose files from their templates and the shared
 * `@muzzle/protocol/vocabulary` constants (F28 / SSOT-11).
 *
 * `docker-compose.yml` and `e2e/browser/compose.override.yml` carry no
 * hand-maintained numeric default that duplicates a vocabulary constant:
 * every port, memory/PID/SHM limit and profile quota/TTL default is a
 * `@@PLACEHOLDER@@` in the template under `deploy/`, substituted from the
 * constants here. Static hardening fields (cap_add/cap_drop, security_opt,
 * read_only, tmpfs mounts) stay literal in the template.
 *
 * Usage:
 *   bun scripts/generate-compose.ts          # regenerate the checked-in files
 *   bun scripts/generate-compose.ts --check  # render in memory, fail if stale
 *
 * `--check` runs as part of `bun run check:compose` (CI) and needs no Docker.
 */

import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import {
  BROWSER_PIDS_LIMIT,
  BROWSER_RUNTIME_HEADROOM_BYTES,
  BROWSER_SESSION_MEMORY_BYTES,
  BROWSER_SHM_SIZE_BYTES,
  DEFAULT_API_PORT,
  DEFAULT_BROWSER_MAX_SESSIONS,
  DEFAULT_EXCLAVE_TCP_PORT,
  DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT,
  DEFAULT_PROFILE_STORE_QUOTAS,
  E2E_API_PORT,
  E2E_EXCLAVE_TCP_PORT,
  formatDockerMemory,
  HUB_MEM_LIMIT_BYTES,
  HUB_PIDS_LIMIT,
  navigatorMemoryBytes,
} from "@muzzle/protocol/vocabulary";

const repoRoot = path.resolve(import.meta.dir, "..");

const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;

/** Template placeholder -> rendered value, every one derived from the vocabulary. */
export function substitutions(): Record<string, string> {
  const quotas = DEFAULT_PROFILE_STORE_QUOTAS;
  const nextCap = DEFAULT_BROWSER_MAX_SESSIONS + 1;
  return {
    "@@API_PORT@@": String(DEFAULT_API_PORT),
    "@@TCP_PORT@@": String(DEFAULT_EXCLAVE_TCP_PORT),
    "@@INGRESS_PORT@@": String(DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT),
    "@@E2E_API_PORT@@": String(E2E_API_PORT),
    "@@E2E_TCP_PORT@@": String(E2E_EXCLAVE_TCP_PORT),
    "@@HUB_MEM_LIMIT@@": formatDockerMemory(HUB_MEM_LIMIT_BYTES),
    "@@HUB_PIDS_LIMIT@@": String(HUB_PIDS_LIMIT),
    "@@NAV_MEM_LIMIT@@": formatDockerMemory(navigatorMemoryBytes(DEFAULT_BROWSER_MAX_SESSIONS)),
    "@@NAV_MEM_LIMIT_NEXT@@": formatDockerMemory(navigatorMemoryBytes(nextCap)),
    "@@DEFAULT_MAX_SESSIONS@@": String(DEFAULT_BROWSER_MAX_SESSIONS),
    "@@MAX_SESSIONS_NEXT@@": String(nextCap),
    "@@SESSION_MEMORY_GB@@": String(BROWSER_SESSION_MEMORY_BYTES / GIB),
    "@@HEADROOM_GB@@": String(BROWSER_RUNTIME_HEADROOM_BYTES / GIB),
    "@@NAV_SHM_SIZE@@": formatDockerMemory(BROWSER_SHM_SIZE_BYTES),
    "@@NAV_PIDS_LIMIT@@": String(BROWSER_PIDS_LIMIT),
    "@@PROFILE_QUOTA_BYTES@@": String(quotas.profileBytes),
    "@@PROFILE_QUOTA_MIB@@": String(quotas.profileBytes / MIB),
    "@@PROFILE_QUOTA_INODES@@": String(quotas.profileInodes),
    "@@STORE_QUOTA_BYTES@@": String(quotas.storeBytes),
    "@@STORE_QUOTA_GIB@@": String(quotas.storeBytes / GIB),
    "@@STORE_QUOTA_INODES@@": String(quotas.storeInodes),
    "@@STAGING_TTL_SECONDS@@": String(quotas.stagingTtlMs / 1000),
  };
}

/** Substitutes every placeholder; throws when a template leaves one behind. */
export function renderTemplate(template: string, subs: Record<string, string>): string {
  let out = template;
  for (const [placeholder, value] of Object.entries(subs)) {
    out = out.split(placeholder).join(value);
  }
  const leftover = /@@[A-Z0-9_]+@@/.exec(out);
  if (leftover) {
    throw new Error(`unsubstituted placeholder ${leftover[0]} — add it to substitutions()`);
  }
  return out;
}

/** Template -> checked-in output pairs, relative to the repo root. */
export const TARGETS = [
  { template: "deploy/docker-compose.template.yml", output: "docker-compose.yml" },
  { template: "deploy/compose.override.template.yml", output: "e2e/browser/compose.override.yml" },
] as const;

/** Renders every target in memory from its template on disk. */
export function renderTargets(): Array<{ output: string; rendered: string }> {
  const subs = substitutions();
  return TARGETS.map(({ template, output }) => ({
    output,
    rendered: renderTemplate(readFileSync(path.join(repoRoot, template), "utf8"), subs),
  }));
}

/**
 * Returns a human-readable staleness report when the on-disk file differs
 * from the rendered content, or null when they match.
 */
export function staleReport(output: string, rendered: string, onDisk: string): string | null {
  if (rendered === onDisk) return null;
  const expected = rendered.split("\n");
  const actual = onDisk.split("\n");
  const lines = [`${output} is stale — regenerate with: bun scripts/generate-compose.ts`];
  let shown = 0;
  for (let i = 0; i < Math.max(expected.length, actual.length) && shown < 10; i++) {
    if (expected[i] !== actual[i]) {
      lines.push(`  line ${i + 1}:`);
      lines.push(`    rendered: ${expected[i] ?? "<missing>"}`);
      lines.push(`    on disk:  ${actual[i] ?? "<missing>"}`);
      shown++;
    }
  }
  return lines.join("\n");
}

async function main(): Promise<void> {
  const check = process.argv.includes("--check");
  let stale = 0;
  for (const { output, rendered } of renderTargets()) {
    const file = path.join(repoRoot, output);
    if (check) {
      const report = staleReport(output, rendered, readFileSync(file, "utf8"));
      if (report) {
        stale++;
        console.error(report);
      } else {
        console.log(`ok: ${output} matches its template`);
      }
    } else {
      writeFileSync(file, rendered);
      console.log(`wrote ${output}`);
    }
  }
  if (stale > 0) process.exit(1);
}

if (import.meta.main) {
  main();
}
