/**
 * F28 compose validity smoke (Docker Compose v2; no image builds, no
 * container starts — `docker compose config` only).
 *
 * The numeric contract (ports, memory/PID/SHM limits, profile quotas/TTL) is
 * deliberately NOT asserted here: those values are rendered from
 * `@muzzle/protocol/vocabulary` by `scripts/generate-compose.ts`, and
 * `bun scripts/generate-compose.ts --check` — the first half of
 * `bun run check:compose` — fails when a checked-in compose file drifts from
 * its template. This smoke only verifies that the generated files still
 * render as valid compose configs with the expected service/profile shape:
 *
 *   0. root compose WITHOUT --profile browser: navigator absent, muzzle present
 *      (the browser feature stays disabled on a plain `docker compose up`)
 *   1. root compose with --profile browser: muzzle + navigator present
 *   2. root + e2e/browser/compose.override.yml with --profile browser:
 *      exclave + target services present
 *
 * Every render passes `--env-file /dev/null` and strips ambient MUZZLE_ /
 * BROWSER_E2E_ / CAMOUCAT_ variables, so a developer's shell or local .env
 * cannot leak into the check. Skips with exit 0 when Docker is unavailable.
 */

import { execFileSync } from "node:child_process";
import path from "node:path";
import {
  E2E_API_PORT,
  E2E_EXCLAVE_TCP_PORT,
  E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT,
} from "@muzzle/protocol/vocabulary";

const repoRoot = path.resolve(import.meta.dir, "..");

interface ComposeConfig {
  services: Record<string, unknown>;
}

class CheckFailure extends Error {}

const COMPOSE_ENV_PREFIXES = ["MUZZLE_", "BROWSER_E2E_", "CAMOUCAT_"] as const;

function isolatedBaseEnv(): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value === undefined) continue;
    if (COMPOSE_ENV_PREFIXES.some((prefix) => key.startsWith(prefix))) continue;
    env[key] = value;
  }
  return env;
}

function renderCompose(
  files: string[],
  env: Record<string, string>,
  profile?: string,
): ComposeConfig {
  const args = ["compose", "--env-file", "/dev/null"];
  for (const f of files) args.push("-f", f);
  if (profile) args.push("--profile", profile);
  args.push("config", "--format", "json");

  let out: string;
  try {
    out = execFileSync("docker", args, {
      cwd: repoRoot,
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
      maxBuffer: 64 * 1024 * 1024,
      env: { ...isolatedBaseEnv(), ...env },
    });
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new CheckFailure(
      `docker compose config failed (is Docker Compose v2 installed?): ${detail}`,
    );
  }
  return JSON.parse(out) as ComposeConfig;
}

function expectServices(
  label: string,
  config: ComposeConfig,
  present: string[],
  absent: string[],
): void {
  for (const name of present) {
    if (!(name in config.services)) {
      throw new CheckFailure(`${label}: service ${name} missing from rendered config`);
    }
  }
  for (const name of absent) {
    if (name in config.services) {
      throw new CheckFailure(`${label}: service ${name} must not be rendered`);
    }
  }
  console.log(`  ok: ${label}`);
}

function dockerAvailable(): boolean {
  try {
    execFileSync("docker", ["compose", "version"], { stdio: "pipe" });
    return true;
  } catch {
    return false;
  }
}

function main(): void {
  if (!dockerAvailable()) {
    console.log(
      "docker compose unavailable — skipping the render smoke (generator check still ran)",
    );
    return;
  }
  console.log("F28 compose render smoke (docker compose config only; no builds/starts)");

  const base = {
    MUZZLE_WEB_PASSWORD: "check-compose-web-password",
    MUZZLE_NAVIGATOR_TOKEN: "check-compose-navigator-token",
  };

  // Scenario 0: profile gating.
  expectServices(
    "scenario 0: no --profile browser => no navigator",
    renderCompose(["docker-compose.yml"], base),
    ["muzzle"],
    ["navigator"],
  );

  // Scenario 1: root compose with the browser profile.
  expectServices(
    "scenario 1: root compose, profile browser",
    renderCompose(["docker-compose.yml"], base, "browser"),
    ["muzzle", "navigator"],
    [],
  );

  // Scenario 2: root + e2e overlay.
  expectServices(
    "scenario 2: root + e2e/browser/compose.override.yml, profile browser",
    renderCompose(
      ["docker-compose.yml", "e2e/browser/compose.override.yml"],
      {
        ...base,
        MUZZLE_HTTP_PORT: String(E2E_API_PORT),
        MUZZLE_TCP_PORT: String(E2E_EXCLAVE_TCP_PORT),
        MUZZLE_NAVIGATOR_EGRESS_INGRESS_PUBLISHED_PORT: String(
          E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT,
        ),
        BROWSER_E2E_STATE_DIR: "/tmp/check-compose-e2e-state",
        BROWSER_E2E_TARGET_CERT_DIR: "/tmp/check-compose-e2e-target-certs",
        BROWSER_E2E_INGRESS_SPKI_PINS: "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      },
      "browser",
    ),
    ["muzzle", "navigator", "exclave", "target"],
    [],
  );

  console.log("\nAll compose render smoke checks passed.");
}

try {
  main();
} catch (err) {
  if (err instanceof CheckFailure) {
    console.error(`\nERROR: ${err.message}`);
    process.exit(1);
  }
  throw err;
}
