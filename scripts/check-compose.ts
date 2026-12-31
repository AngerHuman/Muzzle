/**
 * F28 compose validity smoke (Docker Compose v2; no image builds, no
 * container starts — `docker compose config` only).
 *
 * The numeric contract (ports, memory/PID/SHM limits, profile quotas/TTL) is
 * deliberately NOT asserted here: those values are rendered from
 * `@muzzle/protocol/vocabulary` by `scripts/generate-compose.ts`, and
 * `bun scripts/generate-compose.ts --check` — the first half of
 * `bun run check:compose` — fails when a checked-in compose file drifts from
 * its template. This smoke verifies that the generated files still render as
 * valid compose configs with the expected service/profile shape AND that the
 * static hardening/interpolation invariants survive parameterization:
 *
 *   0. root compose WITHOUT --profile browser: navigator absent, muzzle present
 *      (the browser feature stays disabled on a plain `docker compose up`)
 *   1. root compose with --profile browser: muzzle + navigator present, both
 *      hardened (read_only, cap_drop ALL, no-new-privileges), Hub cap_add
 *      exactly the CHOWN/SETGID/SETUID root-phase set, memswap capped at
 *      mem_limit for both services
 *   2. raised session cap: the MUZZLE_NAVIGATOR_MEM_LIMIT override is
 *      interpolated into the rendered mem_limit/memswap_limit
 *   3. root + e2e/browser/compose.override.yml with --profile browser:
 *      exclave + target services present, hardening and memswap cap intact
 *
 * Every render passes `--env-file /dev/null` and strips ambient MUZZLE_ /
 * BROWSER_E2E_ / CAMOUCAT_ variables, so a developer's shell or local .env
 * cannot leak into the check. Skips with exit 0 when Docker is unavailable.
 */

import { execFileSync } from "node:child_process";
import path from "node:path";
import {
  DEFAULT_BROWSER_MAX_SESSIONS,
  E2E_API_PORT,
  E2E_EXCLAVE_TCP_PORT,
  E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT,
  formatDockerMemory,
  navigatorMemoryBytes,
} from "@muzzle/protocol/vocabulary";

const repoRoot = path.resolve(import.meta.dir, "..");

/** The subset of `docker compose config --format json` this smoke asserts. */
interface ComposeService {
  mem_limit?: string;
  memswap_limit?: string;
  read_only?: boolean;
  cap_add?: string[];
  cap_drop?: string[];
  security_opt?: string[];
}

interface ComposeConfig {
  services: Record<string, ComposeService>;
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

/** Parses a docker memory string into bytes ("2g", "512m", "1073741824", ...). */
function parseDockerMemory(value: string | undefined): number {
  if (value === undefined) return Number.NaN;
  const m = /^(\d+)\s*([bkmg])(?:b)?$/i.exec(value.trim());
  if (!m) {
    const bare = /^(\d+)$/.exec(value.trim());
    return bare ? Number(bare[1]) : Number.NaN;
  }
  const mult: Record<string, number> = { b: 1, k: 1024, m: 1024 * 1024, g: 1024 * 1024 * 1024 };
  return Number(m[1]) * (mult[(m[2] ?? "b").toLowerCase()] ?? 1);
}

/**
 * Static hardening invariants that must survive parameterization (F28 review:
 * assert the full hardening set, not just read_only).
 */
function expectHardened(label: string, service: ComposeService | undefined): void {
  if (!service) throw new CheckFailure(`${label}: service missing from rendered config`);
  if (service.read_only !== true) throw new CheckFailure(`${label}: read_only must be true`);
  if (!service.cap_drop?.includes("ALL")) {
    throw new CheckFailure(`${label}: cap_drop must include ALL`);
  }
  if (!service.security_opt?.includes("no-new-privileges:true")) {
    throw new CheckFailure(`${label}: security_opt must include no-new-privileges:true`);
  }
  console.log(`  ok: ${label} hardened (read_only, cap_drop ALL, no-new-privileges)`);
}

/** 0.9.17: swap is capped at the memory limit so a spike OOM-kills cleanly. */
function expectMemswapCapped(label: string, service: ComposeService | undefined): void {
  if (!service) throw new CheckFailure(`${label}: service missing from rendered config`);
  const mem = parseDockerMemory(service.mem_limit);
  const swap = parseDockerMemory(service.memswap_limit);
  if (Number.isNaN(mem) || swap !== mem) {
    throw new CheckFailure(
      `${label}: memswap_limit (${service.memswap_limit}) must equal mem_limit (${service.mem_limit})`,
    );
  }
  console.log(`  ok: ${label} memswap_limit capped at mem_limit (${mem} bytes)`);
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
  const defaultConfig = renderCompose(["docker-compose.yml"], base, "browser");
  expectServices(
    "scenario 1: root compose, profile browser",
    defaultConfig,
    ["muzzle", "navigator"],
    [],
  );
  expectHardened("scenario 1: muzzle", defaultConfig.services.muzzle);
  expectHardened("scenario 1: navigator", defaultConfig.services.navigator);
  expectMemswapCapped("scenario 1: muzzle", defaultConfig.services.muzzle);
  expectMemswapCapped("scenario 1: navigator", defaultConfig.services.navigator);
  // 0.10.9 T25: the Hub entrypoint root phase needs exactly CHOWN/SETUID/SETGID
  // on top of cap_drop: ALL (data-dir ownership migration + the setpriv drop).
  const hubCapAdd = [...(defaultConfig.services.muzzle?.cap_add ?? [])].sort();
  if (JSON.stringify(hubCapAdd) !== JSON.stringify(["CHOWN", "SETGID", "SETUID"])) {
    throw new CheckFailure(
      `scenario 1: hub cap_add must be exactly CHOWN/SETGID/SETUID, got ${JSON.stringify(hubCapAdd)}`,
    );
  }
  console.log("  ok: scenario 1: hub cap_add is exactly the CHOWN/SETGID/SETUID root-phase set");

  // Scenario 2: raised session cap — the MUZZLE_NAVIGATOR_MEM_LIMIT override
  // must be interpolated into the rendered mem_limit/memswap_limit.
  const raisedCap = DEFAULT_BROWSER_MAX_SESSIONS + 1;
  const raisedMemBytes = navigatorMemoryBytes(raisedCap);
  const raisedConfig = renderCompose(
    ["docker-compose.yml"],
    {
      ...base,
      MUZZLE_BROWSER_MAX_SESSIONS: String(raisedCap),
      MUZZLE_NAVIGATOR_MEM_LIMIT: formatDockerMemory(raisedMemBytes),
    },
    "browser",
  );
  const raisedNav = raisedConfig.services.navigator;
  if (!raisedNav) throw new CheckFailure("scenario 2: navigator missing from rendered config");
  if (parseDockerMemory(raisedNav.mem_limit) !== raisedMemBytes) {
    throw new CheckFailure(
      `scenario 2: MUZZLE_NAVIGATOR_MEM_LIMIT override not interpolated (mem_limit=${raisedNav.mem_limit}, expected ${raisedMemBytes} bytes)`,
    );
  }
  console.log(
    `  ok: scenario 2: raised-cap override interpolated (mem_limit=${raisedMemBytes} bytes)`,
  );
  expectMemswapCapped("scenario 2: navigator", raisedNav);
  expectMemswapCapped("scenario 2: muzzle", raisedConfig.services.muzzle);

  // Scenario 3: root + e2e overlay.
  const e2eConfig = renderCompose(
    ["docker-compose.yml", "e2e/browser/compose.override.yml"],
    {
      ...base,
      MUZZLE_HTTP_PORT: String(E2E_API_PORT),
      MUZZLE_TCP_PORT: String(E2E_EXCLAVE_TCP_PORT),
      MUZZLE_NAVIGATOR_EGRESS_INGRESS_PUBLISHED_PORT: String(E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT),
      BROWSER_E2E_STATE_DIR: "/tmp/check-compose-e2e-state",
      BROWSER_E2E_TARGET_CERT_DIR: "/tmp/check-compose-e2e-target-certs",
      BROWSER_E2E_INGRESS_SPKI_PINS: "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    },
    "browser",
  );
  expectServices(
    "scenario 3: root + e2e/browser/compose.override.yml, profile browser",
    e2eConfig,
    ["muzzle", "navigator", "exclave", "target"],
    [],
  );
  expectHardened("scenario 3: muzzle", e2eConfig.services.muzzle);
  expectHardened("scenario 3: navigator", e2eConfig.services.navigator);
  expectMemswapCapped("scenario 3: muzzle", e2eConfig.services.muzzle);
  expectMemswapCapped("scenario 3: navigator", e2eConfig.services.navigator);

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
