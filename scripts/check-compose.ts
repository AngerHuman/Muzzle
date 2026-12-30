/**
 * F28: executable shared compose contract check.
 *
 * Runs `docker compose config --format json` (no image builds, no container
 * starts — fast and deterministic) against four scenarios and asserts the
 * rendered limits and ports match the shared constants in
 * `@muzzle/protocol/vocabulary`:
 *
 *   0. Profile gating: root compose WITHOUT --profile browser must not
 *      include the navigator service (the browser feature stays disabled
 *      on a plain `docker compose up`).
 *   1. Root docker-compose.yml, default env (browser profile):
 *      navigator mem_limit = 8g (cap 3 x 2 GB + 2 GB headroom),
 *      memswap_limit = mem_limit, shm_size = 1gb, pids_limit = 512;
 *      Hub ports 8081/8443, ingress 9444;
 *      hardening: read_only, cap_drop ALL, no-new-privileges:true — asserted
 *      for BOTH services; the Hub additionally asserts its cap_add root-phase
 *      set (CHOWN/SETUID/SETGID), its mem/pids limits (HUB_MEM_LIMIT_BYTES /
 *      HUB_PIDS_LIMIT) and its tmpfs mounts (0.10.9 T25).
 *   2. Root compose with a raised session cap (cap 4 => mem_limit 10g):
 *      verifies the MUZZLE_NAVIGATOR_MEM_LIMIT override path, that the
 *      computed value matches navigatorMemoryBytes(4), and that
 *      memswap_limit tracks mem_limit.
 *   3. Root + e2e/browser/compose.override.yml with the e2e env from
 *      e2e/browser/stack.ts: published ports 18081/18443/19444, in-container
 *      targets unchanged (8081/8443/9444), memory/PID/SHM limits unchanged.
 *
 * Isolation: every render passes `--env-file /dev/null` (no repo .env) and
 * strips ambient MUZZLE_ / BROWSER_E2E_ / CAMOUCAT_ prefixed variables from
 * the subprocess env, so a developer's shell or local .env cannot leak
 * secrets or overrides into the check.
 *
 * Requires Docker Compose v2. Exits non-zero on the first assertion failure.
 * Run via `bun run check:compose`.
 */

import { execFileSync } from "node:child_process";
import path from "node:path";
import {
  BROWSER_PIDS_LIMIT,
  BROWSER_SHM_SIZE_BYTES,
  DEFAULT_API_PORT,
  DEFAULT_BROWSER_MAX_SESSIONS,
  DEFAULT_EXCLAVE_TCP_PORT,
  DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT,
  DEFAULT_PROFILE_STORE_QUOTAS,
  E2E_API_PORT,
  E2E_EXCLAVE_TCP_PORT,
  E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT,
  formatDockerMemory,
  HUB_MEM_LIMIT_BYTES,
  HUB_PIDS_LIMIT,
  navigatorMemoryBytes,
} from "@muzzle/protocol/vocabulary";

const repoRoot = path.resolve(import.meta.dir, "..");

// --- types for the subset of `docker compose config --format json` we assert ---------------------------------------------------------------------------

interface ComposePort {
  mode: string;
  target: number;
  published: string;
  protocol: string;
}

interface ComposeService {
  mem_limit?: string;
  memswap_limit?: string;
  shm_size?: string;
  pids_limit?: number;
  ports?: ComposePort[];
  environment?: Record<string, string>;
  read_only?: boolean;
  cap_add?: string[];
  cap_drop?: string[];
  security_opt?: string[];
  tmpfs?: string[];
}

interface ComposeConfig {
  services: Record<string, ComposeService>;
}

// --- helpers ------------------------------------------------------------------------------------------------------

class CheckFailure extends Error {}

let failureCount = 0;

function check(label: string, actual: unknown, expected: unknown): void {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a === e) {
    console.log(`  ok: ${label} = ${a}`);
  } else {
    failureCount++;
    console.error(`  FAIL: ${label}: expected ${e}, got ${a}`);
  }
}

function section(title: string): void {
  console.log(`\n== ${title} ==`);
}

/**
 * Env var prefixes that parameterize the compose file. These are stripped
 * from the ambient process env before each render so a developer's shell
 * (or a repo .env) cannot leak real secrets/overrides into the contract
 * check and make Scenario 1 non-deterministic. Only the explicit per-scenario
 * env passed to renderCompose() is visible to docker compose.
 */
const COMPOSE_ENV_PREFIXES = ["MUZZLE_", "BROWSER_E2E_", "CAMOUCAT_"] as const;

/**
 * Returns a copy of process.env with every compose-parameterizing variable
 * removed. PATH/HOME/etc. are kept — Docker needs them to function — but they
 * do not appear as interpolation variables in docker-compose.yml (HOME is only
 * used inside a CAMOUCAT_* default, which is itself filtered).
 */
function isolatedBaseEnv(): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value === undefined) continue;
    if (COMPOSE_ENV_PREFIXES.some((prefix) => key.startsWith(prefix))) continue;
    env[key] = value;
  }
  return env;
}

/**
 * Runs `docker compose config --format json` with the given extra env and
 * compose files, returning the parsed config. Throws CheckFailure if docker
 * is unavailable or the command fails.
 *
 * Isolation guarantees (F28 review):
 * - `--env-file /dev/null` prevents a repo `.env` from being loaded.
 * - The subprocess env is `isolatedBaseEnv()` (ambient MUZZLE_ / BROWSER_E2E_ /
 *   CAMOUCAT_ prefixed vars stripped) merged with ONLY the explicit scenario
 *   env, so the check is deterministic regardless of the developer's shell
 *   state.
 */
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

/** Extracts the published host port for a given in-container target port. */
function publishedPort(service: ComposeService, target: number): string | undefined {
  return service.ports?.find((p) => p.target === target)?.published;
}

/**
 * Parses a docker memory string into bytes. Accepts raw byte counts
 * ("1073741824"), single-letter units ("6g", "512m", "256k", "128b") and
 * the explicit-byte forms Docker also emits ("6gb", "512mb", "1gb").
 */
function parseDockerMemory(value: string | undefined): number {
  if (value === undefined) return Number.NaN;
  const m = /^(\d+)\s*([bkmg])(?:b)?$/i.exec(value.trim());
  if (!m) {
    // Bare integer = bytes.
    const bare = /^(\d+)$/.exec(value.trim());
    return bare ? Number(bare[1]) : Number.NaN;
  }
  const n = Number(m[1]);
  const unit = (m[2] ?? "b").toLowerCase();
  const mult: Record<string, number> = {
    b: 1,
    k: 1024,
    m: 1024 * 1024,
    g: 1024 * 1024 * 1024,
  };
  return n * (mult[unit] ?? 1);
}

// --- scenario 0: profile gating -------------------------------------------------------------------------------------

function checkProfileGating(): void {
  section("Scenario 0: profile gating (no --profile browser => no navigator)");

  const config = renderCompose(["docker-compose.yml"], {
    MUZZLE_WEB_PASSWORD: "check-compose-web-password",
  });

  check("navigator absent without browser profile", "navigator" in config.services, false);
  check("muzzle present without browser profile", "muzzle" in config.services, true);
}

// --- scenario 1: root compose, default env ------------------------------------------------------------------------

function checkDefault(): void {
  section("Scenario 1: root docker-compose.yml, default env (profile browser)");

  const config = renderCompose(
    ["docker-compose.yml"],
    {
      MUZZLE_WEB_PASSWORD: "check-compose-web-password",
      MUZZLE_NAVIGATOR_TOKEN: "check-compose-navigator-token",
    },
    "browser",
  );

  const nav = config.services.navigator;
  if (!nav) throw new CheckFailure("navigator service missing from rendered config");
  const hub = config.services.muzzle;
  if (!hub) throw new CheckFailure("muzzle service missing from rendered config");

  const expectedMemBytes = navigatorMemoryBytes(DEFAULT_BROWSER_MAX_SESSIONS);
  check("navigator mem_limit (bytes)", parseDockerMemory(nav.mem_limit), expectedMemBytes);
  check(
    "navigator mem_limit (formatted)",
    formatDockerMemory(parseDockerMemory(nav.mem_limit)),
    formatDockerMemory(expectedMemBytes),
  );
  // 0.9.17: swap is capped at the memory limit (memswap_limit == mem_limit)
  // so a heavy spike OOM-kills the navigator cleanly instead of swap
  // thrashing the host disk.
  check(
    "navigator memswap_limit equals mem_limit",
    parseDockerMemory(nav.memswap_limit),
    parseDockerMemory(nav.mem_limit),
  );
  check("navigator shm_size (bytes)", parseDockerMemory(nav.shm_size), BROWSER_SHM_SIZE_BYTES);
  check("navigator pids_limit", nav.pids_limit, BROWSER_PIDS_LIMIT);

  // In-container targets are fixed; published host ports default to the same values.
  check("hub published API port", publishedPort(hub, DEFAULT_API_PORT), String(DEFAULT_API_PORT));
  check(
    "hub published exclave TCP port",
    publishedPort(hub, DEFAULT_EXCLAVE_TCP_PORT),
    String(DEFAULT_EXCLAVE_TCP_PORT),
  );
  check(
    "navigator published ingress port",
    publishedPort(nav, DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT),
    String(DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT),
  );

  // 0.10.13 SSOT-11: the compose quota/TTL env defaults must equal the shared
  // DEFAULT_PROFILE_STORE_QUOTAS table (the staging TTL crosses a units
  // boundary: compose carries SECONDS, the store constant is milliseconds).
  const navEnv = nav.environment ?? {};
  check(
    "navigator profile quota bytes default",
    navEnv.NAVIGATOR_PROFILE_QUOTA_BYTES,
    String(DEFAULT_PROFILE_STORE_QUOTAS.profileBytes),
  );
  check(
    "navigator profile quota inodes default",
    navEnv.NAVIGATOR_PROFILE_QUOTA_INODES,
    String(DEFAULT_PROFILE_STORE_QUOTAS.profileInodes),
  );
  check(
    "navigator store quota bytes default",
    navEnv.NAVIGATOR_PROFILES_QUOTA_BYTES,
    String(DEFAULT_PROFILE_STORE_QUOTAS.storeBytes),
  );
  check(
    "navigator store quota inodes default",
    navEnv.NAVIGATOR_PROFILES_QUOTA_INODES,
    String(DEFAULT_PROFILE_STORE_QUOTAS.storeInodes),
  );
  check(
    "navigator staging TTL seconds default",
    navEnv.NAVIGATOR_PROFILE_STAGING_TTL_SECONDS,
    String(DEFAULT_PROFILE_STORE_QUOTAS.stagingTtlMs / 1000),
  );

  // Security invariants must survive parameterization (F28 review: assert the
  // full hardening set, not just read_only).
  check("navigator read_only", nav.read_only, true);
  check("navigator cap_drop includes ALL", nav.cap_drop?.includes("ALL"), true);
  check(
    "navigator security_opt includes no-new-privileges:true",
    nav.security_opt?.includes("no-new-privileges:true"),
    true,
  );

  // 0.10.9 T25: the Hub service carries the same hardening model. Its
  // entrypoint root phase needs exactly CHOWN/SETUID/SETGID on top of
  // cap_drop: ALL (data-dir ownership migration + the setpriv drop); the
  // server itself runs as the bun user with an empty capability set.
  check("hub read_only", hub.read_only, true);
  check("hub cap_drop includes ALL", hub.cap_drop?.includes("ALL"), true);
  check(
    "hub security_opt includes no-new-privileges:true",
    hub.security_opt?.includes("no-new-privileges:true"),
    true,
  );
  check("hub cap_add is exactly the entrypoint root-phase set", [...(hub.cap_add ?? [])].sort(), [
    "CHOWN",
    "SETGID",
    "SETUID",
  ]);
  check("hub mem_limit (bytes)", parseDockerMemory(hub.mem_limit), HUB_MEM_LIMIT_BYTES);
  check(
    "hub memswap_limit equals mem_limit",
    parseDockerMemory(hub.memswap_limit),
    parseDockerMemory(hub.mem_limit),
  );
  check("hub pids_limit", hub.pids_limit, HUB_PIDS_LIMIT);
  // The read-only rootfs is compensated by exactly these writable tmpfs
  // mounts (the ./data bind mount stays writable outside the rootfs).
  check("hub tmpfs mounts", hub.tmpfs, [
    "/tmp:uid=1000,gid=1000,mode=1777,size=256m",
    "/home/bun:uid=1000,gid=1000,mode=0700,size=64m",
  ]);
}

// --- scenario 2: raised session cap --------------------------------------------------------------------------------

function checkRaisedCap(): void {
  section("Scenario 2: raised cap (MUZZLE_BROWSER_MAX_SESSIONS=4 => mem_limit 10g)");

  const raisedCap = 4;
  const expectedMemBytes = navigatorMemoryBytes(raisedCap);
  const expectedMemLimit = formatDockerMemory(expectedMemBytes);

  const config = renderCompose(
    ["docker-compose.yml"],
    {
      MUZZLE_WEB_PASSWORD: "check-compose-web-password",
      MUZZLE_NAVIGATOR_TOKEN: "check-compose-navigator-token",
      // The operator raising the cap sets the mem_limit to the computed value.
      MUZZLE_BROWSER_MAX_SESSIONS: String(raisedCap),
      MUZZLE_NAVIGATOR_MEM_LIMIT: expectedMemLimit,
    },
    "browser",
  );

  const nav = config.services.navigator;
  if (!nav) throw new CheckFailure("navigator service missing from rendered config");

  check("computed mem_limit string", expectedMemLimit, "10g");
  check("navigator mem_limit (bytes)", parseDockerMemory(nav.mem_limit), expectedMemBytes);
  check(
    "navigator memswap_limit equals mem_limit",
    parseDockerMemory(nav.memswap_limit),
    parseDockerMemory(nav.mem_limit),
  );
  check("navigator shm_size (bytes)", parseDockerMemory(nav.shm_size), BROWSER_SHM_SIZE_BYTES);
  check("navigator pids_limit", nav.pids_limit, BROWSER_PIDS_LIMIT);
}

// --- scenario 3: e2e overlay -----------------------------------------------------------------------------------------

function checkE2eOverlay(): void {
  section("Scenario 3: root + e2e/browser/compose.override.yml (e2e env)");

  const config = renderCompose(
    ["docker-compose.yml", "e2e/browser/compose.override.yml"],
    {
      MUZZLE_WEB_PASSWORD: "browser-e2e-web-password",
      MUZZLE_NAVIGATOR_TOKEN: "browser-e2e-navigator-token",
      MUZZLE_HTTP_PORT: String(E2E_API_PORT),
      MUZZLE_TCP_PORT: String(E2E_EXCLAVE_TCP_PORT),
      MUZZLE_NAVIGATOR_EGRESS_INGRESS_PUBLISHED_PORT: String(E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT),
      BROWSER_E2E_STATE_DIR: "/tmp/check-compose-e2e-state",
      BROWSER_E2E_TARGET_CERT_DIR: "/tmp/check-compose-e2e-target-certs",
      BROWSER_E2E_INGRESS_SPKI_PINS: "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    },
    "browser",
  );

  const hub = config.services.muzzle;
  if (!hub) throw new CheckFailure("muzzle service missing from rendered config");
  const nav = config.services.navigator;
  if (!nav) throw new CheckFailure("navigator service missing from rendered config");

  // Published host ports move to the e2e set; in-container targets stay fixed.
  check("hub published API port (e2e)", publishedPort(hub, DEFAULT_API_PORT), String(E2E_API_PORT));
  check(
    "hub published exclave TCP port (e2e)",
    publishedPort(hub, DEFAULT_EXCLAVE_TCP_PORT),
    String(E2E_EXCLAVE_TCP_PORT),
  );
  check(
    "navigator published ingress port (e2e)",
    publishedPort(nav, DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT),
    String(E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT),
  );

  // Memory/PID/SHM limits are unchanged by the overlay.
  const expectedMemBytes = navigatorMemoryBytes(DEFAULT_BROWSER_MAX_SESSIONS);
  check("navigator mem_limit (bytes, e2e)", parseDockerMemory(nav.mem_limit), expectedMemBytes);
  check(
    "navigator memswap_limit equals mem_limit (e2e)",
    parseDockerMemory(nav.memswap_limit),
    parseDockerMemory(nav.mem_limit),
  );
  check("navigator shm_size (bytes, e2e)", parseDockerMemory(nav.shm_size), BROWSER_SHM_SIZE_BYTES);
  check("navigator pids_limit (e2e)", nav.pids_limit, BROWSER_PIDS_LIMIT);

  // 0.10.9 T25: the Hub hardening and limits are unchanged by the overlay too
  // (the overlay only replaces the ./data bind mount and adds env/mounts).
  check("hub read_only (e2e)", hub.read_only, true);
  check("hub cap_drop includes ALL (e2e)", hub.cap_drop?.includes("ALL"), true);
  check("hub mem_limit (bytes, e2e)", parseDockerMemory(hub.mem_limit), HUB_MEM_LIMIT_BYTES);
  check("hub pids_limit (e2e)", hub.pids_limit, HUB_PIDS_LIMIT);

  // The overlay adds the exclave + target services.
  check("exclave service present", "exclave" in config.services, true);
  check("target service present", "target" in config.services, true);
}

// --- main -----------------------------------------------------------------------------------------------------------

async function main(): Promise<void> {
  console.log("F28 compose contract check (docker compose config only; no builds/starts)");

  try {
    checkProfileGating();
    checkDefault();
    checkRaisedCap();
    checkE2eOverlay();
  } catch (err) {
    if (err instanceof CheckFailure) {
      console.error(`\nERROR: ${err.message}`);
      process.exit(1);
    }
    throw err;
  }

  if (failureCount > 0) {
    console.error(`\n${failureCount} check(s) failed.`);
    process.exit(1);
  }
  console.log("\nAll compose contract checks passed.");
}

main();
