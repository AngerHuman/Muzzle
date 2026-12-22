/**
 * Stack helpers for the browser e2e suite (e2e/browser.e2e.ts):
 * state prep (certs, fpgen model), compose bring-up/teardown against the root
 * docker-compose.yml combined with the test-only
 * e2e/browser/compose.override.yml overlay, and health/log probes.
 *
 * Run from the repo root via `bun run test:e2e:browser`. The suite never
 * touches the host Camoucat cache (mounted read-only into the navigator) and
 * removes e2e/.browser-state unless KEEP_STATE=1. All test-Hub persistent
 * state (muzzle.db, server certs, artifacts) lives in e2e/.browser-state/data
 * — the overlay replaces the root compose's ./data:/app/data bind, so the
 * repo ./data is never read or written and every run starts fresh.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export const repoRoot = path.resolve(import.meta.dir, "../..");
export const stateDir = path.join(repoRoot, "e2e/.browser-state");
export const certsDir = path.join(stateDir, "certs");
export const leaseDir = path.join(stateDir, "leases");
export const fpgenDir = path.join(stateDir, "fpgen");
/** The test Hub's persistent state (muzzle.db, certs, artifacts) — the e2e
 *  overlay mounts this at /app/data, REPLACING the root compose's repo
 *  ./data bind, so test runs never touch the repo ./data. */
export const dataDir = path.join(stateDir, "data");
/**
 * P0-11 residual: target-only cert directory. The target service mounts ONLY
 * this directory (containing just target.crt + target.key), never the full
 * state dir — so it cannot read the CA key, Hub lease tokens, gateway certs,
 * or connector identities. Production separation: lease/cert material lives
 * exclusively on the Hub and connector hosts; a target server only ever sees
 * its own TLS identity.
 */
export const targetCertDir = path.join(stateDir, "target-certs");

export const HUB_PORT = Number(process.env.MUZZLE_HTTP_PORT ?? 18081);
export const HUB_TCP_PORT = Number(process.env.MUZZLE_TCP_PORT ?? 18443);
export const HUB = `http://127.0.0.1:${HUB_PORT}`;
export const WEB_PASSWORD = process.env.MUZZLE_WEB_PASSWORD ?? "browser-e2e-web-password";
export const NAVIGATOR_TOKEN = process.env.MUZZLE_NAVIGATOR_TOKEN ?? "browser-e2e-navigator-token";
export const TARGET_PASSWORD = "s3cret]poc[pass";
export const TARGET_URL = "https://login.poc.test/";
export const DISALLOWED_URL = "https://disallowed.example/";

/** Isolated compose project so the suite never collides with a dev deployment. */
const PROJECT = "muzzle-browser-e2e";

const CAMOUCAT_ENTRY =
  process.env.CAMOUCAT_ENTRY ?? path.join(repoRoot, "navigator/node_modules/camoucat/index.js");

function composeEnv(): NodeJS.ProcessEnv {
  return {
    ...process.env,
    MUZZLE_WEB_PASSWORD: WEB_PASSWORD,
    MUZZLE_NAVIGATOR_TOKEN: NAVIGATOR_TOKEN,
    MUZZLE_HTTP_PORT: String(HUB_PORT),
    MUZZLE_TCP_PORT: String(HUB_TCP_PORT),
    BROWSER_E2E_STATE_DIR: stateDir,
    BROWSER_E2E_TARGET_CERT_DIR: targetCertDir,
    CAMOUCAT_FPGEN_DIR: fpgenDir,
  };
}

/** docker compose against root compose + the e2e overlay, profile "browser". */
export function compose(...args: string[]): string {
  return execFileSync(
    "docker",
    [
      "compose",
      "-p",
      PROJECT,
      "-f",
      "docker-compose.yml",
      "-f",
      "e2e/browser/compose.override.yml",
      "--profile",
      "browser",
      ...args,
    ],
    {
      cwd: repoRoot,
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
      maxBuffer: 64 * 1024 * 1024,
      env: composeEnv(),
    },
  );
}

export function composeExec(service: string, ...cmd: string[]): string {
  return compose("exec", "-T", service, ...cmd);
}

export function sh(cmd: string, cwd = repoRoot): string {
  return execFileSync("sh", ["-c", cmd], { cwd, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
}

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function waitFor(
  fn: () => Promise<boolean>,
  timeoutMs: number,
  label: string,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await fn().catch(() => false)) return;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
    await sleep(300);
  }
}

// ---------------------------------------------------------------------------
// State prep
// ---------------------------------------------------------------------------

export function prepState(): void {
  removeState();
  fs.mkdirSync(certsDir, { recursive: true });
  fs.mkdirSync(leaseDir, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  sh(`bash e2e/browser/certs/gen-certs.sh ${JSON.stringify(certsDir)}`);
  // P0-11 residual: prepare the target-only cert dir — the target service
  // mounts ONLY this, never the full state dir (which contains the CA key,
  // Hub lease tokens, gateway certs and connector identities).
  fs.mkdirSync(targetCertDir, { recursive: true });
  fs.copyFileSync(path.join(certsDir, "target.crt"), path.join(targetCertDir, "target.crt"));
  fs.copyFileSync(path.join(certsDir, "target.key"), path.join(targetCertDir, "target.key"));
  // Restrict permissions: the target key must not be world-readable.
  fs.chmodSync(path.join(targetCertDir, "target.key"), 0o600);
}

/**
 * The navigator has no internet route, so the fpgen model must be pre-provisioned.
 * Fetch it on the host (which has network + the browser cache) straight into
 * e2e/.browser-state/fpgen via a throwaway headless launch.
 */
export function prepFpgenModel(): void {
  if (fs.existsSync(fpgenDir) && fs.readdirSync(fpgenDir).length > 0) return;
  fs.mkdirSync(fpgenDir, { recursive: true });
  if (!fs.existsSync(CAMOUCAT_ENTRY)) {
    throw new Error(
      `camoucat entry not found at ${CAMOUCAT_ENTRY}; run "bun install" first ` +
        `(the root workspace install covers @muzzle/navigator) or set CAMOUCAT_ENTRY`,
    );
  }
  const script = `
    const { Camoucat } = await import(${JSON.stringify(CAMOUCAT_ENTRY)});
    const browser = await Camoucat({ headless: true, geoip: false, i_know_what_im_doing: true });
    await browser.close();
    console.log("fpgen model ready");
  `;
  execFileSync(process.execPath, ["-e", script], {
    cwd: repoRoot,
    encoding: "utf8",
    env: { ...process.env, CAMOUCAT_FPGEN_DATA: fpgenDir },
    stdio: ["pipe", "pipe", "pipe"],
    maxBuffer: 64 * 1024 * 1024,
  });
}

/** Connector client cert (CN = exclave id) into the shared state dir. */
export function genConnectorCert(exclaveId: string): void {
  sh(
    `cd ${JSON.stringify(certsDir)} && ` +
      `openssl req -newkey rsa:2048 -keyout connector-${exclaveId}.key -out connector-${exclaveId}.csr -nodes -subj "/CN=${exclaveId}" 2>/dev/null && ` +
      `openssl x509 -req -in connector-${exclaveId}.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out connector-${exclaveId}.crt -days 2 2>/dev/null`,
  );
}

// ---------------------------------------------------------------------------
// Stack lifecycle + probes
// ---------------------------------------------------------------------------

export function stackUp(): void {
  compose("up", "-d", "--build");
}

export function stackDown(): void {
  compose("down", "-v", "--remove-orphans");
}

/**
 * Remove the state dir. The compose services run as root, so entries they
 * create (e.g. data/artifacts/<exclave>) can be root-owned and not removable
 * by the invoking user; when the direct removal fails, fall back to a
 * throwaway container (oven/bun:1.4.5 is always present locally — every image
 * in this suite builds FROM it, so no pull is needed).
 */
export function removeState(): void {
  try {
    fs.rmSync(stateDir, { recursive: true, force: true });
    return;
  } catch {
    // root-owned entries — remove them via a container, then retry
  }
  execFileSync(
    "docker",
    ["run", "--rm", "-v", `${stateDir}:/w`, "oven/bun:1.4.5", "sh", "-c", "rm -rf /w || true"],
    { stdio: ["pipe", "pipe", "pipe"] },
  );
  fs.rmSync(stateDir, { recursive: true, force: true });
}

/** Navigator control API health as seen from inside the navigator container. */
export function navigatorHealthStatus(): string {
  return composeExec(
    "navigator",
    "bun",
    "-e",
    `fetch("https://127.0.0.1:9300/health", { headers: { authorization: "Bearer ${NAVIGATOR_TOKEN}" }, tls: { rejectUnauthorized: false } }).then(r => console.log(r.status)).catch(() => console.log("down"))`,
  ).trim();
}

/** Navigator control API health as seen from the Hub container (navigator_net). */
export function hubToNavigatorHealthStatus(): string {
  return composeExec(
    "muzzle",
    "bun",
    "-e",
    `fetch("https://navigator:9300/health", { headers: { authorization: "Bearer ${NAVIGATOR_TOKEN}" }, tls: { ca: Bun.file("/state/certs/ca.crt") } }).then(r => console.log(r.status)).catch(e => console.log("ERR " + e.message))`,
  ).trim();
}
