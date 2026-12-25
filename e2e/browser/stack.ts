/**
 * Stack helpers for the browser e2e suite (e2e/browser.e2e.ts):
 * state prep (certs + ingress SPKI pin, fpgen model), compose bring-up /
 * teardown against the root docker-compose.yml combined with the test-only
 * e2e/browser/compose.override.yml overlay, grant handoff to the exclave
 * agent container, and health/log probes.
 *
 * Run from the repo root via `bun run test:e2e:browser`. The suite never
 * touches the host Camoucat cache (mounted read-only into the navigator) and
 * removes e2e/.browser-state unless KEEP_STATE=1. All test-Hub persistent
 * state (muzzle.db, server certs, artifacts) lives in e2e/.browser-state/data
 * — the overlay replaces the root compose's ./data:/app/data bind, so the
 * repo ./data is never read or written and every run starts fresh.
 *
 * Grant handoff: the host-side driver receives the grant inside the internal
 * browser.open op result and writes it to <state>/grants/grant-<sessionId>.json;
 * the exclave agent container (the exclave-host stand-in) picks it up, runs
 * the real EgressManager and writes <state>/ready-<sessionId> once the READY
 * pool is up. In production the grant travels directly over the mTLS ops wire
 * to the exclave client's TcpApi (unit-tested in clients/basic/src/api).
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import {
  E2E_API_PORT,
  E2E_EXCLAVE_TCP_PORT,
  E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT,
} from "@muzzle/protocol/vocabulary";

export const repoRoot = path.resolve(import.meta.dir, "../..");
export const stateDir = path.join(repoRoot, "e2e/.browser-state");
export const certsDir = path.join(stateDir, "certs");
export const grantsDir = path.join(stateDir, "grants");
export const fpgenDir = path.join(stateDir, "fpgen");
/** The test Hub's persistent state (muzzle.db, certs, artifacts) — the e2e
 *  overlay mounts this at /app/data, REPLACING the root compose's repo
 *  ./data bind, so test runs never touch the repo ./data. */
export const dataDir = path.join(stateDir, "data");
/**
 * Target-only cert directory. The target service mounts ONLY
 * this directory (containing just target.crt + target.key), never the full
 * state dir — so it cannot read the CA key, the navigator identity, or grant
 * tokens. Production separation: cert material lives exclusively on the Hub
 * and navigator hosts; a target server only ever sees its own TLS identity.
 */
export const targetCertDir = path.join(stateDir, "target-certs");

// F28: the e2e port overrides come from the shared constants in
// @muzzle/protocol/vocabulary so the harness cannot drift from the compose
// contract (scripts/check-compose.ts asserts the same values).
export const HUB_PORT = Number(process.env.MUZZLE_HTTP_PORT ?? E2E_API_PORT);
export const HUB_TCP_PORT = Number(process.env.MUZZLE_TCP_PORT ?? E2E_EXCLAVE_TCP_PORT);
export const HUB = `http://127.0.0.1:${HUB_PORT}`;
/** Host-published port of the navigator egress ingress (:9444 in-container). */
export const INGRESS_PUBLISHED_PORT = Number(
  process.env.MUZZLE_NAVIGATOR_EGRESS_INGRESS_PUBLISHED_PORT ??
    E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT,
);
export const WEB_PASSWORD = process.env.MUZZLE_WEB_PASSWORD ?? "browser-e2e-web-password";
export const NAVIGATOR_TOKEN = process.env.MUZZLE_NAVIGATOR_TOKEN ?? "browser-e2e-navigator-token";
export const TARGET_PASSWORD = "s3cret]poc[pass";
export const TARGET_URL = "https://login.poc.test/";
/** The exclave agent's static IP on target_net — the only peer the target may see. */
export const EXCLAVE_TARGET_IP = process.env.MUZZLE_BROWSER_EXCLAVE_TARGET_IP ?? "172.30.0.11";

/** Isolated compose project so the suite never collides with a dev deployment. */
const PROJECT = "muzzle-browser-e2e";

const CAMOUCAT_ENTRY =
  process.env.CAMOUCAT_ENTRY ?? path.join(repoRoot, "navigator/node_modules/camoucat/index.js");

/**
 * The accepted ingress SPKI pins computed by gen-certs.sh (pin of
 * navigator.crt) PLUS a second, well-formed non-matching pin. The list flows
 * end-to-end (compose env -> Hub config -> grant -> exclave agent
 * verification), proving the plural ingressSpkiPins[] model accepts
 * current+next lists exactly the way rotation stages them. The
 * dummy pin never matches the served certificate, so pin verification still
 * genuinely checks the real pin.
 */
export function ingressSpkiPins(): string[] {
  const current = fs.readFileSync(path.join(certsDir, "ingress.spki.pin"), "utf8").trim();
  // sha256/ + base64 of 32 zero bytes — well-formed, never matches a real cert.
  const next = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
  return [current, next];
}

function composeEnv(): NodeJS.ProcessEnv {
  return {
    ...process.env,
    MUZZLE_WEB_PASSWORD: WEB_PASSWORD,
    MUZZLE_NAVIGATOR_TOKEN: NAVIGATOR_TOKEN,
    MUZZLE_HTTP_PORT: String(HUB_PORT),
    MUZZLE_TCP_PORT: String(HUB_TCP_PORT),
    BROWSER_E2E_STATE_DIR: stateDir,
    BROWSER_E2E_TARGET_CERT_DIR: targetCertDir,
    BROWSER_E2E_INGRESS_SPKI_PINS: ingressSpkiPins().join(","),
    CAMOUCAT_FPGEN_DIR: fpgenDir,
    // Keep the e2e published ingress port away from a dev deployment's 9444.
    MUZZLE_NAVIGATOR_EGRESS_INGRESS_PUBLISHED_PORT: String(INGRESS_PUBLISHED_PORT),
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
  fs.mkdirSync(grantsDir, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  sh(`bash e2e/browser/certs/gen-certs.sh ${JSON.stringify(certsDir)}`);
  // Prepare the target-only cert dir — the target service
  // mounts ONLY this, never the full state dir (which contains the CA key,
  // the navigator identity and grant tokens).
  fs.mkdirSync(targetCertDir, { recursive: true });
  fs.copyFileSync(path.join(certsDir, "target.crt"), path.join(targetCertDir, "target.crt"));
  fs.copyFileSync(path.join(certsDir, "target.key"), path.join(targetCertDir, "target.key"));
  // Restrict permissions: the target key must not be world-readable.
  fs.chmodSync(path.join(targetCertDir, "target.key"), 0o600);
}

/**
 * The navigator has no outbound route, so the fpgen model must be pre-provisioned.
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

// ---------------------------------------------------------------------------
// Grant handoff (host driver -> exclave agent container)
// ---------------------------------------------------------------------------

/** Drop a grant file for the exclave agent (after browser.open). */
export function writeGrant(sessionId: string, grant: unknown): void {
  fs.writeFileSync(path.join(grantsDir, `grant-${sessionId}.json`), JSON.stringify(grant, null, 2));
}

/** Remove a grant file (after browser.close) — the agent stops the manager. */
export function removeGrant(sessionId: string): void {
  fs.rmSync(path.join(grantsDir, `grant-${sessionId}.json`), { force: true });
}

export function readyMarkerExists(sessionId: string): boolean {
  return fs.existsSync(path.join(stateDir, `ready-${sessionId}`));
}

/** Wait for the exclave agent's READY marker (the tunnel is up). */
export async function waitForTunnelReady(sessionId: string, timeoutMs = 60_000): Promise<void> {
  await waitFor(
    () => Promise.resolve(readyMarkerExists(sessionId)),
    timeoutMs,
    `tunnel ready ${sessionId}`,
  );
}

/** Wait for the READY marker to disappear (revoke / restart propagated). */
export async function waitForTunnelDown(sessionId: string, timeoutMs = 60_000): Promise<void> {
  await waitFor(
    () => Promise.resolve(!readyMarkerExists(sessionId)),
    timeoutMs,
    `tunnel down ${sessionId}`,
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
 * throwaway container (oven/bun:1.5.0 is always present locally — every image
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
    ["run", "--rm", "-v", `${stateDir}:/w`, "oven/bun:1.5.0", "sh", "-c", "rm -rf /w || true"],
    { stdio: ["pipe", "pipe", "pipe"] },
  );
  fs.rmSync(stateDir, { recursive: true, force: true });
}

/**
 * Navigator control API health as seen from the Hub container (navigator_net).
 * The probe deliberately does NOT run inside the navigator container: the
 * entrypoint firewalls local delivery (lo) to the control port, so an
 * in-container hairpin to the container's own address is dropped by design —
 * only navigator_net peers (the Hub) may reach :9300.
 */
export function hubToNavigatorHealthStatus(): string {
  return composeExec(
    "muzzle",
    "bun",
    "-e",
    `fetch("https://navigator:9300/health", { headers: { authorization: "Bearer ${NAVIGATOR_TOKEN}" }, tls: { ca: Bun.file("/state/certs/ca.crt") } }).then(r => console.log(r.status)).catch(e => console.log("ERR " + e.message))`,
  ).trim();
}

/**
 * The per-session loopback CONNECT proxy port of a session, from the
 * navigator's structured logs ("egress.proxy.listening" lines carry the
 * sessionId). Returns 0 when not found.
 */
export function navigatorProxyPort(sessionId: string): number {
  const logs = compose("logs", "--no-color", "navigator");
  for (const line of logs.split("\n")) {
    if (!line.includes('"event":"egress.proxy.listening"')) continue;
    if (!line.includes(`"sessionId":"${sessionId}"`)) continue;
    const match = /"port":(\d+)/.exec(line);
    if (match?.[1] !== undefined) return Number(match[1]);
  }
  return 0;
}

// ---------------------------------------------------------------------------
// F28 contract assertions: the e2e port overrides must match the shared
// constants in @muzzle/protocol/vocabulary (the same values
// scripts/check-compose.ts asserts against the rendered compose config).
// ---------------------------------------------------------------------------

/**
 * Asserts the e2e port constants match the shared vocabulary defaults.
 * Called at module load so a drift fails the suite immediately with a clear
 * message rather than a confusing connection error mid-run.
 */
export function assertPortContract(): void {
  const problems: string[] = [];
  if (HUB_PORT !== E2E_API_PORT && !process.env.MUZZLE_HTTP_PORT) {
    problems.push(`HUB_PORT ${HUB_PORT} != E2E_API_PORT ${E2E_API_PORT}`);
  }
  if (HUB_TCP_PORT !== E2E_EXCLAVE_TCP_PORT && !process.env.MUZZLE_TCP_PORT) {
    problems.push(`HUB_TCP_PORT ${HUB_TCP_PORT} != E2E_EXCLAVE_TCP_PORT ${E2E_EXCLAVE_TCP_PORT}`);
  }
  if (
    INGRESS_PUBLISHED_PORT !== E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT &&
    !process.env.MUZZLE_NAVIGATOR_EGRESS_INGRESS_PUBLISHED_PORT
  ) {
    problems.push(
      `INGRESS_PUBLISHED_PORT ${INGRESS_PUBLISHED_PORT} != ` +
        `E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT ${E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT}`,
    );
  }
  if (problems.length > 0) {
    throw new Error(`e2e port contract violated: ${problems.join("; ")}`);
  }
}

// Run the contract check at module load (unless an explicit env override is
// in play, which the operator owns).
if (!process.env.MUZZLE_HTTP_PORT && !process.env.MUZZLE_TCP_PORT) {
  assertPortContract();
}
