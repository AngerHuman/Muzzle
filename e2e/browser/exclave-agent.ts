/**
 * Test-only exclave-host egress agent for the browser e2e suite.
 *
 * Stands in for the production exclave client's egress tunnel (the
 * clients/basic TcpApi + EgressManager path, unit-tested separately): the
 * host-side e2e driver receives the grant inside the internal browser.open
 * op result and drops it as a JSON file into the shared state dir; this
 * agent picks it up and runs a REAL EgressManager against it — real TLS to
 * the navigator ingress with the grant's SPKI pin, real READY pool, real
 * policy dialer to the target. Once the pool is up it writes a
 * ready-<sessionId> marker the host-side suite waits on (the e2e equivalent
 * of TcpApi's fail-closed waitReady).
 *
 * Grant files:    $STATE_DIR/grants/grant-<sessionId>.json   (host writes)
 * Ready markers:  $STATE_DIR/ready-<sessionId>                (agent writes)
 *
 * Grant files are parsed with the SHARED production grant DTO
 * (@muzzle/protocol/egress-dto EgressGrantDto via ./grant-file.ts, SSOT
 * F04) — the same parser the production TcpApi applies to the internal
 * browser.open grant, so the e2e agent accepts/rejects exactly the grant
 * shapes production accepts/rejects.
 *
 * Env:
 *   BROWSER_E2E_STATE_DIR              state dir mount (default /state)
 *   MUZZLE_EGRESS_POOL_SIZE            READY pool target (default 2 here)
 *   MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS  TEST-ONLY knob ("1" in this suite
 *                                      because login.poc.test resolves to a
 *                                      private compose address; production
 *                                      never sets it). Production-gated: under
 *                                      NODE_ENV=production the shared
 *                                      insecure-knob gate refuses it unless
 *                                      MUZZLE_ALLOW_INSECURE_KNOBS=1 (the
 *                                      explicit harness allowance this
 *                                      suite's compose overlay sets) is also
 *                                      set.
 */
import fs from "node:fs";
import path from "node:path";
import { EgressManager, egressOptionsFromEnv } from "../../clients/basic/src/egress/manager";
import { parseGrantFile } from "./grant-file";

const STATE_DIR = process.env.BROWSER_E2E_STATE_DIR ?? "/state";
const GRANTS_DIR = path.join(STATE_DIR, "grants");

function log(fields: Record<string, unknown>): void {
  process.stdout.write(
    `${JSON.stringify({ ts: new Date().toISOString(), agent: "exclave", ...fields })}\n`,
  );
}

const env = egressOptionsFromEnv();
const managers = new Map<string, EgressManager>();

function markerPath(sessionId: string): string {
  return path.join(STATE_DIR, `ready-${sessionId}`);
}

function sync(): void {
  let files: string[] = [];
  try {
    files = fs.readdirSync(GRANTS_DIR).filter((f) => f.startsWith("grant-") && f.endsWith(".json"));
  } catch {
    return; // grants dir not created yet
  }
  const live = new Set(files.map((f) => f.slice("grant-".length, -".json".length)));

  // Start managers for new grants.
  for (const file of files) {
    const sessionId = file.slice("grant-".length, -".json".length);
    if (managers.has(sessionId)) continue;
    try {
      const raw: unknown = JSON.parse(fs.readFileSync(path.join(GRANTS_DIR, file), "utf8"));
      // The SHARED production grant parser (F04) — same accept/reject
      // contract as the production TcpApi browser.open boundary.
      const grant = parseGrantFile(raw);
      if (grant === null) {
        log({ event: "agent.bad_grant", file });
        continue;
      }
      const manager = new EgressManager({
        grant,
        poolSize: env.poolSize,
        allowPrivateTargets: env.allowPrivateTargets,
        log,
      });
      managers.set(sessionId, manager);
      manager.start();
      log({ event: "agent.manager_started", sessionId });
    } catch (err) {
      log({
        event: "agent.grant_failed",
        file,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  // Stop managers whose grant file was removed (host-side close).
  for (const [sessionId, manager] of [...managers]) {
    if (!live.has(sessionId)) {
      manager.stop("grant_removed");
      managers.delete(sessionId);
      fs.rmSync(markerPath(sessionId), { force: true });
      log({ event: "agent.manager_stopped", sessionId, reason: "grant_removed" });
    }
  }

  // Ready markers reflect the manager state (up, or gone after revoke /
  // navigator restart / auth failure).
  for (const [sessionId, manager] of managers) {
    const marker = markerPath(sessionId);
    if (manager.isStopped) {
      if (fs.existsSync(marker)) {
        fs.rmSync(marker, { force: true });
        log({ event: "agent.marker_removed", sessionId, reason: "manager_stopped" });
      }
      continue;
    }
    if (manager.isReady && !fs.existsSync(marker)) {
      fs.writeFileSync(marker, "ready\n");
      log({ event: "agent.ready", sessionId });
    }
  }
}

setInterval(sync, 200);
sync();
log({ event: "agent.started", stateDir: STATE_DIR, poolSize: env.poolSize });

const shutdown = (signal: string): void => {
  for (const manager of managers.values()) manager.stop(signal);
  process.exit(0);
};
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
