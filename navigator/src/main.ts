import {
  CoerceNumber,
  IsBlankAsAbsent,
  IsInt,
  IsNotEmpty,
  IsOptional,
  IsString,
  Max,
  MaxLength,
  Min,
  Trim,
  Validator,
} from "@muzzle/validator";
import { ArtifactStore } from "./artifact-store";
import { startControlApi } from "./control-api";
import { EgressIngress } from "./egress-ingress";
import { resolveNavigatorKnobEnv } from "./env-knobs";
import {
  CAMOUCAT_ENTRY,
  configureBrowserLaunch,
  killAll,
  logLine,
  revokeStaleHubSessions,
  setArtifactStore,
  setEgressIngress,
} from "./sessions";

/**
 * Navigator entry point. Env (AGENTS.md: structured env input goes
 * through @muzzle/validator, never handwritten Number()/regex checks):
 *   NAVIGATOR_CONTROL_TOKEN  required bearer token for the control API
 *   NAVIGATOR_PORT           control API port (default 9300)
 *   NAVIGATOR_CONTROL_HOST   control API bind address (default 127.0.0.1).
 *                            Compose pins this to the navigator's static
 *                            navigator_net address so egress_net peers can
 *                            never reach the control channel.
 *   NAVIGATOR_TLS_KEY        TLS private key path (HTTPS control channel)
 *   NAVIGATOR_TLS_CERT       TLS certificate path (HTTPS control channel)
 *   NAVIGATOR_ALLOW_INSECURE_HTTP  dev-only opt-in for plaintext HTTP.
 *                                  REFUSED under NODE_ENV=production unless
 *                                  the explicit harness allowance
 *                                  MUZZLE_ALLOW_INSECURE_KNOBS=1 is set
 *                                  (policy: @muzzle/protocol/insecure-knobs)
 *   NAVIGATOR_EGRESS_INGRESS_HOST  egress ingress bind host (default 0.0.0.0)
 *   NAVIGATOR_EGRESS_INGRESS_PORT  egress ingress port (default 9444)
 *   NAVIGATOR_EGRESS_TLS_KEY/CERT  ingress TLS identity (fallback: the
 *                                  control-channel key/cert)
 *   CAMOUCAT_ENTRY        optional camoucat launcher entry (read in sessions.ts)
 *   NAVIGATOR_BROWSER_EXECUTABLE_PATH  browser executable override (the
 *                                     uid-split wrapper; set by the entrypoint)
 *   NAVIGATOR_BROWSER_HOME             browser child HOME (set by the
 *                                     entrypoint to the browser uid's home)
 *
 * Fail-closed: the navigator REFUSES to start without both TLS key and
 * cert unless NAVIGATOR_ALLOW_INSECURE_HTTP=1 is explicitly set — and that
 * opt-in is itself refused under NODE_ENV=production without the explicit
 * harness allowance (env-knobs.ts). Secret
 * values (fill_secret) cross this channel — plaintext is never the default.
 *
 * The egress ingress (:9444) is the dedicated TLS listener the exclave host
 * dials out to, one connection per browser stream (READY pool). It ALWAYS
 * requires a TLS key+cert — there is no plaintext opt-in for the data path —
 * and falls back to the control-channel identity when no separate one is
 * configured. The exclave pins the ingress certificate's SPKI (delivered in
 * the Hub grant), so TLS is not terminated at any load balancer.
 *
 * Decorator order is TC39 bottom-up: IsString → Trim → IsBlankAsAbsent →
 * CoerceNumber → IsInt → Min/Max, so a blank port reads as absent and takes
 * the fallback instead of coercing to 0.
 */

class PortEnvDto extends Validator {
  @Max(65535)
  @Min(1)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: number;
}

class ControlTokenEnvDto extends Validator {
  @IsNotEmpty()
  @IsString()
  value: string;
}

class OptionalPathEnvDto extends Validator {
  @IsString()
  @IsOptional()
  value?: string;
}

/**
 * Control API bind address. A non-empty host string; Bun.serve fails
 * closed at startup when the address cannot be bound (startOrExit exits).
 */
class ControlHostEnvDto extends Validator {
  @MaxLength(255)
  @IsNotEmpty()
  @Trim()
  @IsString()
  @IsOptional()
  value?: string;
}

function envPort(raw: string | undefined, fallback: number): number {
  const result = PortEnvDto.validate({ value: raw });
  return result.ok && result.value.value !== undefined ? result.value.value : fallback;
}

function envOptionalPath(raw: string | undefined): string | undefined {
  const result = OptionalPathEnvDto.validate({ value: raw });
  if (!result.ok) return undefined;
  const v = result.value.value;
  return typeof v === "string" && v.trim() !== "" ? v : undefined;
}

/** Control bind host; loopback default so an unconfigured bind stays local. */
function envControlHost(raw: string | undefined): string {
  const result = ControlHostEnvDto.validate({ value: raw });
  if (!result.ok) return "127.0.0.1";
  const v = result.value.value;
  return typeof v === "string" && v !== "" ? v : "127.0.0.1";
}

const tokenResult = ControlTokenEnvDto.validate({ value: process.env.NAVIGATOR_CONTROL_TOKEN });
if (!tokenResult.ok) {
  logLine({ event: "navigator.start.failed", error: "NAVIGATOR_CONTROL_TOKEN is required" });
  process.exit(1);
}
const token = tokenResult.value.value;

// Browser child launch configuration. The entrypoint exports these when
// it prepares the uid-split wrapper; local development leaves them unset and
// the launcher uses its default executable with the scrubbed allowlist env.
const browserExecutablePath = envOptionalPath(process.env.NAVIGATOR_BROWSER_EXECUTABLE_PATH);
const browserHome = envOptionalPath(process.env.NAVIGATOR_BROWSER_HOME);
configureBrowserLaunch({
  ...(browserExecutablePath !== undefined ? { executablePath: browserExecutablePath } : {}),
  ...(browserHome !== undefined ? { home: browserHome } : {}),
});

const port = envPort(process.env.NAVIGATOR_PORT, 9300);
// Bind the control API to the configured address only (compose pins the
// navigator_net static IP; default loopback). egress_net peers have no
// listener to reach.
const controlHost = envControlHost(process.env.NAVIGATOR_CONTROL_HOST);

// TLS cert paths for the HTTPS control channel. Both must be set
// together (enforced by startControlApi).
const tlsKeyPath = envOptionalPath(process.env.NAVIGATOR_TLS_KEY);
const tlsCertPath = envOptionalPath(process.env.NAVIGATOR_TLS_CERT);

// Insecure-knob resolution + the shared production gate (env-knobs.ts):
// NAVIGATOR_ALLOW_INSECURE_HTTP=1 under NODE_ENV=production is refused at
// startup unless the explicit dev/test harness allowance is set.
const knobEnv = resolveNavigatorKnobEnv();
const allowInsecure = knobEnv.allowInsecureHttp;
if (knobEnv.refusals.length > 0) {
  logLine({ event: "navigator.start.failed", error: knobEnv.refusals.join("; ") });
  process.exit(1);
}

// Fail-closed: refuse to start on plaintext unless explicitly opted in.
// Secret values cross this channel — a missing TLS config must never
// silently fall back to HTTP in production.
if (tlsKeyPath === undefined && tlsCertPath === undefined && !allowInsecure) {
  logLine({
    event: "navigator.start.failed",
    error:
      "NAVIGATOR_TLS_KEY and NAVIGATOR_TLS_CERT are required (set NAVIGATOR_ALLOW_INSECURE_HTTP=1 for dev-only plaintext)",
  });
  process.exit(1);
}

// --- Egress ingress (:9444) -------------------------------------------------
// Dedicated TLS listener for the exclave's outbound per-stream connections.
// Fail-closed: no key+cert means no navigator — the data path never runs
// plaintext, regardless of the control channel's dev opt-in.
const ingressHost = envOptionalPath(process.env.NAVIGATOR_EGRESS_INGRESS_HOST) ?? "0.0.0.0";
const ingressPort = envPort(process.env.NAVIGATOR_EGRESS_INGRESS_PORT, 9444);
const ingressKeyPath = envOptionalPath(process.env.NAVIGATOR_EGRESS_TLS_KEY) ?? tlsKeyPath;
const ingressCertPath = envOptionalPath(process.env.NAVIGATOR_EGRESS_TLS_CERT) ?? tlsCertPath;

if (ingressKeyPath === undefined || ingressCertPath === undefined) {
  logLine({
    event: "navigator.start.failed",
    error:
      "NAVIGATOR_EGRESS_TLS_KEY and NAVIGATOR_EGRESS_TLS_CERT are required for the egress ingress (or set NAVIGATOR_TLS_KEY/CERT)",
  });
  process.exit(1);
}

// Startup order: the ingress binds and is wired into sessions.ts
// (setEgressIngress) BEFORE the control API server starts, so /health can
// never answer 200 while the ingress is unconfigured. openSession already
// refuses to run without an ingress (fail-closed), so this ordering makes
// the whole surface consistent from the first request the control API serves.
// Session-scoped RAM artifact store for binary media (Phase 0 screenshots):
// hard per-session quota (~25 MiB), short artifact expiry, wiped on session
// close/teardown/grant revoke/navigator teardown. Served by the ingress media
// path (GET /media/artifacts/:id) and written by screenshotArtifact().
const artifactStore = new ArtifactStore({ log: logLine });

const ingress = new EgressIngress({
  host: ingressHost,
  port: ingressPort,
  tlsKeyPath: ingressKeyPath,
  tlsCertPath: ingressCertPath,
  artifacts: artifactStore,
  log: logLine,
});

let boundIngressPort: number;
try {
  boundIngressPort = await ingress.start();
} catch {
  logLine({ event: "navigator.start.failed", error: "egress ingress bind failed" });
  process.exit(1);
}
setEgressIngress(ingress);
setArtifactStore(artifactStore);

function startOrExit(
  portNumber: number,
  controlToken: string,
  host: string,
  keyPath?: string,
  certPath?: string,
): ReturnType<typeof startControlApi> {
  try {
    return startControlApi({
      port: portNumber,
      token: controlToken,
      hostname: host,
      ...(keyPath !== undefined ? { tlsKeyPath: keyPath } : {}),
      ...(certPath !== undefined ? { tlsCertPath: certPath } : {}),
      // Hub-startup stale-session revoke — browser sessions plus ingress
      // registrations whose grant hubBootId differs from the Hub's current
      // one. The ingress is already constructed and started at this point,
      // so the closure captures it directly (no late-bound reference).
      onRevokeStale: async (hubBootId: string) => {
        const sessionsClosed = await revokeStaleHubSessions(hubBootId);
        const ingressRevoked = ingress.revokeStaleSessions(hubBootId);
        return sessionsClosed + ingressRevoked;
      },
    });
  } catch {
    logLine({ event: "navigator.start.failed", error: "control api bind failed" });
    process.exit(1);
  }
}

// The control API binds only after the ingress is live and registered.
const server = startOrExit(port, token, controlHost, tlsKeyPath, tlsCertPath);

logLine({
  event: "navigator.start",
  port: server.port,
  controlHost,
  egressIngressPort: boundIngressPort,
  camoucatEntry: CAMOUCAT_ENTRY,
  tls: tlsKeyPath !== undefined,
});

let shuttingDown = false;
const shutdown = (signal: string): void => {
  if (shuttingDown) return;
  shuttingDown = true;
  logLine({ event: "navigator.shutdown", signal });
  void (async () => {
    // Shutdown order mirrors teardownSession in sessions.ts and cannot
    // deadlock: stop the control API first so no new request races the
    // shutdown, then stop the ingress — ingress.stop() revokes every
    // session, killing the READY pools and the active streams the
    // per-session loopback proxies may be waiting on — and only then
    // killAll() waits on the proxy/context/browser closes. With every
    // stream already dead, those closes cannot block on an active CONNECT
    // tunnel, and each wait inside killAll is bounded regardless. The
    // ingress revokes inside killAll's per-session teardown become no-ops
    // against the stopped ingress (setEgressIngress(null) makes that
    // explicit).
    server.stop();
    await ingress.stop().catch(() => {});
    setEgressIngress(null);
    await killAll().catch(() => {});
    process.exit(0);
  })();
};

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
