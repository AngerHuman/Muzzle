import {
  CoerceNumber,
  IsBlankAsAbsent,
  IsIn,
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
import { startControlApi } from "./control-api";
import { EgressIngress } from "./egress-ingress";
import {
  CAMOUCAT_ENTRY,
  configureBrowserLaunch,
  killAll,
  logLine,
  revokeStaleHubSessions,
  setEgressIngress,
} from "./sessions";

/**
 * Navigator entry point. Env (AGENTS.md: structured env input goes
 * through @muzzle/validator, never handwritten Number()/regex checks):
 *   NAVIGATOR_CONTROL_TOKEN  required bearer token for the control API
 *   NAVIGATOR_PORT           control API port (default 9300)
 *   NAVIGATOR_CONTROL_HOST   R4: control API bind address (default 127.0.0.1).
 *                            Compose pins this to the navigator's static
 *                            navigator_net address so egress_net peers can
 *                            never reach the control channel.
 *   NAVIGATOR_TLS_KEY        P1-20: TLS private key path (HTTPS control channel)
 *   NAVIGATOR_TLS_CERT       P1-20: TLS certificate path (HTTPS control channel)
 *   NAVIGATOR_ALLOW_INSECURE_HTTP  P1-20: dev-only opt-in for plaintext HTTP
 *   NAVIGATOR_EGRESS_INGRESS_HOST  egress ingress bind host (default 0.0.0.0)
 *   NAVIGATOR_EGRESS_INGRESS_PORT  egress ingress port (default 9444)
 *   NAVIGATOR_EGRESS_TLS_KEY/CERT  ingress TLS identity (fallback: the
 *                                  control-channel key/cert)
 *   CAMOUCAT_ENTRY        optional camoucat launcher entry (read in sessions.ts)
 *   NAVIGATOR_BROWSER_EXECUTABLE_PATH  R4: browser executable override (the
 *                                     uid-split wrapper; set by the entrypoint)
 *   NAVIGATOR_BROWSER_HOME             R4: browser child HOME (set by the
 *                                     entrypoint to the browser uid's home)
 *
 * P1-20 fail-closed: the navigator REFUSES to start without both TLS key and
 * cert unless NAVIGATOR_ALLOW_INSECURE_HTTP=1 is explicitly set. Secret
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

class AllowInsecureEnvDto extends Validator {
  @IsIn(["0", "1"])
  @IsString()
  @IsOptional()
  value?: string;
}

/**
 * R4: control API bind address. A non-empty host string; Bun.serve fails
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

function envAllowInsecure(raw: string | undefined): boolean {
  const result = AllowInsecureEnvDto.validate({ value: raw });
  return result.ok && result.value.value === "1";
}

/** R4: control bind host; loopback default so an unconfigured bind stays local. */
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

// R4: browser child launch configuration. The entrypoint exports these when
// it prepares the uid-split wrapper; local development leaves them unset and
// the launcher uses its default executable with the scrubbed allowlist env.
const browserExecutablePath = envOptionalPath(process.env.NAVIGATOR_BROWSER_EXECUTABLE_PATH);
const browserHome = envOptionalPath(process.env.NAVIGATOR_BROWSER_HOME);
configureBrowserLaunch({
  ...(browserExecutablePath !== undefined ? { executablePath: browserExecutablePath } : {}),
  ...(browserHome !== undefined ? { home: browserHome } : {}),
});

const port = envPort(process.env.NAVIGATOR_PORT, 9300);
// R4: bind the control API to the configured address only (compose pins the
// navigator_net static IP; default loopback). egress_net peers have no
// listener to reach.
const controlHost = envControlHost(process.env.NAVIGATOR_CONTROL_HOST);

// P1-20: TLS cert paths for the HTTPS control channel. Both must be set
// together (enforced by startControlApi).
const tlsKeyPath = envOptionalPath(process.env.NAVIGATOR_TLS_KEY);
const tlsCertPath = envOptionalPath(process.env.NAVIGATOR_TLS_CERT);
const allowInsecure = envAllowInsecure(process.env.NAVIGATOR_ALLOW_INSECURE_HTTP);

// P1-20 fail-closed: refuse to start on plaintext unless explicitly opted in.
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

// R5: late-bound ingress reference — the control API starts before the
// ingress is constructed, but onRevokeStale only runs on requests (after
// startup completes), so the closure sees the assigned ingress.
let ingressRef: EgressIngress | null = null;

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
      // R5: Hub-startup stale-session revoke — browser sessions plus ingress
      // registrations whose grant hubBootId differs from the Hub's current one.
      onRevokeStale: async (hubBootId: string) => {
        const sessionsClosed = await revokeStaleHubSessions(hubBootId);
        const ingressRevoked = ingressRef?.revokeStaleSessions(hubBootId) ?? 0;
        return sessionsClosed + ingressRevoked;
      },
    });
  } catch {
    logLine({ event: "navigator.start.failed", error: "control api bind failed" });
    process.exit(1);
  }
}

const server = startOrExit(port, token, controlHost, tlsKeyPath, tlsCertPath);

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

const ingress = new EgressIngress({
  host: ingressHost,
  port: ingressPort,
  tlsKeyPath: ingressKeyPath,
  tlsCertPath: ingressCertPath,
  log: logLine,
});
ingressRef = ingress;

let boundIngressPort: number;
try {
  boundIngressPort = await ingress.start();
} catch {
  logLine({ event: "navigator.start.failed", error: "egress ingress bind failed" });
  process.exit(1);
}
setEgressIngress(ingress);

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
  void killAll()
    .catch(() => {})
    .then(() => ingress.stop())
    .catch(() => {})
    .then(() => process.exit(0));
};

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
