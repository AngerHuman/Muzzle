import {
  DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT,
  DEFAULT_PROFILE_STORE_QUOTAS,
} from "@muzzle/protocol/vocabulary";
import { ArtifactStore } from "./artifact-store";
import { startControlApi } from "./control-api";
import { EgressIngress } from "./egress-ingress";
import { envControlHost, envControlToken, envOptionalPath, envPort, envQuota } from "./env";
import { resolveNavigatorKnobEnv } from "./env-knobs";
import { startPidsGauge } from "./pids-gauge";
import { ProfileStore } from "./profile-store";
import { SessionService } from "./session-service";
import { CAMOUCAT_ENTRY, logLine } from "./sessions";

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
 *   NAVIGATOR_PROFILES_DIR             persistent profile volume root (Phase 1;
 *                                     unset ⇒ profile opens fail closed with
 *                                     profile_storage_disabled)
 *   NAVIGATOR_BROWSER_VERSION          browser version stamped into saved
 *                                     profiles' meta.json (set by the
 *                                     entrypoint from the build's version.json)
 *   NAVIGATOR_PROFILE_QUOTA_BYTES / NAVIGATOR_PROFILE_QUOTA_INODES
 *                                     per-profile byte/inode caps enforced at
 *                                     commit (0.10.9 T31; defaults 512 MiB /
 *                                     65536 entries; 0 disables)
 *   NAVIGATOR_PROFILES_QUOTA_BYTES / NAVIGATOR_PROFILES_QUOTA_INODES
 *                                     store-wide byte/inode caps (defaults
 *                                     8 GiB / 1048576 entries; 0 disables)
 *   NAVIGATOR_PROFILE_STAGING_TTL_SECONDS
 *                                     orphan staging/commit-temp reclamation
 *                                     TTL (default 3600; 0 disables)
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
 * The env DTOs and parsing helpers live in ./env (unit-testable; decorator
 * order is TC39 bottom-up there: IsString -> Trim -> IsBlankAsAbsent ->
 * CoerceNumber -> IsInt -> Min/Max, so a blank port reads as absent and
 * takes the fallback instead of coercing to 0).
 */

const token = envControlToken(process.env.NAVIGATOR_CONTROL_TOKEN);
if (token === null) {
  logLine({ event: "navigator.start.failed", error: "NAVIGATOR_CONTROL_TOKEN is required" });
  process.exit(1);
}

// Browser child launch configuration. The entrypoint exports these when
// it prepares the uid-split wrapper; local development leaves them unset and
// the launcher uses its default executable with the scrubbed allowlist env.
// Applied to the SessionService below (after construction) — nothing reads
// the launch config before the first openSession.
const browserExecutablePath = envOptionalPath(process.env.NAVIGATOR_BROWSER_EXECUTABLE_PATH);
const browserHome = envOptionalPath(process.env.NAVIGATOR_BROWSER_HOME);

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
const ingressPort = envPort(
  process.env.NAVIGATOR_EGRESS_INGRESS_PORT,
  DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT,
);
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

// Startup order: the ingress binds BEFORE the control API server starts, so
// /health can never answer 200 while the ingress is unconfigured. The
// SessionService is constructed only after the ingress is live and the
// ProfileStore init has settled (below), so every injected dependency is
// final before the control API serves its first request. openSession already
// refuses to run without an ingress (fail-closed), so this ordering makes
// the whole surface consistent from the first request the control API serves.
// Session-scoped RAM artifact store for binary media (screenshots + recordVideo
// .webm): hard per-session quota (~25 MiB), short artifact expiry, wiped on session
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

// --- Persistent browser profiles (Phase 1) -----------------------------------
// NAVIGATOR_PROFILES_DIR points at the dedicated persistent volume (compose:
// the navigator-profiles named volume at /var/lib/navigator/profiles). When
// unset, profile-bound opens fail closed with profile_storage_disabled —
// ephemeral sessions are unaffected. NAVIGATOR_BROWSER_VERSION (exported by
// docker-entrypoint.sh from the camoucat build's version.json) is the version
// stamped into every saved profile's meta.json; a mismatch on restore makes
// the profile profile_unrestorable. Empty skips the version check (local dev).
// Staging leftovers from a hard crash are wiped at startup — but commit temp
// dirs (.new-* / .old-*) are RECOVERED first (profile-store wipeStaging): a
// crash between the commit renames leaves the only saved bytes there, and
// recovering them avoids silent profile loss. The Hub's startup gc-profiles
// call additionally removes orphaned saved profiles.
const profilesDir = envOptionalPath(process.env.NAVIGATOR_PROFILES_DIR);
const browserVersion = envOptionalPath(process.env.NAVIGATOR_BROWSER_VERSION) ?? "";
let profileStore: ProfileStore | null = null;
if (profilesDir !== undefined) {
  try {
    // 0.10.9 (T31) quotas: env-resolved through the @muzzle/validator DTOs in
    // ./env (absent/blank/junk reads as the ProfileStore default — a
    // malformed value never disables a cap; explicit "0" is the documented
    // opt-out). The TTL knob is seconds in the env, ms in the store.
    const store = new ProfileStore({
      rootDir: profilesDir,
      browserVersion,
      log: logLine,
      quotas: {
        profileBytes: envQuota(
          process.env.NAVIGATOR_PROFILE_QUOTA_BYTES,
          DEFAULT_PROFILE_STORE_QUOTAS.profileBytes,
        ),
        profileInodes: envQuota(
          process.env.NAVIGATOR_PROFILE_QUOTA_INODES,
          DEFAULT_PROFILE_STORE_QUOTAS.profileInodes,
        ),
        storeBytes: envQuota(
          process.env.NAVIGATOR_PROFILES_QUOTA_BYTES,
          DEFAULT_PROFILE_STORE_QUOTAS.storeBytes,
        ),
        storeInodes: envQuota(
          process.env.NAVIGATOR_PROFILES_QUOTA_INODES,
          DEFAULT_PROFILE_STORE_QUOTAS.storeInodes,
        ),
        stagingTtlMs:
          envQuota(
            process.env.NAVIGATOR_PROFILE_STAGING_TTL_SECONDS,
            DEFAULT_PROFILE_STORE_QUOTAS.stagingTtlMs / 1000,
          ) * 1000,
      },
    });
    store.wipeStaging();
    profileStore = store;
    logLine({ event: "navigator.profiles_enabled", rootDir: profilesDir });
  } catch (err) {
    // Fail closed: a profile volume that cannot be initialized disables
    // profile opens (profile_storage_disabled) but never prevents the
    // navigator from serving ephemeral sessions.
    logLine({
      event: "navigator.profiles_disabled",
      error: err instanceof Error ? err.message : String(err),
    });
  }
}

// --- Session service (constructor-injected, ticket 6f274) -------------------
// Owns the mutable session/in-flight/recording/media registries and the
// injected egress ingress / artifact store / profile store. Constructed only
// now — after the ingress is live and the ProfileStore init has settled — so
// every dependency is final before the control API serves its first request.
const service = new SessionService({
  egressIngress: ingress,
  artifactStore,
  profileStore,
});
service.configureBrowserLaunch({
  ...(browserExecutablePath !== undefined ? { executablePath: browserExecutablePath } : {}),
  ...(browserHome !== undefined ? { home: browserHome } : {}),
});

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
      service,
      ...(keyPath !== undefined ? { tlsKeyPath: keyPath } : {}),
      ...(certPath !== undefined ? { tlsCertPath: certPath } : {}),
      // Hub-startup stale-session revoke — browser sessions plus ingress
      // registrations whose grant hubBootId differs from the Hub's current
      // one. The ingress is already constructed and started at this point,
      // so the closure captures it directly (no late-bound reference).
      onRevokeStale: async (hubBootId: string) => {
        const sessionsClosed = await service.revokeStaleHubSessions(hubBootId);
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

// cgroup pids pressure gauge (round-2 zombie-pid finding): advisory
// visibility when the process count approaches the container's pids_limit.
// Reaping itself lives at the container layer (compose init: true / the
// entrypoint's tini wrap); the gauge only logs. Silent outside a
// cgroup-limited container.
const stopPidsGauge = startPidsGauge(logLine);

let shuttingDown = false;
const shutdown = (signal: string): void => {
  if (shuttingDown) return;
  shuttingDown = true;
  logLine({ event: "navigator.shutdown", signal });
  void (async () => {
    // Shutdown order mirrors teardownSession in session-service.ts and cannot
    // deadlock: stop the control API first so no new request races the
    // shutdown, then stop the ingress — ingress.stop() revokes every
    // session, killing the READY pools and the active streams the
    // per-session loopback proxies may be waiting on — and only then
    // killAll() waits on the proxy/context/browser closes. With every
    // stream already dead, those closes cannot block on an active CONNECT
    // tunnel, and each wait inside killAll is bounded regardless. The
    // ingress revokes inside killAll's per-session teardown are no-ops
    // against the stopped ingress (its session registry is already empty).
    server.stop();
    stopPidsGauge();
    await ingress.stop().catch(() => {});
    await service.killAll().catch(() => {});
    process.exit(0);
  })();
};

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
