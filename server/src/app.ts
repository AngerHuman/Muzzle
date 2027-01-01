import type { Database } from "bun:sqlite";
import { existsSync } from "node:fs";
import type { AdminEvent } from "@muzzle/protocol";
import { OPERATION_LIMITS } from "@muzzle/protocol/operations";
import { SPKI_PIN_RE } from "@muzzle/protocol/wire-shapes";
import {
  type ConfigOverrides,
  isProductionEnv,
  loadConfig,
  rootRuntimeRefusal,
  rootRuntimeWarning,
  type ServerConfig,
} from "./core/config";
import { newRequestId, withAppContext } from "./core/context";
import { assertPrivateArtifactDir, isDatabaseEmpty, openDatabase } from "./core/db";
import { isApiPath, requestIp } from "./core/http/body";
import { type EdgeContext, resolveEdgeContext } from "./core/http/edge";
import { strictCookieMutationBlocked } from "./core/http/origin";
import {
  errorJson,
  errorResponse,
  finalizeResponse,
  preflight,
  withCors,
} from "./core/http/response";
import { Router } from "./core/http/router";
import { clampOpRequestBytes, composeExclaveOps, type ExclaveEventPort } from "./core/ops";
import { policyEpoch } from "./core/policy-epoch";
import type { ProviderRegistry } from "./core/providers/port";
import { createProviderRegistry } from "./core/providers/registry";
import { createSingleFlight } from "./core/providers/singleflight";
import { RateLimiterRegistry } from "./core/ratelimit";
import { requireBunVersion } from "./core/runtime";
import { ensureServerCertificate, type ServerCertificate } from "./core/tls";
import {
  listPendingApprovals,
  projectOperationForAdmin,
  registerApprovalsRoutes,
  StaticCapabilityPolicyEvaluator,
} from "./features/approvals";
import {
  Auth,
  formatPairingCode,
  PAIRING_TTL_MS,
  PairingCodes,
  registerAuthRoutes,
} from "./features/auth";
import {
  BrowserLiveRelay,
  BrowserLiveWsTransport,
  type BrowserPolicyChangeScope,
  BrowserService,
  createBrowserFillMaterializer,
  createBrowserOpsHandler,
  createBrowserTakeoverMaterializer,
  LiveTicketStore,
  NavigatorClient,
  registerBrowserRoutes,
} from "./features/browser";
import {
  BuildQueue,
  createExclaveUpdateOpsHandler,
  registerExclaveRoutes,
} from "./features/exclaves";
import {
  bindingCountsBySource,
  registerExternalRoutes,
  secretKeysForSource,
  syncAllSourcesPresence,
  syncSourcePresence,
  unbindAllForSource,
} from "./features/external";
import { registerHealthRoutes } from "./features/health";
import {
  AdminWsTransport,
  createHubWsHandler,
  ExclaveTcpTransport,
  Hub,
  type SocketData,
} from "./features/hub";
import { pruneOpLogs, registerLogRoutes } from "./features/logs";
import {
  createOperationsOpsHandler,
  expireDueOperations,
  OperationMaterializerRegistry,
  type OperationsServiceDeps,
  pruneOperations,
  revokeExclaveOperations,
  WaiterHub,
} from "./features/operations";
import { countSecrets, importFlatSeedFile, registerSecretRoutes } from "./features/secrets";
import { closeAllOpenSessions, registerSessionRoutes } from "./features/sessions";
import {
  createSourceDirectory,
  createSourceSyncTimer,
  listCredentialRefs,
  loadProviderSlot,
  registerSourceRoutes,
  runSourceSyncPass,
} from "./features/sources";
import { handleStaticRequest } from "./features/static";
import { registerStatsRoutes } from "./features/stats";
import {
  createSudoExecMaterializer,
  createSudoOpsHandler,
  ExecdDistribution,
  ensureSudoSigningKeys,
  isExclaveSudoEnabled,
  isExclaveSudoReady,
  onExclaveRevoked,
  reconcileRevokedSudoGates,
  registerSudoRoutes,
  SUDO_EPHEMERAL_OP_METHODS,
  type SudoServiceDeps,
} from "./features/sudo";
import {
  createSecretMaterializers,
  createVaultOpsHandler,
  provenanceForSecrets,
} from "./features/vault";
import { seedDemo } from "./seed";

export interface MuzzleServer {
  config: ServerConfig;
  db: Database;
  auth: Auth;
  hub: Hub;
  buildQueue: BuildQueue;
  /** Server TLS certificate; pinned into every exclave binary at build time. */
  serverCertificate: ServerCertificate;
  /** Bound exclave TCP (mTLS) port. */
  exclaveTcpPort: number;
  /** The exclave TCP transport; exposes `capRefusals` for tests. */
  exclaveTransport: ExclaveTcpTransport;
  /** The operations service deps (waiter hub included); exposed for tests. */
  operations: OperationsServiceDeps;
  /** POC navigator handles; null when the feature is disabled. Exposed for tests. */
  browserService: BrowserService | null;
  /** HITP Phase 1 PR 4 live-view handles; null when the feature is disabled. Exposed for tests. */
  liveRelay: BrowserLiveRelay | null;
  liveTransport: BrowserLiveWsTransport | null;
  liveTickets: LiveTicketStore;
  server: Bun.Server<SocketData>;
  stop(): Promise<void>;
}

interface AppDeps {
  config: ServerConfig;
  db: Database;
  auth: Auth;
  hub: Hub;
  router: Router;
  adminTransport: AdminWsTransport;
  /** HITP Phase 1 PR 4: the operator live-view WS transport (null when disabled). */
  browserLiveTransport: BrowserLiveWsTransport | null;
}

/**
 * Prints the current pairing code to the server log and rotates it every
 * TTL — and immediately when the banner code is redeemed, so the log never
 * keeps showing a spent code until the timer fires. The operator reads the
 * code from the banner (or `bun run pair`) and types it into the login page.
 * The previous banner code is revoked on each rotation, so only one banner
 * code is live at a time. Returns a stop function that clears the interval
 * (the process must not be kept alive by the timer after shutdown).
 *
 * A live pairing code is a credential: it is printed only on an interactive
 * terminal (0.10.5 RC-1). Non-interactive logs — containers, log
 * aggregation — get a one-time notice pointing at `bun run pair` instead,
 * so a log reader cannot collect a reusable login credential.
 */
function startPairingBanner(pairing: PairingCodes, port: number): () => void {
  let current: string | undefined;
  const interactive = process.stdout.isTTY === true;

  const rotate = () => {
    if (current !== undefined) pairing.revoke(current);
    const issued = pairing.issue();
    current = issued.code;
    if (interactive) {
      const minutes = Math.max(1, Math.round(issued.expiresIn / 60));
      console.log(
        `[muzzle-server] pairing code: ${formatPairingCode(issued.code)} — ` +
          `open http://localhost:${port}/login and enter it (valid ${minutes} min, single use)`,
      );
    }
  };

  rotate();
  if (!interactive) {
    console.log(
      "[muzzle-server] pairing codes are not printed to non-interactive logs; " +
        "run `bun run pair` on the host to mint one (single use)",
    );
  }
  pairing.onConsume = (code) => {
    if (code === current) rotate();
  };
  const timer = setInterval(rotate, PAIRING_TTL_MS);
  return () => {
    clearInterval(timer);
    pairing.onConsume = undefined;
    if (current !== undefined) pairing.revoke(current);
  };
}

/**
 * Runs `fn` in an HTTP request context (API/WS paths and error answers); the
 * guard → route → service pipeline (and error responses) then shares one
 * AsyncLocalStorage store per request, including the resolved edge context
 * (trusted-proxy client IP, secure hop, public host). The response finalizer
 * does NOT rely on this store for the request id — it receives the id
 * explicitly (review follow-up on 0ce5a71f). Long-lived dependencies stay
 * explicit in the composition root.
 */
function runWithRequestContext<T>(
  requestId: string | undefined,
  edge: EdgeContext | undefined,
  fn: () => T,
): T {
  return requestId === undefined ? fn() : withAppContext({ kind: "http", requestId, edge }, fn);
}

interface ServerHandle {
  hub: Hub;
  exclaveTransport: ExclaveTcpTransport;
  server: Bun.Server<SocketData>;
  db: Database;
  stopPairingBanner: () => void;
  stopLogPrune: () => void;
  stopOperationsExpiry: () => void;
  stopAdminWsSweep: () => void;
  stopRateLimitSweep: () => void;
  stopSources: () => void;
  browserService: BrowserService | null;
  /** HITP Phase 1 PR 4 live-view pieces (null when the feature is disabled). */
  liveRelay: BrowserLiveRelay | null;
  liveTransport: BrowserLiveWsTransport | null;
  liveTickets: LiveTicketStore;
}

async function stopMuzzleServer(handle: ServerHandle, flag: { stopped: boolean }): Promise<void> {
  if (flag.stopped) return;
  flag.stopped = true;
  handle.stopPairingBanner();
  handle.stopLogPrune();
  handle.stopSources();
  handle.stopAdminWsSweep();
  handle.stopRateLimitSweep();
  // HITP Phase 1 PR 4: the live-view channels close before the browser
  // sessions teardown (their close events would otherwise race the relay).
  handle.liveTransport?.stop();
  handle.liveRelay?.stop();
  handle.liveTickets.stop();
  // Browser sessions first: their teardown closes navigator contexts (and
  // with them the ingress pools) while the rest of the server is still up.
  await handle.browserService?.stop();
  await handle.exclaveTransport.shutdown();
  // The operations expiry sweeper stops after the transport drain, not
  // before: ops still draining can transition rows, and a timer armed here
  // would fire into the database that closes below.
  handle.stopOperationsExpiry();
  handle.hub.shutdown();
  try {
    await handle.server.stop(true);
  } finally {
    handle.db.close();
  }
}

/**
 * Top-level HTTP composition: CORS, /ws/exclave + /ws/admin, API route table, static fallback.
 * Every response passes the unified finalizer (security headers + request id),
 * including raw `new Response` answers from feature routes and static files.
 */
class MuzzleApp {
  constructor(private readonly deps: AppDeps) {}

  async handle(req: Request, server: Bun.Server<SocketData>): Promise<Response | undefined> {
    const url = new URL(req.url);
    // One request id per request, minted up front: the finalizer stamps it on
    // EVERY response (JSON, raw `new Response`, static, preflight, error) —
    // it is passed explicitly because the finalizer runs outside the
    // request-scoped AsyncLocalStorage store (review follow-up on 0ce5a71f).
    const requestId = newRequestId();

    if (req.method === "OPTIONS") {
      return finalizeResponse(preflight(this.deps.config, req.headers.get("origin")), requestId);
    }

    const isWs = url.pathname.startsWith("/ws");
    const isApi = isApiPath(url.pathname);
    // The edge context is resolved once per request from the socket peer:
    // forwarded headers are honored only when the peer is a trusted proxy.
    const edge =
      isApi || isWs
        ? resolveEdgeContext(req, server.requestIP(req)?.address, this.deps.config.trustProxy)
        : undefined;

    let response: Response | undefined;
    try {
      if (isWs) response = await this.handleWs(url, req, server, requestId, edge);
      else if (isApi) response = await this.handleApi(url, req, server, requestId, edge);
      else response = handleStaticRequest(req, url, this.deps.config);
    } catch (error) {
      response = runWithRequestContext(requestId, edge, () => errorResponse(error));
    }

    // A successful WS upgrade returns undefined: the socket is hijacked.
    return response === undefined
      ? undefined
      : finalizeResponse(withCors(req, response, this.deps.config), requestId);
  }

  private async handleWs(
    url: URL,
    req: Request,
    server: Bun.Server<SocketData>,
    requestId: string | undefined,
    edge: EdgeContext | undefined,
  ): Promise<Response | undefined> {
    // The upgrade itself runs in an HTTP context so early 401/400/429
    // responses carry x-request-id; WS events re-enter the socket's own
    // context inside the hub's WS handler.
    if (url.pathname === "/ws/admin") {
      return runWithRequestContext(requestId, edge, () =>
        this.deps.adminTransport.upgrade(req, server),
      );
    }
    // HITP Phase 1 PR 4: the operator live-view channel
    // (`/ws/browser/sessions/:sessionId/live`). The transport re-validates the
    // session id (DTO) and answers 404 for an unknown/inactive session or a
    // disabled feature; other unknown /ws paths keep the 400 behavior.
    const liveMatch = /^\/ws\/browser\/sessions\/([^/]+)\/live$/.exec(url.pathname);
    if (liveMatch !== null) {
      const transport = this.deps.browserLiveTransport;
      if (transport === null) {
        return runWithRequestContext(requestId, edge, () => errorJson("Not found.", 404));
      }
      let sessionId: string;
      try {
        sessionId = decodeURIComponent(liveMatch[1] ?? "");
      } catch {
        return runWithRequestContext(requestId, edge, () => errorJson("Malformed URL.", 400));
      }
      return runWithRequestContext(requestId, edge, () =>
        transport.upgrade(req, server, sessionId),
      );
    }
    // Exclave channels moved to the dedicated mTLS TCP port (muzzle-tcp-v2).
    if (url.pathname === "/ws/exclave") {
      return runWithRequestContext(requestId, edge, () =>
        errorJson("Exclave channels use the dedicated TCP port, not WebSocket.", 400),
      );
    }
    return runWithRequestContext(requestId, edge, () => errorJson("Unknown WebSocket path.", 400));
  }

  private async handleApi(
    url: URL,
    req: Request,
    server: Bun.Server<SocketData>,
    requestId: string | undefined,
    edge: EdgeContext | undefined,
  ): Promise<Response> {
    const startedAt = performance.now();
    const response = await runWithRequestContext(requestId, edge, () => {
      if (strictCookieMutationBlocked(req, url, this.deps.config.corsOrigins)) {
        return errorJson("Cross-site request blocked.", 403);
      }
      return this.deps.router.handle(req, {
        url,
        ip: edge?.clientIp ?? requestIp(server, req, this.deps.config.trustProxy),
      });
    });
    const ms = (performance.now() - startedAt).toFixed(1);
    // Access log. /api/health is polled by probes and would drown the log.
    if (url.pathname !== "/api/health") {
      console.log(
        `[muzzle-server] ${req.method} ${url.pathname} ${response.status} ${ms}ms req=${requestId}`,
      );
    }
    return response;
  }
}

/**
 * Opens the database, reconciles sessions left open by a crash, optionally
 * seeds data, and starts the HTTP(S) + admin WS server plus the exclave mTLS
 * TCP listener.
 */
export async function startMuzzleServer(overrides: ConfigOverrides = {}): Promise<MuzzleServer> {
  requireBunVersion();
  const config = loadConfig(overrides);
  // 0.10.9 T25: uid-0 gate, before anything opens. A production Hub running
  // as root refuses to start (root reads through every 0600/0700 mode the
  // data layer enforces); dev/test modes and the explicit MUZZLE_ALLOW_ROOT
  // opt-out get a loud warning instead, so a root-run test container keeps
  // working. `process.getuid` is POSIX-only — null (Windows) cannot fire.
  const gate = {
    uid: typeof process.getuid === "function" ? process.getuid() : null,
    production: isProductionEnv(process.env),
    allowRoot: config.allowRoot,
  };
  const rootRefusal = rootRuntimeRefusal(gate);
  if (rootRefusal !== null) throw new Error(rootRefusal);
  const rootWarning = rootRuntimeWarning(gate);
  if (rootWarning !== null) console.warn(rootWarning);
  // 0.10.9 T23: the KEK ring travels with the open — the startup migration
  // re-encrypts plaintext rows (or refuses a keyless/wrong-key open of an
  // encrypted database) and registers the ring on the handle for every
  // repository read/write.
  const db = openDatabase(config.dbPath, { secretKeyRing: config.secretKeyRing });
  try {
    // 0.10.9 T25: built artifacts embed the exclave's client private key, so
    // the artifact directory must be as private as the database directory.
    // Review follow-up: on refusal the freshly opened handle is closed before
    // the error propagates — otherwise the failed start leaks the DB fd (and
    // its WAL sidecars) for the lifetime of the process.
    assertPrivateArtifactDir(config.artifactDir);
  } catch (error) {
    db.close();
    throw error;
  }
  // Sessions left open by a crash are closed before the server accepts traffic.
  closeAllOpenSessions(db, "server_restart");

  if (config.seedFilePath && countSecrets(db) === 0 && existsSync(config.seedFilePath)) {
    try {
      const imported = await importFlatSeedFile(db, config.seedFilePath);
      if (imported > 0) {
        console.log(`[muzzle-server] imported ${imported} secrets from VAULT_SEED_FILE_PATH`);
      }
    } catch (error) {
      console.warn(
        `[muzzle-server] could not import VAULT_SEED_FILE_PATH: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
  }

  if (config.seedDemo && isDatabaseEmpty(db)) {
    await seedDemo(db);
  }
  pruneOpLogs(db);
  // Idempotent 4403 reconcile (F52): a crashed run can leave a revoked
  // exclave with its sudo gate still flagged enabled — close it, scrub its
  // grants and revoke its pendings before the server accepts traffic.
  const reconciledSudo = reconcileRevokedSudoGates(db, new Date().toISOString());
  if (reconciledSudo.length > 0) {
    console.warn(
      `[muzzle-server] sudo reconcile: closed the gate of ${reconciledSudo.length} already-revoked exclave(s): ` +
        reconciledSudo.join(", "),
    );
  }

  const serverCertificate = ensureServerCertificate(config);
  if (serverCertificate.source === "generated") {
    console.warn(
      `[muzzle-server] no MUZZLE_TLS_CERT_PATH/KEY_PATH set: using the self-signed server ` +
        `certificate persisted next to the DB (fingerprint ${serverCertificate.fingerprint}). ` +
        `Exclave binaries pin this cert at build time; configure MUZZLE_TLS_CERT_PATH for production.`,
    );
  }
  // The shared rate-limit registry (0.10.5 RC-1): independent bounded buckets
  // per domain (auth_login, admin_api_auth, auth_pairing, exclave_mtls_auth,
  // execd_download) — no domain shares state with another.
  const rateLimits = new RateLimiterRegistry();
  const auth = new Auth(db, config, rateLimits);
  const pairing = new PairingCodes(rateLimits);
  const providers = createProviderRegistry((id) => loadProviderSlot(db, id, config));
  // T16: the reveal single-flight is epoch-keyed — a policy mutation that
  // lands mid-flight makes the next caller start a fresh execution instead
  // of joining a call that began under stale policy.
  const revealFlight = createSingleFlight({ epoch: () => policyEpoch.current() });

  // Sudo wiring (step 1.5a2). The grant signer is built first; the
  // `hub ↔ exclaveTransport ↔ sudoOps` cycle is broken with deferred
  // objects: the sudo deps reach `hub`/`exclaveTransport` through closures
  // that resolve at call time, so the composition root can build everything
  // in one pass without a forward-declared ops handler.
  const sudoSigner = ensureSudoSigningKeys(config);
  let hub: Hub;
  let exclaveTransport: ExclaveTcpTransport;
  // HITP Phase 1 PR 3: declared before the operations deps so the
  // onOperationCancelled hook closure can reach the browser service (built
  // later in this same pass) at call time.
  let browserService: BrowserService | null = null;
  // HITP Phase 1 PR 4: the live-view relay/transport are declared here so the
  // BrowserService lifecycle hook (wired at construction, below) can reach
  // them at call time; they are built right after the service.
  let liveRelay: BrowserLiveRelay | null = null;
  let liveTransport: BrowserLiveWsTransport | null = null;
  const liveTickets = new LiveTicketStore();
  const adminEvents = { broadcast: (event: AdminEvent) => hub?.broadcast(event) };
  const eventPort: ExclaveEventPort = {
    sendEvent: (id, kind, payload) => exclaveTransport?.sendEvent(id, kind, payload) ?? null,
  };

  // 0.10.0 PR 1/2: the unified operations plane, built BEFORE the capability
  // adapters that plug into it. The waiter hub is in-process only (a Hub
  // restart drops waiters; active rows follow their normal expires_at — no
  // boot sweep, no hub_restarted status). PR 2 adds the materializer registry
  // (the sudo/secrets claim materializers register here) and the admin event
  // plane (operation.created/updated reach the console through the same bus
  // the sudo deps use).
  const operationsHub = new WaiterHub();
  const operationMaterializers = new OperationMaterializerRegistry();
  const operationsDeps: OperationsServiceDeps = {
    db,
    config,
    hub: operationsHub,
    materializers: operationMaterializers,
    adminEvents,
    projectOperation: (row) => projectOperationForAdmin(db, row),
    // HITP Phase 1 PR 3: a wire operations.cancel of a browser.takeover
    // operation releases the live takeover state (the row is already
    // cancelled; the hook only clears in-memory state and the navigator
    // side). Resolves the service at call time — it is built later in this
    // same composition pass.
    onOperationCancelled: (snapshot) => {
      if (snapshot.kind === "browser.takeover") {
        browserService?.releaseTakeoverForCancelledOperation(snapshot.operationId);
      }
    },
  };
  const operationsOps = createOperationsOpsHandler(operationsDeps);

  const sudoDeps: SudoServiceDeps = {
    db,
    config,
    signer: sudoSigner,
    eventPort,
    adminEvents,
    operations: operationsDeps,
    policyEvaluator: new StaticCapabilityPolicyEvaluator(),
  };
  // The sudo.exec claim materializer: pre-consume TOCTOU gate re-checks, then
  // the post-consume fresh-jti grant mint (grants are never stored).
  operationMaterializers.register(createSudoExecMaterializer(sudoDeps));
  // The secret.plain / secret.inject claim materializers (two-phase reveal).
  for (const materializer of createSecretMaterializers({
    db,
    registry: providers,
    flight: revealFlight,
  })) {
    operationMaterializers.register(materializer);
  }
  // Execd distribution, built before the ops handler so the sudo deps can
  // carry it; its defense-in-depth check re-reads the live gate state at
  // validate/consume time (a token minted before a revoke/disable dies).
  const execdDist = new ExecdDistribution({
    config,
    isExclaveAllowed: (exclaveId) => isExclaveSudoEnabled(sudoDeps, exclaveId),
  });
  sudoDeps.execdDist = execdDist;
  // One shared op-rate window: `composeExclaveOps` applies a single
  // `opsLimit / opsWindowMs` window across the composed handlers, so
  // `sudo.*` spends from the same budget as `secrets.*` — except methods a
  // handler isolates via `methodRateLimits` (`update.fetch`, below).
  // PR 2: the vault handler carries the approval plane (operations deps +
  // policy evaluator) for the require_approval secrets path.
  const vaultOps = createVaultOpsHandler(db, config, providers, revealFlight, {
    operations: operationsDeps,
    evaluator: new StaticCapabilityPolicyEvaluator(),
  });
  const sudoOps = createSudoOpsHandler(sudoDeps);
  // Self-update rides the same ops plane: the mTLS certificate already names
  // the exclave, so `update.fetch` needs no id and cannot reach another one.
  const updateOps = createExclaveUpdateOpsHandler(db, config);

  // POC navigator (ticket bafyreidgqeofsc7w2jhe5ttbykb4xfzcrhpkdqfbcyy6mikb6hm5usqbpm).
  // A configured MUZZLE_NAVIGATOR_URL is itself the enable signal — there is
  // no separate master switch. Absent URL: the handler advertises no
  // browser.* capability and answers browser_disabled (fail-closed). Present
  // URL but missing its mandatory pieces (token, egress ingress endpoint +
  // SPKI pins) fails startup loudly instead of failing at op time.
  if (config.navigatorUrl) {
    const navigatorUrl = config.navigatorUrl;
    const navigatorToken = config.navigatorToken;
    const missing: string[] = [];
    if (!navigatorToken) missing.push("MUZZLE_NAVIGATOR_TOKEN");
    if (!config.browserEgressIngressHost) missing.push("MUZZLE_BROWSER_EGRESS_INGRESS_HOST");
    if (config.browserEgressIngressSpkiPins.length === 0) {
      missing.push("MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PINS");
    }
    if (missing.length > 0 || !navigatorToken) {
      throw new Error(
        `MUZZLE_NAVIGATOR_URL is configured but ${missing.join(", ")} is missing (see docs/design/navigator.md)`,
      );
    }
    // Fail startup loudly on malformed pins — a bad pin would otherwise
    // only surface as a fatal pin mismatch on every exclave dial.
    for (const pin of config.browserEgressIngressSpkiPins) {
      if (!SPKI_PIN_RE.test(pin)) {
        throw new Error(
          `MUZZLE_NAVIGATOR_URL requires well-formed SPKI pins (sha256/<base64>), got: ${pin}`,
        );
      }
    }
    // Fail-closed control-channel transport: with insecure mode off, the
    // bearer token (revoke-stale, health, fill_secret) must never travel over
    // plaintext HTTP or unpinned HTTPS. Refuse startup here, before the
    // service sends its first authenticated request.
    if (!config.browserAllowInsecureNavigator) {
      if (!navigatorUrl.startsWith("https://")) {
        throw new Error(
          "MUZZLE_NAVIGATOR_URL must be https:// " +
            "(MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR=1 is for local development only)",
        );
      }
      if (!config.navigatorCaCert) {
        throw new Error(
          "MUZZLE_NAVIGATOR_URL requires MUZZLE_NAVIGATOR_CA_CERT (pinned CA for the " +
            "navigator control channel) unless MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR=1",
        );
      }
      let caReadable = false;
      try {
        caReadable = (await Bun.file(config.navigatorCaCert).arrayBuffer()).byteLength > 0;
      } catch {
        caReadable = false;
      }
      if (!caReadable) {
        throw new Error(
          `MUZZLE_NAVIGATOR_CA_CERT is missing or unreadable: ${config.navigatorCaCert}`,
        );
      }
    }
    browserService = new BrowserService({
      config,
      db,
      // HITP Phase 1 PR 3: the takeover state machine drives the operations
      // plane (creation, expiry extension, release decision, cancel,
      // expiry/failure transitions) through these deps.
      operations: operationsDeps,
      navigator: new NavigatorClient(navigatorUrl, navigatorToken, 60_000, {
        caCertPath: config.navigatorCaCert,
        allowInsecure: config.browserAllowInsecureNavigator,
      }),
      // HITP Phase 1 PR 4: the lifecycle hook fans takeover transitions out to
      // the /ws/admin broadcast (browser.takeover.updated) and the live
      // subscribers (takeover_state), and tears the live-view state down when
      // a session closes or is terminated. Metadata only — the projection
      // carries no lease ids, input, pixels or tickets.
      onLifecycle: (event, session) => {
        if (event === "session.takeover") {
          const projection = browserService?.takeoverProjection(session) ?? null;
          if (projection !== null) {
            adminEvents.broadcast({
              type: "browser.takeover.updated",
              takeover: {
                sessionId: session.sessionId,
                status: projection.status,
                operationId: projection.operationId,
                reason: projection.reason,
                claimedBy: projection.claimedBy,
                expiresAt: projection.expiresAt,
              },
            });
          }
          liveRelay?.handleTakeoverEvent(session);
          return;
        }
        if (event === "session.close" || event === "session.terminated") {
          liveTickets.revokeSession(session.sessionId);
          liveRelay?.handleSessionEnded(session.sessionId);
        }
      },
    });
    // HITP Phase 1 PR 4: the live-view relay and its WS transport.
    liveRelay = new BrowserLiveRelay({
      navigator: browserService.navigator,
      service: browserService,
    });
    liveTransport = new BrowserLiveWsTransport({
      auth,
      service: browserService,
      relay: liveRelay,
      tickets: liveTickets,
      corsOrigins: config.corsOrigins,
      trustProxy: config.trustProxy,
    });
  }
  // 0.10.0 PR 3: the secret.browser claim materializer — an approved fill
  // executes on the Hub at operations.claim time (two-phase contract:
  // pre-consume TOCTOU re-checks, atomic consume, post-consume provider
  // reveal + navigator fill). Registered only when the browser feature is
  // enabled; a secret.browser operation can only be created through
  // browser.fill_secret, which is disabled without a service, so the absent
  // registration is unreachable in practice and fails closed
  // (operation_unsupported, row not burned) if it ever happened.
  if (browserService !== null) {
    operationMaterializers.register(
      createBrowserFillMaterializer({
        db,
        service: browserService,
        registry: providers,
        flight: revealFlight,
      }),
    );
    // HITP Phase 1 PR 3: the browser.takeover claim materializer — a
    // released takeover claims VALUE-FREE release metadata (sessionId,
    // releasedBy, releasedAt); control was already released before the row
    // became ready, so there is no pre-consume re-verification.
    operationMaterializers.register(createBrowserTakeoverMaterializer());
  }
  // PR 3: the browser handler carries the approval plane (operations deps +
  // policy evaluator) for the require_approval secrets path.
  const browserOps = createBrowserOpsHandler(db, config, browserService, providers, revealFlight, {
    operations: operationsDeps,
    evaluator: new StaticCapabilityPolicyEvaluator(),
  });
  // Forced termination of browser sessions on browser-relevant policy or
  // credential changes (secret/source/binding edits, exclave revoke/delete/
  // credential rotation), plus the Phase 1 persistent-profile cascade (the
  // scope's secretKey/sourceId/exclaveId fields revoke the profiles that
  // used the affected material). No-op when the browser feature is disabled.
  // Failures are logged, never thrown into the request path — the policy
  // change itself already landed; terminateForPolicyChange always tears down
  // the Hub-side registry entry (fail-closed locally), and the navigator
  // close inside it is best-effort.
  const terminateBrowserSessions = async (
    scope: BrowserPolicyChangeScope,
    reason: string,
  ): Promise<void> => {
    if (!browserService) return;
    try {
      const closed = await browserService.terminateForPolicyChange(scope, reason);
      if (closed > 0) {
        console.log(
          `[muzzle-server] browser policy change (${reason}): terminated ${closed} session(s)` +
            (scope.exclaveId ? ` for exclave ${scope.exclaveId}` : " (global scope)"),
        );
      }
    } catch (error) {
      console.warn(
        `[muzzle-server] browser session termination failed (${reason}): ` +
          (error instanceof Error ? error.message : String(error)),
      );
    }
  };
  const ops = composeExclaveOps([vaultOps, sudoOps, updateOps, browserOps, operationsOps], config);
  // PR 2: the hub's admin bus projects the pending-approvals queue into every
  // snapshot through the approvals feature.
  const approvalsDeps = { db, operations: operationsDeps };
  hub = new Hub(
    db,
    config,
    {
      listPendingApprovals: (limit) => listPendingApprovals(approvalsDeps, limit),
    },
    // HITP Phase 1 PR 4: the active-takeover count rides the admin snapshot.
    () => browserService?.activeTakeoverCount() ?? 0,
  );
  exclaveTransport = new ExclaveTcpTransport({
    auth,
    db,
    hub,
    serverCertPem: serverCertificate.certPem,
    serverKeyPem: serverCertificate.keyPem,
    host: config.exclaveTcpHost,
    port: config.exclaveTcpPort,
    // The inbound exclave->Hub direction stays bounded by the Op REQUEST
    // wire cap (128 KiB) even though the config knob defaults to the larger
    // result cap — the request DoS boundary does not grow.
    maxOpFrameBytes: clampOpRequestBytes(config.opsFrameBytes),
    sessionStaleMs: config.sessionStaleMs,
    maxConnections: config.exclaveMaxConnections,
    maxPerIp: config.exclaveMaxPerIp,
    config,
    ops,
    // The one-shot mint rides the ephemeral pre-HELLO path (no slot, no 4409 conflict).
    ephemeralOps: SUDO_EPHEMERAL_OP_METHODS,
    resolveSudoEnabled: (exclaveId) => isExclaveSudoReady(sudoDeps, exclaveId),
  });
  const adminTransport = new AdminWsTransport({
    auth,
    notifications: hub,
    corsOrigins: config.corsOrigins,
    trustProxy: config.trustProxy,
  });
  const buildQueue = new BuildQueue(2);
  const router = new Router();

  registerHealthRoutes(router, { config });
  registerAuthRoutes(router, { auth, pairing, corsOrigins: config.corsOrigins });
  registerSecretRoutes(router, {
    db,
    auth,
    events: hub,
    enrichRecords: (ids) => provenanceForSecrets(db, ids),
    onBrowserPolicyChanged: terminateBrowserSessions,
  });
  registerSourceRoutes(router, {
    db,
    auth,
    events: hub,
    registry: providers,
    bindingCounts: () => bindingCountsBySource(db),
    onForceUnbind: (sourceId) => unbindAllForSource(db, sourceId),
    // Snapshot the bound secret keys for the force-delete profile cascade
    // (the delete removes the secret_bindings rows before the cascade runs).
    sourceSecretKeys: (sourceId) => secretKeysForSource(db, sourceId),
    // A probe that unlocks a source also reconciles its items immediately,
    // instead of waiting for the next periodic pass. T16: a reconcile that
    // changed bindings notifies the browser-policy hook (and bumps the
    // policy epoch) through syncSourcePresence.
    onProbeOk: async (sourceId) => {
      await syncSourcePresence(
        db,
        createSourceDirectory(db),
        sourceId,
        providers,
        terminateBrowserSessions,
      );
    },
    onBrowserPolicyChanged: terminateBrowserSessions,
  });
  registerExternalRoutes(router, {
    db,
    auth,
    events: hub,
    registry: providers,
    sources: createSourceDirectory(db),
    onBrowserPolicyChanged: terminateBrowserSessions,
  });
  registerSessionRoutes(router, { db, auth });
  // Phase 1 Web-UI artifact relay + HITP Phase 1 PR 4 operator live-view
  // admin surfaces (browser feature): operator-authenticated routes.
  // Registered unconditionally; the handlers fail-close to 404 when the
  // feature is off.
  registerBrowserRoutes(router, {
    auth,
    service: browserService,
    config,
    tickets: liveTickets,
    viewerCount: (sessionId) => liveRelay?.viewerCount(sessionId) ?? 0,
  });
  registerLogRoutes(router, { db, auth });
  // PR 2: the admin approvals surface (list / detail / decide).
  registerApprovalsRoutes(router, { db, auth, config, operations: operationsDeps });
  registerStatsRoutes(router, {
    db,
    auth,
    connectedExclaves: () => hub.connectedExclaveCount(),
  });

  const app = new MuzzleApp({
    config,
    db,
    auth,
    hub,
    router,
    adminTransport,
    browserLiveTransport: liveTransport,
  });
  // ensureServerCertificate already read both files (readKeyPair); passing the
  // contents avoids Bun re-reading them from disk.
  const tls =
    config.tlsCertPath && config.tlsKeyPath
      ? { cert: serverCertificate.certPem, key: serverCertificate.keyPem }
      : undefined;

  let server: Bun.Server<SocketData>;
  try {
    server = Bun.serve<SocketData>({
      port: config.port,
      // Loopback by default (0.10.5 RC-1): the admin console is not reachable
      // from the network unless the operator explicitly sets MUZZLE_HTTP_HOST.
      hostname: config.host,
      tls,
      fetch: (req, socketServer) => app.handle(req, socketServer),
      websocket: createHubWsHandler({
        admin: adminTransport,
        browserLive: liveTransport ?? undefined,
      }),
      error(error) {
        console.error(`[muzzle-server] unhandled server error: ${error.message}`);
        // No request pipeline ran here, so the id is minted for the header.
        return finalizeResponse(errorJson("Internal server error.", 500), newRequestId());
      },
    });
  } catch (error) {
    hub.shutdown();
    db.close();
    throw error;
  }

  // The exclave channel: dedicated TCP listener with mutual TLS. Started after
  // the HTTP server so a bind failure shuts everything down cleanly.
  let exclaveTcpPort: number;
  try {
    exclaveTcpPort = await exclaveTransport.start();
  } catch (error) {
    await exclaveTransport.shutdown();
    hub.shutdown();
    void server.stop(true);
    db.close();
    throw error;
  }
  console.log(
    `[muzzle-server] exclave mTLS TCP listener on ${config.exclaveTcpHost}:${exclaveTcpPort}`,
  );

  const stopPairingBanner = startPairingBanner(pairing, server.port ?? config.port);
  // The operations expiry sweeper (0.10.0 PR 1): every 15 s, active rows past
  // their expires_at become expired and their waiters wake. unref()'d so it
  // never keeps the process alive, and stopped cleanly on shutdown (below).
  const operationsExpiryTimer = setInterval(() => {
    try {
      expireDueOperations(operationsDeps);
    } catch (error) {
      console.warn(
        `[muzzle-server] operations expiry sweep failed: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
  }, OPERATION_LIMITS.sweeperIntervalMs);
  operationsExpiryTimer.unref?.();
  // Admin WS session sweep (0.10.5 RC-1): on the heartbeat interval, close
  // admin channels whose session expired — logout revocation closes them
  // immediately through the Auth event; this catches silent expiry. HITP
  // Phase 1 PR 4: the same sweep covers the browser-live channels.
  const adminWsSweepTimer = setInterval(() => {
    try {
      adminTransport.sweepExpiredSessions();
      liveTransport?.sweepExpiredSessions();
    } catch (error) {
      console.warn(
        `[muzzle-server] admin WS session sweep failed: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
  }, config.heartbeatIntervalMs);
  adminWsSweepTimer.unref?.();
  // Rate-limit registry sweep (0.10.5 RC-1): dead keys (one-off failures from
  // rotating addresses) are dropped periodically so the bounded domain maps
  // never pile up until restart.
  const rateLimitSweepTimer = setInterval(() => {
    try {
      rateLimits.sweep();
    } catch (error) {
      console.warn(
        `[muzzle-server] rate-limit sweep failed: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
  }, 60_000);
  rateLimitSweepTimer.unref?.();
  const logPruneTimer = setInterval(
    () => {
      pruneOpLogs(db);
      // 0.10.0 PR 1: the operations retention prune — TERMINAL rows only,
      // active rows are never pruned (they expire through their own TTL).
      // PR 2: the sudo_executions projection cascades ON DELETE CASCADE, so
      // this single prune reaps the sudo audit history too.
      const prunedOperations = pruneOperations(operationsDeps);
      if (prunedOperations > 0) {
        console.log(
          `[muzzle-server] pruned ${prunedOperations} terminal operation row(s) past the retention window`,
        );
      }
    },
    5 * 60 * 1000,
  );
  logPruneTimer.unref?.();

  // Exclave routes are registered after the TCP listener is bound so builds
  // embed the real exclave port, not the configured (possibly ephemeral) one.
  registerExclaveRoutes(router, {
    config,
    db,
    auth,
    buildQueue,
    runtime: hub,
    serverCertificate,
    exclaveTcpPort,
    sourceCredentialNames: () => listCredentialRefs(db),
    // The 4403 cascade: a soft revoke closes the sudo gate and scrubs the
    // exclave's grants. Injected here — exclaves never imports sudo.
    // 0.10.0 PR 1: the same revoke cancels the exclave's active operations
    // (status revoked) in one transaction and wakes their waiters after the
    // commit. Legacy sudo revocation behavior is unchanged.
    onRevoked: (id) => {
      onExclaveRevoked(sudoDeps, id);
      try {
        revokeExclaveOperations(operationsDeps, id);
      } catch (error) {
        // The cascade must never take the revoke route down with it (F52).
        console.warn(
          `[muzzle-server] operations revocation cascade failed for exclave "${id}": ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      }
    },
    // 0.10.0 PR 1: a hard delete revokes the exclave's active operations too
    // (the rows carry no FK and outlive the exclave). Operations only — the
    // legacy sudo cascade stays on the soft-revoke path.
    onDeleted: (id) => {
      try {
        revokeExclaveOperations(operationsDeps, id);
      } catch (error) {
        console.warn(
          `[muzzle-server] operations delete cascade failed for exclave "${id}": ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      }
    },
    // Revoke/delete/credential-rotation terminate the exclave's browser
    // sessions (the route names the scope; fleet updates use global scope).
    onBrowserPolicyChanged: terminateBrowserSessions,
  });

  // Execd distribution downloads the public `execd-v*` release from GitHub
  // instead of building locally; the instance was built above.
  registerSudoRoutes(router, { db, auth, config, sudo: sudoDeps, execdDist, presence: hub });

  const stopFlag = { stopped: false };

  /**
   * Presence reconcile for the periodic pass. The facts it reports are logged
   * here, where they are assembled: a binding the source stopped reporting (or
   * a source that failed to answer at all) leaves no other trace, and the
   * timer only knows that the hook resolved.
   */
  const reconcilePresence = async (registry: ProviderRegistry): Promise<undefined> => {
    if (stopFlag.stopped) return undefined;
    // T16: a pass that changed bindings notifies the browser-policy hook and
    // bumps the policy epoch through syncAllSourcesPresence.
    const presence = await syncAllSourcesPresence(
      db,
      createSourceDirectory(db),
      registry,
      terminateBrowserSessions,
    );
    if (presence.failed > 0 || presence.missing > 0) {
      console.warn(
        `[muzzle-server] presence: ${presence.checked} reconciled, ` +
          `${presence.failed} sources failed, ${presence.missing} bindings not reported`,
      );
    }
    return undefined;
  };

  const sourceSync = createSourceSyncTimer({
    db,
    registry: providers,
    config,
    afterPass: () => reconcilePresence(providers),
  });
  void runSourceSyncPass(db, providers)
    .then(async (report) => {
      if (stopFlag.stopped) return;
      const presence = await syncAllSourcesPresence(
        db,
        createSourceDirectory(db),
        providers,
        terminateBrowserSessions,
      );
      if (report.checked === 0 && presence.checked === 0) return;
      console.log(
        `[muzzle-server] sources: ${report.checked} checked, ` +
          `${report.degraded} degraded; ` +
          `bindings: ${presence.checked} reconciled, ${presence.failed} sources failed` +
          (presence.missing > 0 ? `, ${presence.missing} no longer reported` : ""),
      );
    })
    .catch((error: unknown) => {
      if (stopFlag.stopped) return;
      console.warn(
        `[muzzle-server] source boot pass failed: ${error instanceof Error ? error.message : String(error)}`,
      );
    });

  // Start the browser service last: every construction step above can throw,
  // and a startup failure must not leave its idle/health timers (or the
  // revoke-stale call) running against a half-built server.
  browserService?.start();
  if (browserService) {
    console.log(
      `[muzzle-server] browser egress grant endpoint ${config.browserEgressIngressHost}:${config.browserEgressIngressPort}`,
    );
  }

  return {
    config,
    db,
    auth,
    hub,
    buildQueue,
    serverCertificate,
    exclaveTcpPort,
    exclaveTransport,
    operations: operationsDeps,
    browserService,
    liveRelay,
    liveTransport,
    liveTickets,
    server,
    stop: () =>
      stopMuzzleServer(
        {
          hub,
          exclaveTransport,
          server,
          db,
          stopPairingBanner,
          stopLogPrune: () => clearInterval(logPruneTimer),
          stopAdminWsSweep: () => clearInterval(adminWsSweepTimer),
          stopRateLimitSweep: () => clearInterval(rateLimitSweepTimer),
          stopOperationsExpiry: () => {
            clearInterval(operationsExpiryTimer);
            // Hub shutdown drops the in-memory waiters (they resolve with a
            // benign wake); the rows themselves are untouched and follow
            // their normal TTL on the next boot.
            operationsHub.dropAll();
          },
          stopSources: () => {
            sourceSync.stop();
            providers.dispose();
          },
          browserService,
          liveRelay,
          liveTransport,
          liveTickets,
        },
        stopFlag,
      ),
  };
}
