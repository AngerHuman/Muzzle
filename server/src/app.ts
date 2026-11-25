import type { Database } from "bun:sqlite";
import { existsSync } from "node:fs";
import { type ConfigOverrides, loadConfig, type ServerConfig } from "./core/config";
import { newRequestId, withAppContext } from "./core/context";
import { serializeCookie } from "./core/cookies";
import { isDatabaseEmpty, openDatabase } from "./core/db";
import { isApiPath, requestIp } from "./core/http/body";
import { errorJson, errorResponse, preflight, withCors } from "./core/http/response";
import { Router } from "./core/http/router";
import {
  Auth,
  handlePairingLink,
  PairingCodes,
  registerAuthRoutes,
  SESSION_COOKIE,
  SESSION_TTL_SECONDS,
} from "./features/auth";
import { BuildQueue, registerEnclaveRoutes } from "./features/enclaves";
import { registerHealthRoutes } from "./features/health";
import {
  AdminWsTransport,
  createHubWsHandler,
  EnclaveWsTransport,
  Hub,
  type SocketData,
} from "./features/hub";
import {
  countSecrets,
  createSecretsOpsHandler,
  importFlatSeedFile,
  registerSecretRoutes,
} from "./features/secrets";
import { closeAllOpenSessions, registerSessionRoutes } from "./features/sessions";
import { handleStaticRequest } from "./features/static";
import { registerStatsRoutes } from "./features/stats";
import { seedDemo } from "./seed";

export interface MuzzleServer {
  config: ServerConfig;
  db: Database;
  auth: Auth;
  hub: Hub;
  buildQueue: BuildQueue;
  server: Bun.Server<SocketData>;
  stop(): Promise<void>;
}

interface AppDeps {
  config: ServerConfig;
  db: Database;
  auth: Auth;
  pairing: PairingCodes;
  hub: Hub;
  router: Router;
  enclaveTransport: EnclaveWsTransport;
  adminTransport: AdminWsTransport;
}

/**
 * Runs `fn` in an HTTP request context when an id was minted (API/WS paths);
 * a no-op for static requests. The guard → route → service pipeline (and
 * error responses) then shares one AsyncLocalStorage store per request.
 * Long-lived dependencies stay explicit in the composition root.
 */
function runWithRequestContext<T>(requestId: string | undefined, fn: () => T): T {
  return requestId === undefined ? fn() : withAppContext({ kind: "http", requestId }, fn);
}

interface ServerHandle {
  hub: Hub;
  server: Bun.Server<SocketData>;
  db: Database;
}

/**
 * CSRF guard for cookie-authenticated browsers: a browser POST sends `Origin`,
 * and a cross-site one does not match the request host, so the session cookie
 * (SameSite=Lax) cannot be ridden by another site. Origins explicitly
 * allowlisted in `MUZZLE_CORS_ORIGIN` are an operator decision and pass — this
 * is what lets the Vite dev server talk to a real Muzzle process. Tools
 * authenticate with Bearer/Basic and send no cookie; same-origin posts match
 * and pass. A missing Origin is a non-browser call — allowed.
 */
function crossSiteMutation(req: Request, url: URL, allowedOrigins: readonly string[]): boolean {
  if (req.method === "GET" || req.method === "HEAD") return false;
  if (!req.headers.get("cookie")) return false;

  const origin = req.headers.get("origin");
  if (origin === null) return false;
  if (allowedOrigins.includes(origin)) return false;
  try {
    return new URL(origin).host !== url.host;
  } catch {
    return true;
  }
}

async function stopMuzzleServer(handle: ServerHandle, flag: { stopped: boolean }): Promise<void> {
  if (flag.stopped) return;
  flag.stopped = true;
  handle.hub.shutdown();
  try {
    await handle.server.stop(true);
  } finally {
    handle.db.close();
  }
}

/** Top-level HTTP composition: CORS, /ws/enclave + /ws/admin, API route table, static fallback. */
class MuzzleApp {
  constructor(private readonly deps: AppDeps) {}

  async handle(req: Request, server: Bun.Server<SocketData>): Promise<Response | undefined> {
    const url = new URL(req.url);

    if (req.method === "OPTIONS") {
      return preflight(this.deps.config, req.headers.get("origin"));
    }

    // A pairing link is the browser's only way in and lives outside /api.
    const link = await handlePairingLink(req, url, {
      redeem: async (code) => {
        if (!this.deps.pairing.consume(code)) return undefined;
        const { token } = await this.deps.auth.createSession();
        return token;
      },
      cookie: (request, token) =>
        serializeCookie(request, SESSION_COOKIE, token, SESSION_TTL_SECONDS),
    });
    if (link) return withCors(req, link, this.deps.config);

    const isWs = url.pathname.startsWith("/ws");
    const isApi = isApiPath(url.pathname);
    const requestId = isApi || isWs ? newRequestId() : undefined;

    let response: Response | undefined;
    try {
      if (isWs) response = await this.handleWs(url, req, server, requestId);
      else if (isApi) response = await this.handleApi(url, req, server, requestId);
      else response = handleStaticRequest(req, url, this.deps.config);
    } catch (error) {
      response = runWithRequestContext(requestId, () => errorResponse(error));
    }

    // A successful WS upgrade returns undefined: the socket is hijacked.
    return response === undefined ? undefined : withCors(req, response, this.deps.config);
  }

  private async handleWs(
    url: URL,
    req: Request,
    server: Bun.Server<SocketData>,
    requestId: string | undefined,
  ): Promise<Response | undefined> {
    // The upgrade itself runs in an HTTP context so early 401/400/429
    // responses carry x-request-id; WS events re-enter the socket's own
    // context inside the hub's WS handler.
    if (url.pathname === "/ws/enclave") {
      return runWithRequestContext(requestId, () =>
        this.deps.enclaveTransport.upgrade(req, server),
      );
    }
    if (url.pathname === "/ws/admin") {
      return runWithRequestContext(requestId, () => this.deps.adminTransport.upgrade(req, server));
    }
    return runWithRequestContext(requestId, () => errorJson("Unknown WebSocket path.", 400));
  }

  private async handleApi(
    url: URL,
    req: Request,
    server: Bun.Server<SocketData>,
    requestId: string | undefined,
  ): Promise<Response> {
    const startedAt = performance.now();
    const response = await runWithRequestContext(requestId, () => {
      if (crossSiteMutation(req, url, this.deps.config.corsOrigins)) {
        return errorJson("Cross-site request blocked.", 403);
      }
      return this.deps.router.handle(req, {
        url,
        ip: requestIp(server, req),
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
 * seeds data, and starts the HTTP + WebSocket server.
 */
export async function startMuzzleServer(overrides: ConfigOverrides = {}): Promise<MuzzleServer> {
  const config = loadConfig(overrides);
  const db = openDatabase(config.dbPath);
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

  const auth = new Auth(db, config);
  const pairing = new PairingCodes();
  const ops = createSecretsOpsHandler(db, config);
  const hub = new Hub(db, config, ops);
  const enclaveTransport = new EnclaveWsTransport({
    auth,
    db,
    events: hub,
    maxOpFrameBytes: config.opsFrameBytes,
    sessionStaleMs: config.sessionStaleMs,
  });
  const adminTransport = new AdminWsTransport({ auth, notifications: hub });
  const buildQueue = new BuildQueue(2);
  const router = new Router();

  registerHealthRoutes(router, { config });
  registerAuthRoutes(router, { auth, pairing });
  registerEnclaveRoutes(router, {
    config,
    db,
    auth,
    buildQueue,
    runtime: hub,
  });
  registerSecretRoutes(router, { db, auth, events: hub });
  registerSessionRoutes(router, { db, auth });
  registerStatsRoutes(router, {
    db,
    auth,
    connectedEnclaves: () => hub.connectedEnclaveCount(),
  });

  const app = new MuzzleApp({
    config,
    db,
    auth,
    pairing,
    hub,
    router,
    enclaveTransport,
    adminTransport,
  });

  let server: Bun.Server<SocketData>;
  try {
    server = Bun.serve<SocketData>({
      port: config.port,
      fetch: (req, socketServer) => app.handle(req, socketServer),
      websocket: createHubWsHandler({ enclave: enclaveTransport, admin: adminTransport }),
      error(error) {
        console.error(`[muzzle-server] unhandled server error: ${error.message}`);
        return Response.json(
          { error: "Internal server error." },
          { status: 500, headers: { "cache-control": "no-store" } },
        );
      },
    });
  } catch (error) {
    hub.shutdown();
    db.close();
    throw error;
  }

  const stopFlag = { stopped: false };

  return {
    config,
    db,
    auth,
    hub,
    buildQueue,
    server,
    stop: () => stopMuzzleServer({ hub, server, db }, stopFlag),
  };
}
