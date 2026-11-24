import type { Database } from "bun:sqlite";
import { existsSync } from "node:fs";
import { type ConfigOverrides, loadConfig, type ServerConfig } from "./core/config";
import { newRequestId, withAppContext } from "./core/context";
import { isDatabaseEmpty, openDatabase } from "./core/db";
import { isApiPath, requestIp } from "./core/http/body";
import { errorJson, errorResponse, preflight, withCors } from "./core/http/response";
import { Router } from "./core/http/router";
import { Auth, registerAuthRoutes } from "./features/auth";
import { BuildQueue, registerEnclaveRoutes } from "./features/enclaves";
import { registerHealthRoutes } from "./features/health";
import { Hub, handleAdminUpgrade, handleEnclaveUpgrade, type SocketData } from "./features/hub";
import { countSecrets, importFlatSeedFile, registerSecretRoutes } from "./features/secrets";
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
  hub: Hub;
  router: Router;
}

/** Top-level HTTP composition: CORS, /ws/enclave + /ws/admin, API route table, static fallback. */
class MuzzleApp {
  constructor(private readonly deps: AppDeps) {}

  async handle(req: Request, server: Bun.Server<SocketData>): Promise<Response | undefined> {
    const url = new URL(req.url);

    if (req.method === "OPTIONS") {
      return preflight(this.deps.config, req.headers.get("origin"));
    }

    const isWs = url.pathname.startsWith("/ws");
    const isApi = isApiPath(url.pathname);
    const requestId = isApi || isWs ? newRequestId() : undefined;

    // Request-scoped context: the guard → route → service pipeline (and error
    // responses) run inside one AsyncLocalStorage store per request. Long-lived
    // dependencies stay explicit in the composition root.
    const run = <T>(fn: () => T): T =>
      requestId === undefined ? fn() : withAppContext({ kind: "http", requestId }, fn);

    let response: Response | undefined;
    try {
      if (isWs) {
        // The upgrade itself runs in an HTTP context so early 401/400/429
        // responses carry x-request-id; WS events re-enter the socket's own
        // context inside Hub.
        const wsDeps = { auth: this.deps.auth, db: this.deps.db };
        if (url.pathname === "/ws/enclave") {
          response = await run(() => handleEnclaveUpgrade(req, server, wsDeps));
        } else if (url.pathname === "/ws/admin") {
          response = await run(() => handleAdminUpgrade(req, server, wsDeps));
        } else {
          response = run(() => errorJson("Unknown WebSocket path.", 400));
        }
        if (!response) return undefined;
      } else if (isApi) {
        const startedAt = performance.now();
        response = await run(() =>
          this.deps.router.handle(req, {
            url,
            ip: requestIp(server, req),
          }),
        );
        const ms = (performance.now() - startedAt).toFixed(1);
        // Access log. /api/health is polled by probes and would drown the log.
        if (url.pathname !== "/api/health") {
          console.log(
            `[muzzle-server] ${req.method} ${url.pathname} ${response.status} ${ms}ms req=${requestId}`,
          );
        }
      } else {
        response = handleStaticRequest(req, url, this.deps.config);
      }
    } catch (error) {
      response = run(() => errorResponse(error));
    }

    return withCors(req, response, this.deps.config);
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
  const hub = new Hub(db, config);
  const buildQueue = new BuildQueue(2);
  const router = new Router();

  registerHealthRoutes(router, { config });
  registerAuthRoutes(router, { auth });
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

  const app = new MuzzleApp({ config, db, auth, hub, router });

  let server: Bun.Server<SocketData>;
  try {
    server = Bun.serve<SocketData>({
      port: config.port,
      fetch: (req, socketServer) => app.handle(req, socketServer),
      websocket: hub.handler,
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

  let stopped = false;
  const stop = async (): Promise<void> => {
    if (stopped) return;
    stopped = true;
    hub.shutdown();
    try {
      await server.stop(true);
    } finally {
      db.close();
    }
  };

  return { config, db, auth, hub, buildQueue, server, stop };
}
