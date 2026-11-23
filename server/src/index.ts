import type { Database } from "bun:sqlite";
import { existsSync } from "node:fs";
import { Auth } from "./auth";
import { type ConfigOverrides, loadConfig, type ServerConfig } from "./config";
import { isDatabaseEmpty, openDatabase, reconcileOpenSessions } from "./db";
import { Router } from "./http/router";
import { seedDemo } from "./seed";
import { BuildQueue } from "./services/build";
import { countSecrets, importFlatSeedFile } from "./services/secrets";
import { Hub, type SocketData } from "./ws";

export interface MuzzleServer {
  config: ServerConfig;
  db: Database;
  auth: Auth;
  hub: Hub;
  buildQueue: BuildQueue;
  server: Bun.Server<SocketData>;
  stop(): Promise<void>;
}

/**
 * Opens the database, reconciles sessions left open by a crash, optionally
 * seeds data, and starts the HTTP + WebSocket server.
 */
export async function startMuzzleServer(overrides: ConfigOverrides = {}): Promise<MuzzleServer> {
  const config = loadConfig(overrides);
  const db = openDatabase(config.dbPath);
  reconcileOpenSessions(db);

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
  const router = new Router({ config, db, auth, hub, buildQueue });

  let server: Bun.Server<SocketData>;
  try {
    server = Bun.serve<SocketData>({
      port: config.port,
      fetch: (req, socketServer) => router.handle(req, socketServer),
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

function passwordLine(config: ServerConfig): string {
  if (config.passwordSource === "env") return "supplied by MUZZLE_WEB_PASSWORD";
  if (config.passwordSource === "demo") {
    return `${config.password} (demo mode — set MUZZLE_WEB_PASSWORD)`;
  }
  return `${config.password} (generated — set MUZZLE_WEB_PASSWORD)`;
}

export function startupBanner(config: ServerConfig, port: number): string {
  const staticState = existsSync(config.staticDir) ? "" : " (not found)";
  const lines = [
    `Muzzle Server  http://localhost:${port}`,
    `User:          ${config.username}`,
    `Password:      ${passwordLine(config)}`,
    `Database:      ${config.dbPath}`,
    `Artifacts:     ${config.artifactDir}`,
    `Static:        ${config.staticDir}${staticState}`,
    `Builds:        ${config.buildMock ? "mock" : "real"}`,
  ];
  const width = Math.max(...lines.map((line) => line.length)) + 2;
  const border = "─".repeat(width);

  return [
    `┌${border}┐`,
    ...lines.map((line) => `│ ${line.padEnd(width - 2)} │`),
    `└${border}┘`,
  ].join("\n");
}

export async function main(): Promise<void> {
  const instance = await startMuzzleServer();
  console.log(startupBanner(instance.config, instance.server.port ?? instance.config.port));

  let stopping = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (stopping) return;
    stopping = true;
    console.log(`[muzzle-server] ${signal} received, shutting down`);
    await instance.stop();
    process.exit(0);
  };

  process.on("SIGINT", () => {
    void shutdown("SIGINT");
  });
  process.on("SIGTERM", () => {
    void shutdown("SIGTERM");
  });
}

if (import.meta.main) {
  await main();
}
