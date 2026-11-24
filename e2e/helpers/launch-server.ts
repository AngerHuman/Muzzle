/**
 * Separate-process launcher for the e2e server. It owns the real SQLite DB,
 * artifact directory and (real, not mock) build script; the test process only
 * talks HTTP/WS to it. The single stdout line `MUZZLE_E2E_PORT=<n>` is the
 * readiness handshake, replacing any sleep-based polling of the port.
 */
import { mkdirSync } from "node:fs";
import { startMuzzleServer } from "../../server/src/index";

function env(name: string): string {
  const value = process.env[name];
  if (!value) {
    console.error(`[e2e-launcher] missing ${name}`);
    process.exit(1);
  }
  return value;
}

const password = env("E2E_PASSWORD");
const dbPath = env("E2E_DB_PATH");
const artifactDir = env("E2E_ARTIFACT_DIR");
const staticDir = env("E2E_STATIC_DIR");
const port = Number(process.env.E2E_PORT ?? "0");

mkdirSync(staticDir, { recursive: true });

try {
  const instance = await startMuzzleServer({
    port,
    password,
    dbPath,
    artifactDir,
    staticDir,
    seedDemo: false,
  });

  const boundPort = instance.server.port;
  if (boundPort === undefined) {
    console.error("[e2e-launcher] server did not bind a TCP port");
    process.exit(1);
  }

  console.log(`MUZZLE_E2E_PORT=${boundPort}`);

  let stopping = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (stopping) return;
    stopping = true;
    console.log(`[e2e-launcher] ${signal} received, shutting down`);
    try {
      await instance.stop();
    } finally {
      process.exit(0);
    }
  };

  process.on("SIGTERM", () => {
    void shutdown("SIGTERM");
  });
  process.on("SIGINT", () => {
    void shutdown("SIGINT");
  });
} catch (error) {
  console.error(`[e2e-launcher] failed to start: ${error instanceof Error ? error.stack : error}`);
  process.exit(1);
}
