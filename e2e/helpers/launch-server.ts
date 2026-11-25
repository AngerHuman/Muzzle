/**
 * Separate-process launcher for the e2e server. It owns the real SQLite DB,
 * artifact directory and (real, not mock) build script; the test process only
 * talks HTTP/WS to it. The single stdout line `MUZZLE_E2E_PORT=<n>` is the
 * readiness handshake, replacing any sleep-based polling of the port.
 */
import { mkdirSync } from "node:fs";
import { type MuzzleServer, startMuzzleServer } from "../../server/src/index";

function env(name: string): string {
  const value = process.env[name];
  if (!value) {
    console.error(`[e2e-launcher] missing ${name}`);
    process.exit(1);
  }
  return value;
}

async function shutdown(
  instance: MuzzleServer,
  signal: string,
  flag: { stopping: boolean },
): Promise<void> {
  if (flag.stopping) return;
  flag.stopping = true;
  console.log(`[e2e-launcher] ${signal} received, shutting down`);
  try {
    await instance.stop();
  } finally {
    process.exit(0);
  }
}

const password = env("E2E_PASSWORD");
const dbPath = env("E2E_DB_PATH");
const artifactDir = env("E2E_ARTIFACT_DIR");
const staticDir = env("E2E_STATIC_DIR");
const port = Number(process.env.E2E_PORT ?? "0");
const enclaveTcpPort = Number(process.env.E2E_ENCLAVE_TCP_PORT ?? "0");

mkdirSync(staticDir, { recursive: true });

try {
  const instance = await startMuzzleServer({
    port,
    enclaveTcpPort,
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
  console.log(`MUZZLE_E2E_ENCLAVE_TCP_PORT=${instance.enclaveTcpPort}`);

  const flag = { stopping: false };
  process.on("SIGTERM", () => {
    void shutdown(instance, "SIGTERM", flag);
  });
  process.on("SIGINT", () => {
    void shutdown(instance, "SIGINT", flag);
  });
} catch (error) {
  console.error(`[e2e-launcher] failed to start: ${error instanceof Error ? error.stack : error}`);
  process.exit(1);
}
