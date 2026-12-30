import { existsSync } from "node:fs";
import { type MuzzleServer, startMuzzleServer } from "./app";
import type { ServerConfig } from "./core/config";

export type { MuzzleServer } from "./app";
export { startMuzzleServer };

function passwordLine(config: ServerConfig): string {
  if (config.passwordSource === "env") return "supplied by MUZZLE_WEB_PASSWORD";
  if (config.passwordSource === "demo") {
    // The demo password is a well-known literal — never print it (0.10.5
    // RC-1 masking). The operator opted in via MUZZLE_ALLOW_DEMO_PASSWORD
    // and knows the value; the banner only names the mode.
    return "demo mode (well-known default; set MUZZLE_WEB_PASSWORD)";
  }
  // A generated password is the only bootstrap credential. Print it once,
  // and only on an interactive terminal: non-interactive logs (container
  // logs, log aggregation) must not collect a reusable admin credential.
  if (process.stdout.isTTY === true) {
    return `${config.password} (generated — set MUZZLE_WEB_PASSWORD)`;
  }
  return "generated (printed only on an interactive terminal; set MUZZLE_WEB_PASSWORD)";
}

function startupBanner(config: ServerConfig, port: number): string {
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

async function shutdown(
  instance: MuzzleServer,
  signal: string,
  flag: { stopping: boolean },
): Promise<void> {
  if (flag.stopping) return;
  flag.stopping = true;
  console.log(`[muzzle-server] ${signal} received, shutting down`);
  await instance.stop();
  process.exit(0);
}

async function main(): Promise<void> {
  const instance = await startMuzzleServer();
  console.log(startupBanner(instance.config, instance.server.port ?? instance.config.port));

  const flag = { stopping: false };
  process.on("SIGINT", () => {
    void shutdown(instance, "SIGINT", flag);
  });
  process.on("SIGTERM", () => {
    void shutdown(instance, "SIGTERM", flag);
  });
}

if (import.meta.main) {
  await main();
}
