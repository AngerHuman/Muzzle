import { existsSync } from "node:fs";
import { startMuzzleServer } from "./app";
import type { ServerConfig } from "./core/config";

export type { MuzzleServer } from "./app";
export { startMuzzleServer };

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
