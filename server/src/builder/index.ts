import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import type { Config } from "../config";

export interface BuildRequest {
  name: string;
  server: {
    url: string;
    port: number;
  };
  build: {
    target: string;
    path: string;
  };
}

export async function compileClient(
  config: Config,
  token: string,
  { name, server, build }: BuildRequest,
) {
  await mkdir(build.path, { recursive: true });

  const safeName = name?.replace(/[^a-zA-Z0-9_-]/g, "");
  const suffix = token.slice(3, 11);
  const fileName = safeName ? `muzzle-${safeName}-${suffix}` : `muzzle-client-${suffix}`;
  const outputPath = join(build.path, fileName);

  const proc = Bun.spawn(["sh", config.build.script], {
    env: {
      ...process.env,
      BUN_BIN: process.execPath,
      BASE_URL: `${server.url}:${server.port}`,
      TOKEN: token,
      OUTFILE: outputPath,
      BUILD_TARGET: build.target,
    },
    stdout: "ignore",
    stderr: "pipe",
  });

  const [stderr, exitCode] = await Promise.all([new Response(proc.stderr).text(), proc.exited]);

  if (exitCode !== 0) {
    throw new Error(`Client build failed (exit ${exitCode}): ${stderr.trim()}`);
  }

  return { token, outputPath };
}
