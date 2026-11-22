import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import type { Config } from "../config";

interface Options {
  name: string;
  token: string;
}

export async function compileClient(config: Config, { name, token }: Options) {
  await mkdir(config.build.dist, { recursive: true });

  const safeName = name?.replace(/[^a-zA-Z0-9_-]/g, "");
  const suffix = token.slice(3, 11);
  const fileName = safeName ? `muzzle-${safeName}-${suffix}` : `muzzle-client-${suffix}`;
  const outputPath = join(config.build.dist, fileName);

  const proc = Bun.spawn(["sh", config.build.script], {
    env: {
      ...process.env,
      BUN_BIN: process.execPath,
      BASE_URL: config.api.baseUrl,
      TOKEN: token,
      OUTFILE: outputPath,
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
