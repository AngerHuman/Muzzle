import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * Smoke test for `--mux-status`: the real entry point runs as a child
 * process against a temp socket path — no hub, no valid PEMs, no session.
 * Everything the flag needs is env + the filesystem.
 */

const REPO_ROOT = join(import.meta.dir, "..", "..", "..", "..");

const tempDirs: string[] = [];
const listeners: Bun.UnixSocketListener<unknown>[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-mux-int-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const listener of listeners.splice(0)) {
    listener.stop(true);
  }
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

interface MuxStatus {
  mode?: string;
  ok?: boolean;
  reason?: string;
  socketPath?: string;
  alive?: boolean;
}

/** Runs the entry point with `--mux-status` and parses its single JSON line. */
async function runMuxStatus(socketPath: string): Promise<{ exitCode: number; status: MuxStatus }> {
  const proc = Bun.spawn([process.execPath, "clients/basic/src/index.ts", "--mux-status"], {
    cwd: REPO_ROOT,
    env: {
      ...process.env,
      BASE_URL: "http://127.0.0.1",
      CLIENT_CERT: "cert",
      CLIENT_KEY: "key",
      SERVER_CERT: "server",
      MUZZLE_SOCKET_PATH: socketPath,
    },
    stdout: "pipe",
    stderr: "pipe",
  });

  const [exitCode, stdout] = await Promise.all([proc.exited, new Response(proc.stdout).text()]);
  const jsonLine = stdout
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.startsWith("{"))
    .at(-1);
  expect(jsonLine).toBeDefined();
  return { exitCode, status: JSON.parse(jsonLine ?? "{}") as MuxStatus };
}

describe("--mux-status", () => {
  test("no listener: exit 1 and alive: false", async () => {
    const dir = makeTempDir();
    const socketPath = join(dir, "mux.sock");

    const { exitCode, status } = await runMuxStatus(socketPath);

    expect(exitCode).toBe(1);
    expect(status.mode).toBe("auto");
    expect(status.socketPath).toBe(socketPath);
    expect(status.alive).toBe(false);
  });

  test("live listener: exit 0 and alive: true", async () => {
    const dir = makeTempDir();
    const socketPath = join(dir, "mux.sock");
    listeners.push(Bun.listen<unknown>({ unix: socketPath, socket: { data() {} } }));

    const { exitCode, status } = await runMuxStatus(socketPath);

    expect(exitCode).toBe(0);
    expect(status.mode).toBe("auto");
    expect(status.socketPath).toBe(socketPath);
    expect(status.alive).toBe(true);
  });
});
