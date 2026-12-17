import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, linkSync, lstatSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { electRole, probeSocket } from "./election";
import type { ListenResult } from "./types";

const tempDirs: string[] = [];
const listeners: Bun.UnixSocketListener<unknown>[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-election-"));
  tempDirs.push(dir);
  return dir;
}

/**
 * The server-side `listen` callback: binds a real UDS listener whose
 * connections are ended immediately (the election only needs an accepting
 * socket). Bun requires at least one of `data`/`drain` on a listener, hence
 * the no-op `data` handler.
 */
const listen = (p: string): ListenResult => {
  try {
    listeners.push(
      Bun.listen<unknown>({
        unix: p,
        socket: {
          data() {},
          open(s) {
            s.end();
          },
        },
      }),
    );
    return { ok: true };
  } catch (e) {
    const code = (e as { code?: string })?.code ?? "unknown";
    return { ok: false, code: String(code), error: String(e) };
  }
};

/**
 * Leaves a stale socket file behind. Bun's `listener.stop()` unlinks the
 * socket, so the file is hard-linked to the target path first; the stop then
 * unlinks only the helper entry and the target keeps a socket inode that no
 * process listens on — exactly what an owner killed with SIGKILL leaves.
 */
function leaveStaleSocket(socketPath: string): void {
  const helper = `${socketPath}.helper`;
  const listener = Bun.listen<unknown>({ unix: helper, socket: { data() {} } });
  linkSync(helper, socketPath);
  listener.stop(true); // unlinks `helper`; `socketPath` survives
}

const noLog = (): void => {};

afterEach(() => {
  for (const listener of listeners.splice(0)) {
    listener.stop(true);
  }
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("probeSocket", () => {
  test("a missing path is enoent", async () => {
    const dir = makeTempDir();
    expect(await probeSocket(join(dir, "missing.sock"))).toBe("enoent");
  });

  test("a live listener is alive", async () => {
    const dir = makeTempDir();
    const socketPath = join(dir, "live.sock");
    listeners.push(Bun.listen<unknown>({ unix: socketPath, socket: { data() {} } }));
    expect(await probeSocket(socketPath)).toBe("alive");
  });

  test("a stale socket is econnrefused", async () => {
    const dir = makeTempDir();
    const socketPath = join(dir, "stale.sock");
    leaveStaleSocket(socketPath);
    expect(existsSync(socketPath)).toBe(true);
    expect(lstatSync(socketPath).isSocket()).toBe(true);
    expect(await probeSocket(socketPath)).toBe("econnrefused");
  });
});

describe("electRole", () => {
  test("a clean path becomes the owner", async () => {
    const dir = makeTempDir();
    const socketPath = join(dir, "mux.sock");
    const result = await electRole({ socketPath, log: noLog, listen });
    expect(result).toEqual({ role: "owner" });
    expect(existsSync(socketPath)).toBe(true);
    expect(lstatSync(socketPath).isSocket()).toBe(true);
  });

  test("a live owner makes the next instance a proxy and keeps the socket", async () => {
    const dir = makeTempDir();
    const socketPath = join(dir, "mux.sock");
    expect(await electRole({ socketPath, log: noLog, listen })).toEqual({ role: "owner" });
    expect(await electRole({ socketPath, log: noLog, listen })).toEqual({ role: "proxy" });
    // The live socket survived and the owner's listener is still accepting.
    expect(existsSync(socketPath)).toBe(true);
    expect(lstatSync(socketPath).isSocket()).toBe(true);
    expect(await probeSocket(socketPath)).toBe("alive");
  });

  test("a stale socket is unlinked and the instance becomes the owner", async () => {
    const dir = makeTempDir();
    const socketPath = join(dir, "mux.sock");
    leaveStaleSocket(socketPath);
    const result = await electRole({ socketPath, log: noLog, listen });
    expect(result).toEqual({ role: "owner" });
    // A fresh live listener owns the path now.
    expect(lstatSync(socketPath).isSocket()).toBe(true);
    expect(await probeSocket(socketPath)).toBe("alive");
  });

  test("five parallel instances converge to exactly one owner", async () => {
    const dir = makeTempDir();
    const socketPath = join(dir, "mux.sock");
    const results = await Promise.all(
      Array.from({ length: 5 }, () => electRole({ socketPath, log: noLog, listen })),
    );
    expect(results.filter((r) => r.role === "owner")).toHaveLength(1);
    expect(results.filter((r) => r.role === "proxy")).toHaveLength(4);
  });

  test("a fatal listen error (EACCES) is unavailable", async () => {
    const dir = makeTempDir();
    const socketPath = join(dir, "mux.sock");
    const result = await electRole({
      socketPath,
      log: noLog,
      listen: () => ({ ok: false, code: "EACCES", error: "permission denied" }),
    });
    expect(result).toEqual({ role: "unavailable", reason: "permission denied" });
  });
});
