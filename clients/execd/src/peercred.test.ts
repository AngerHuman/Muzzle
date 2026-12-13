import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { connect, createServer, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type PeerCred, peerCredSupported, readPeerCred } from "./peercred";

const linux = process.platform === "linux";
const dirs: string[] = [];

function socketPath(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-peercred-"));
  dirs.push(dir);
  return join(dir, "exec.sock");
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("readPeerCred", () => {
  test("reads pid/uid/gid of a real local peer", async () => {
    if (!linux) return; // SO_PEERCRED is Linux-only; the executor refuses to start elsewhere.
    expect(peerCredSupported()).toBe(true);

    const path = socketPath();
    const cred = await new Promise<{ peer: ReturnType<typeof readPeerCred> }>((resolve, reject) => {
      const server: Server = createServer((socket: Socket) => {
        // Bun exposes the accepted fd on the node:net handle; that is the only
        // handle the FFI call needs.
        const fd = (socket as unknown as { _handle?: { fd?: number } })._handle?.fd;
        if (typeof fd !== "number") {
          socket.destroy();
          server.close();
          reject(new Error("accepted socket has no fd"));
          return;
        }
        resolve({ peer: readPeerCred(fd) });
        socket.end();
        server.close();
      });
      server.on("error", reject);
      server.listen(path, () => {
        const client = connect(path);
        client.on("error", reject);
        client.on("data", () => client.end());
      });
    });

    expect(cred.peer).not.toBeNull();
    expect(cred.peer?.pid).toBe(process.pid);
    expect(cred.peer?.uid).toBe(process.getuid?.() ?? -1);
    expect(cred.peer?.gid).toBe(process.getgid?.() ?? -1);
  });

  test("reads pid/uid/gid of a DIFFERENT process, not our own", async () => {
    if (!linux) return; // SO_PEERCRED is Linux-only; the executor refuses to start elsewhere.

    // The in-process test above would also pass if the implementation naively
    // reported the local process; a real cross-process peer proves the creds
    // come from the kernel's `ucred` on the accepted fd.
    const path = socketPath();
    const childScript = `
      const { connect } = require("node:net");
      const socket = connect(${JSON.stringify(path)});
      socket.on("error", () => process.exit(1));
      socket.on("connect", () => setInterval(() => {}, 1 << 30));
    `;
    const child = Bun.spawn([process.execPath, "-e", childScript], {
      stdin: "ignore",
      stdout: "ignore",
      stderr: "ignore",
    });

    try {
      const peer = await new Promise<PeerCred | null>((resolve, reject) => {
        const server: Server = createServer((socket: Socket) => {
          // Bun exposes the accepted fd on the node:net handle; that is the
          // only handle the FFI call needs. Read the creds BEFORE tearing the
          // socket down — destroy() releases the fd.
          const fd = (socket as unknown as { _handle?: { fd?: number } })._handle?.fd;
          const cred = typeof fd === "number" ? readPeerCred(fd) : null;
          server.close();
          socket.destroy();
          if (typeof fd !== "number") {
            reject(new Error("accepted socket has no fd"));
            return;
          }
          resolve(cred);
        });
        server.on("error", reject);
        server.listen(path);
      });

      expect(peer).not.toBeNull();
      expect(peer?.pid).toBe(child.pid);
      // The proof it is not a self-returned cred: the peer is not us.
      expect(peer?.pid).not.toBe(process.pid);
      // Same uid/gid (the child inherits them), which is exactly what
      // `allowedUids` and the per-uid ceilings consume.
      expect(peer?.uid).toBe(process.getuid?.() ?? -1);
      expect(peer?.gid).toBe(process.getgid?.() ?? -1);
    } finally {
      try {
        child.kill("SIGTERM");
      } catch {
        // Already gone (error path).
      }
      await child.exited;
    }
  });

  test("returns null for a bad fd instead of guessing", () => {
    if (!linux) return;
    expect(readPeerCred(-1)).toBeNull();
    expect(readPeerCred(Number.NaN)).toBeNull();
    expect(readPeerCred(1.5)).toBeNull();
  });

  test("returns null when the fd is not a socket", () => {
    if (!linux) return;
    // fd 0 is a pipe/terminal in the test runner, never a Unix socket.
    expect(readPeerCred(0)).toBeNull();
  });
});
