/**
 * Unit tests for the navigator egress ingress (navigator/src/egress-ingress.ts).
 *
 * Starts the real TLS listener on an ephemeral loopback port with a
 * throwaway openssl certificate and drives it with raw TLS client sockets
 * playing the exclave role: HELLO authentication (every ERR code), READY
 * pool caps, OPEN negotiation, stale-socket retry, revoke semantics and the
 * pre-auth/timeout fail-closed paths. No browser involved.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import { EgressIngress, type IngressSessionConfig, MAX_STALE_RETRIES } from "./egress-ingress";

const hasOpenssl = Bun.which("openssl") !== null;

const SESSION_ID = "bs_test-1";
const EXCLAVE_ID = "ex_test-1";
const TOKEN = "b".repeat(64);
const HUB_BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";
const GRANT_EXPIRES_AT = Date.now() + 3_600_000;

function sessionConfig(overrides: Partial<IngressSessionConfig> = {}): IngressSessionConfig {
  return {
    sessionId: SESSION_ID,
    exclaveId: EXCLAVE_ID,
    token: TOKEN,
    grantExpiresAt: GRANT_EXPIRES_AT,
    hubBootId: HUB_BOOT_ID,
    ...overrides,
  };
}

function helloLine(overrides: Record<string, unknown> = {}): string {
  return `${JSON.stringify({
    v: 1,
    sessionId: SESSION_ID,
    exclaveId: EXCLAVE_ID,
    token: TOKEN,
    grantExpiresAt: GRANT_EXPIRES_AT,
    hubBootId: HUB_BOOT_ID,
    ...overrides,
  })}\n`;
}

interface TestCtx {
  dir: string;
  ingress: EgressIngress;
  port: number;
}

const ctx: TestCtx = {} as TestCtx;

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for the ingress tests");
  ctx.dir = mkdtempSync(join(tmpdir(), "muzzle-navigator-ingress-"));
  const run = (args: string[]): void => {
    const result = Bun.spawnSync({
      cmd: ["openssl", ...args],
      cwd: ctx.dir,
      stdout: "pipe",
      stderr: "pipe",
    });
    if (result.exitCode !== 0) {
      throw new Error(`openssl ${args.join(" ")} failed: ${result.stderr.toString()}`);
    }
  };
  run([
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-keyout",
    "ingress.key",
    "-out",
    "ingress.crt",
    "-days",
    "1",
    "-nodes",
    "-subj",
    "/CN=localhost",
  ]);
  ctx.ingress = new EgressIngress({
    host: "127.0.0.1",
    port: 0,
    tlsKeyPath: join(ctx.dir, "ingress.key"),
    tlsCertPath: join(ctx.dir, "ingress.crt"),
    helloTimeoutMs: 2_000,
    openTimeoutMs: 500,
  });
  ctx.port = await ctx.ingress.start();
  ctx.ingress.registerSession(sessionConfig());
});

afterAll(async () => {
  await ctx.ingress.stop();
  rmSync(ctx.dir, { recursive: true, force: true });
});

/** Dial the ingress and resolve on secureConnect. */
function dial(): Promise<tls.TLSSocket> {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({
      host: "127.0.0.1",
      port: ctx.port,
      rejectUnauthorized: false,
    });
    sock.once("secureConnect", () => resolve(sock));
    sock.once("error", reject);
  });
}

/** Read one newline-terminated line from the socket. */
function readLine(sock: tls.TLSSocket, timeoutMs = 3_000): Promise<string> {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      sock.off("data", onData);
      reject(new Error("timed out waiting for a line"));
    }, timeoutMs);
    const onData = (chunk: Buffer): void => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf(0x0a);
      if (idx === -1) return;
      clearTimeout(timer);
      sock.off("data", onData);
      resolve(buf.subarray(0, idx).toString("utf8"));
    };
    sock.on("data", onData);
  });
}

/** Dial, send HELLO, resolve with the answer line and the socket. */
async function hello(
  overrides: Record<string, unknown> = {},
): Promise<{ line: string; sock: tls.TLSSocket }> {
  const sock = await dial();
  const linePromise = readLine(sock);
  sock.write(helloLine(overrides));
  const line = await linePromise;
  return { line, sock };
}

function waitClose(sock: tls.TLSSocket, timeoutMs = 3_000): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("socket did not close")), timeoutMs);
    sock.once("close", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

describe.skipIf(!hasOpenssl)("HELLO authentication", () => {
  test("valid HELLO is answered READY and joins the pool", async () => {
    const { line, sock } = await hello();
    expect(line).toBe("READY");
    expect(ctx.ingress.readyCount(SESSION_ID)).toBe(1);
    sock.destroy();
  });

  test("malformed JSON is answered ERR bad_hello", async () => {
    const sock = await dial();
    const linePromise = readLine(sock);
    sock.write("this is not json\n");
    expect(await linePromise).toBe("ERR bad_hello");
    sock.destroy();
  });

  test("wrong protocol version is answered ERR bad_hello", async () => {
    const { line, sock } = await hello({ v: 2 });
    expect(line).toBe("ERR bad_hello");
    sock.destroy();
  });

  test("unknown sessionId is answered ERR wrong_session", async () => {
    const { line, sock } = await hello({ sessionId: "bs_unknown" });
    expect(line).toBe("ERR wrong_session");
    sock.destroy();
  });

  test("wrong exclaveId is answered ERR wrong_session", async () => {
    const { line, sock } = await hello({ exclaveId: "ex_other" });
    expect(line).toBe("ERR wrong_session");
    sock.destroy();
  });

  test("wrong token is answered ERR auth", async () => {
    const { line, sock } = await hello({ token: "c".repeat(64) });
    expect(line).toBe("ERR auth");
    sock.destroy();
  });

  test("grant expiry that does not match the registered grant is ERR auth", async () => {
    const { line, sock } = await hello({ grantExpiresAt: GRANT_EXPIRES_AT + 1000 });
    expect(line).toBe("ERR auth");
    sock.destroy();
  });

  test("wrong hubBootId is answered ERR boot_id_mismatch", async () => {
    const { line, sock } = await hello({ hubBootId: "999e4567-e89b-42d3-a456-426614174000" });
    expect(line).toBe("ERR boot_id_mismatch");
    sock.destroy();
  });

  test("an expired grant is answered ERR grant_expired", async () => {
    const expired = Date.now() - 1000;
    ctx.ingress.registerSession(
      sessionConfig({ sessionId: "bs_expired", grantExpiresAt: expired }),
    );
    const sock = await dial();
    const linePromise = readLine(sock);
    sock.write(helloLine({ sessionId: "bs_expired", grantExpiresAt: expired }));
    expect(await linePromise).toBe("ERR grant_expired");
    sock.destroy();
  });

  test("a revoked session is answered ERR revoked", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_revoked" }));
    ctx.ingress.revokeSession("bs_revoked", "test revoke");
    const sock = await dial();
    const linePromise = readLine(sock);
    sock.write(helloLine({ sessionId: "bs_revoked" }));
    expect(await linePromise).toBe("ERR revoked");
    sock.destroy();
  });

  test("a pre-auth connection that never sends HELLO is destroyed at the timeout", async () => {
    const sock = await dial();
    await waitClose(sock, 5_000);
  });
});

describe.skipIf(!hasOpenssl)("READY pool caps", () => {
  test("pool_full when the session's READY cap is reached", async () => {
    const limited = new EgressIngress({
      host: "127.0.0.1",
      port: 0,
      tlsKeyPath: join(ctx.dir, "ingress.key"),
      tlsCertPath: join(ctx.dir, "ingress.crt"),
      maxReadyPerSession: 1,
      helloTimeoutMs: 2_000,
    });
    const port = await limited.start();
    limited.registerSession(sessionConfig({ sessionId: "bs_capped" }));
    try {
      const dialTo = (): Promise<tls.TLSSocket> =>
        new Promise((resolve, reject) => {
          const sock = tls.connect({ host: "127.0.0.1", port, rejectUnauthorized: false });
          sock.once("secureConnect", () => resolve(sock));
          sock.once("error", reject);
        });
      const first = await dialTo();
      const firstLine = readLine(first);
      first.write(helloLine({ sessionId: "bs_capped" }));
      expect(await firstLine).toBe("READY");

      const second = await dialTo();
      const secondLine = readLine(second);
      second.write(helloLine({ sessionId: "bs_capped" }));
      expect(await secondLine).toBe("ERR pool_full");
      first.destroy();
      second.destroy();
    } finally {
      await limited.stop();
    }
  });

  test("pre-auth connections are capped globally", async () => {
    const limited = new EgressIngress({
      host: "127.0.0.1",
      port: 0,
      tlsKeyPath: join(ctx.dir, "ingress.key"),
      tlsCertPath: join(ctx.dir, "ingress.crt"),
      maxPreAuthConnsGlobal: 1,
      helloTimeoutMs: 10_000,
    });
    const port = await limited.start();
    try {
      const dialTo = (): Promise<tls.TLSSocket> =>
        new Promise((resolve, reject) => {
          const sock = tls.connect({ host: "127.0.0.1", port, rejectUnauthorized: false });
          sock.once("secureConnect", () => resolve(sock));
          sock.once("error", reject);
        });
      const first = await dialTo(); // holds the only pre-auth slot (no HELLO)
      // Wait until the server has actually registered the first connection
      // (the client handshake completes before the server callback runs).
      for (let i = 0; i < 100 && limited.preAuthCount < 1; i++) {
        await new Promise((r) => setTimeout(r, 10));
      }
      expect(limited.preAuthCount).toBe(1);
      const second = await dialTo();
      // The second connection is destroyed immediately (cap), the first stays.
      await waitClose(second, 3_000);
      expect(first.destroyed).toBe(false);
      first.destroy();
    } finally {
      await limited.stop();
    }
  });
});

describe.skipIf(!hasOpenssl)("OPEN negotiation", () => {
  test("openStream with an empty pool fails within the open timeout", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_empty" }));
    await expect(ctx.ingress.openStream("bs_empty", "example.com", 443)).rejects.toThrow(
      "no READY tunnel connection available",
    );
  });

  test("openStream claims a READY conn, negotiates OK and pipes raw bytes", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_flow" }));
    const exclave = await dial();
    const readyPromise = readLine(exclave);
    exclave.write(helloLine({ sessionId: "bs_flow" }));
    expect(await readyPromise).toBe("READY");

    const openPromise = ctx.ingress.openStream("bs_flow", "example.com", 443);
    // The exclave receives OPEN {host,port} and answers OK followed by
    // data-phase bytes in the SAME write (pending-bytes flush).
    const openLine = await readLine(exclave);
    expect(openLine).toBe('OPEN {"host":"example.com","port":443}');
    exclave.write("OK\nfrom-exclave");

    const stream = await openPromise;
    stream.resume();
    const received = await readLineRaw(stream, "from-exclave");
    expect(received).toBe("from-exclave");

    // Raw pipe back: navigator -> exclave.
    stream.write("from-navigator");
    const echoed = await readLineRaw(exclave, "from-navigator");
    expect(echoed).toBe("from-navigator");

    expect(ctx.ingress.activeCount("bs_flow")).toBe(1);
    stream.destroy();
    exclave.destroy();
  });

  test("an ERR answer from the exclave rejects the claim", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_denied" }));
    const exclave = await dial();
    const readyPromise = readLine(exclave);
    exclave.write(helloLine({ sessionId: "bs_denied" }));
    expect(await readyPromise).toBe("READY");

    const openPromise = ctx.ingress.openStream("bs_denied", "evil.example", 443);
    await readLine(exclave); // OPEN line
    exclave.write("ERR not_allowed\n");
    await expect(openPromise).rejects.toThrow("exclave denied OPEN: not_allowed");
    exclave.destroy();
  });

  test("a stale READY socket is retried on the next READY conn (up to the cap)", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_stale" }));
    // Two READY connections; the first dies the moment OPEN arrives (NAT kill).
    const stale = await dial();
    const staleReady = readLine(stale);
    stale.write(helloLine({ sessionId: "bs_stale" }));
    expect(await staleReady).toBe("READY");

    const fresh = await dial();
    const freshReady = readLine(fresh);
    fresh.write(helloLine({ sessionId: "bs_stale" }));
    expect(await freshReady).toBe("READY");

    // Stale conn: destroy as soon as the OPEN line arrives.
    void readLine(stale).then(() => stale.destroy());

    const openPromise = ctx.ingress.openStream("bs_stale", "example.com", 443);
    // Fresh conn answers OK.
    const freshOpen = await readLine(fresh);
    expect(freshOpen).toBe('OPEN {"host":"example.com","port":443}');
    fresh.write("OK\n");

    const stream = await openPromise;
    expect(stream.destroyed).toBe(false);
    stream.destroy();
    fresh.destroy();
  });

  test("stale retries are bounded (MAX_STALE_RETRIES)", async () => {
    expect(MAX_STALE_RETRIES).toBe(2);
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_allstale" }));
    // Three READY conns that all die on OPEN: 1 initial + 2 retries, then fail.
    const socks: tls.TLSSocket[] = [];
    for (let i = 0; i < 3; i++) {
      const sock = await dial();
      const ready = readLine(sock);
      sock.write(helloLine({ sessionId: "bs_allstale" }));
      expect(await ready).toBe("READY");
      void readLine(sock).then(() => sock.destroy());
      socks.push(sock);
    }
    await expect(ctx.ingress.openStream("bs_allstale", "example.com", 443)).rejects.toThrow();
    for (const sock of socks) sock.destroy();
  });

  test("revoke kills the READY pool and active streams", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_revoke" }));
    const exclave = await dial();
    const readyPromise = readLine(exclave);
    exclave.write(helloLine({ sessionId: "bs_revoke" }));
    expect(await readyPromise).toBe("READY");

    const openPromise = ctx.ingress.openStream("bs_revoke", "example.com", 443);
    await readLine(exclave);
    exclave.write("OK\n");
    const stream = await openPromise;
    stream.resume();

    const streamClosed = waitClose(stream);
    const exclaveClosed = waitClose(exclave);
    expect(ctx.ingress.revokeSession("bs_revoke", "test")).toBe(true);
    await streamClosed;
    await exclaveClosed;
    expect(ctx.ingress.readyCount("bs_revoke")).toBe(0);
    expect(ctx.ingress.activeCount("bs_revoke")).toBe(0);
    // Revoking an unknown session is a no-op.
    expect(ctx.ingress.revokeSession("bs_never", "test")).toBe(false);
  });
});

/** Read until `expected` bytes arrive (raw pipe, no line framing). */
function readLineRaw(sock: tls.TLSSocket, expected: string, timeoutMs = 3_000): Promise<string> {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      sock.off("data", onData);
      reject(new Error(`timed out waiting for ${expected}`));
    }, timeoutMs);
    const onData = (chunk: Buffer): void => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length < expected.length) return;
      clearTimeout(timer);
      sock.off("data", onData);
      resolve(buf.subarray(0, expected.length).toString("utf8"));
    };
    sock.on("data", onData);
  });
}

describe.skipIf(!hasOpenssl)("revoke cleanup and tombstones (R3)", () => {
  /** Dial a dedicated ingress instance (not the shared ctx one). */
  function dialTo(port: number): Promise<tls.TLSSocket> {
    return new Promise((resolve, reject) => {
      const sock = tls.connect({ host: "127.0.0.1", port, rejectUnauthorized: false });
      sock.once("secureConnect", () => resolve(sock));
      sock.once("error", reject);
    });
  }

  function makeIngress(revokedTombstoneMs: number): EgressIngress {
    return new EgressIngress({
      host: "127.0.0.1",
      port: 0,
      tlsKeyPath: join(ctx.dir, "ingress.key"),
      tlsCertPath: join(ctx.dir, "ingress.crt"),
      helloTimeoutMs: 2_000,
      revokedTombstoneMs,
    });
  }

  test("revoke removes the map entry; re-HELLO is still ERR revoked via the tombstone", async () => {
    const ingress = makeIngress(60_000);
    const port = await ingress.start();
    try {
      ingress.registerSession(sessionConfig({ sessionId: "bs_tomb" }));
      expect(ingress.trackedSessionCount).toBe(1);
      expect(ingress.revokeSession("bs_tomb", "test")).toBe(true);
      // R3: the session entry (and its token material) is gone from the map.
      expect(ingress.trackedSessionCount).toBe(0);
      // The revoked token cannot be accepted: the tombstone answers ERR revoked.
      const sock = await dialTo(port);
      const linePromise = readLine(sock);
      sock.write(helloLine({ sessionId: "bs_tomb" }));
      expect(await linePromise).toBe("ERR revoked");
      sock.destroy();
      // Idempotent: revoking an already-removed session is a no-op.
      expect(ingress.revokeSession("bs_tomb", "again")).toBe(false);
    } finally {
      await ingress.stop();
    }
  });

  test("the tombstone expires and the id falls back to ERR wrong_session", async () => {
    const ingress = makeIngress(60);
    const port = await ingress.start();
    try {
      ingress.registerSession(sessionConfig({ sessionId: "bs_tomb2" }));
      ingress.revokeSession("bs_tomb2", "test");
      await new Promise((r) => setTimeout(r, 150));
      // A new connection sweeps expired tombstones before the HELLO check.
      const sock = await dialTo(port);
      const linePromise = readLine(sock);
      sock.write(helloLine({ sessionId: "bs_tomb2" }));
      expect(await linePromise).toBe("ERR wrong_session");
      sock.destroy();
    } finally {
      await ingress.stop();
    }
  });

  test("re-registering a revoked id supersedes the tombstone", async () => {
    const ingress = makeIngress(60_000);
    const port = await ingress.start();
    try {
      ingress.registerSession(sessionConfig({ sessionId: "bs_rereg", token: "d".repeat(64) }));
      ingress.revokeSession("bs_rereg", "test");
      ingress.registerSession(sessionConfig({ sessionId: "bs_rereg", token: "e".repeat(64) }));
      expect(ingress.trackedSessionCount).toBe(1);
      // The NEW token authenticates; the revoked one does not.
      const good = await dialTo(port);
      const goodLine = readLine(good);
      good.write(helloLine({ sessionId: "bs_rereg", token: "e".repeat(64) }));
      expect(await goodLine).toBe("READY");
      good.destroy();
      const bad = await dialTo(port);
      const badLine = readLine(bad);
      bad.write(helloLine({ sessionId: "bs_rereg", token: "d".repeat(64) }));
      expect(await badLine).toBe("ERR auth");
      bad.destroy();
    } finally {
      await ingress.stop();
    }
  });
});
