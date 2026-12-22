/**
 * Unit tests for the exclave EgressManager (clients/basic/src/egress/manager.ts).
 *
 * Runs the REAL manager (real TLS dial + real SPKI pin verification) against
 * a fake navigator ingress: a TLS server on loopback that speaks the
 * HELLO/READY/OPEN wire and a loopback echo server playing the target. Covers
 * pool fill, waitReady, pin mismatch, HELLO ERR fatality, OPEN serving
 * through the policy dialer, refill after loss and revoke propagation.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import type { EgressGrant } from "@muzzle/protocol/egress-policy";
import { spkiPinOfCertificate } from "@muzzle/protocol/x509";
import { defaultDialIngress, EgressManager } from "./manager";

const hasOpenssl = Bun.which("openssl") !== null;

const SESSION_ID = "bs_mgr-1";
const EXCLAVE_ID = "ex_mgr-1";
const TOKEN = "a".repeat(64);
const HUB_BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";

/** Buffered line/byte reader over one ingress-side connection. */
class ConnChannel {
  private buf = Buffer.alloc(0);
  private readonly waiters: Array<{
    kind: "line" | "bytes";
    n: number;
    resolve: (v: string | Buffer) => void;
  }> = [];

  constructor(readonly sock: tls.TLSSocket) {
    sock.on("data", (chunk: Buffer) => {
      this.buf = Buffer.concat([this.buf, chunk]);
      this.pump();
    });
    sock.on("error", () => {});
  }

  private pump(): void {
    for (;;) {
      const waiter = this.waiters[0];
      if (waiter === undefined) return;
      if (waiter.kind === "line") {
        const idx = this.buf.indexOf(0x0a);
        if (idx === -1) return;
        const line = this.buf.subarray(0, idx).toString("utf8");
        this.buf = this.buf.subarray(idx + 1);
        this.waiters.shift();
        waiter.resolve(line);
      } else {
        if (this.buf.length < waiter.n) return;
        const out = this.buf.subarray(0, waiter.n);
        this.buf = this.buf.subarray(waiter.n);
        this.waiters.shift();
        waiter.resolve(out);
      }
    }
  }

  readLine(timeoutMs = 5_000): Promise<string> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("readLine timed out")), timeoutMs);
      this.waiters.push({
        kind: "line",
        n: 0,
        resolve: (v) => {
          clearTimeout(timer);
          resolve(v as string);
        },
      });
      this.pump();
    });
  }

  readBytes(n: number, timeoutMs = 5_000): Promise<Buffer> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("readBytes timed out")), timeoutMs);
      this.waiters.push({
        kind: "bytes",
        n,
        resolve: (v) => {
          clearTimeout(timer);
          resolve(v as Buffer);
        },
      });
      this.pump();
    });
  }
}

/** Fake navigator ingress: validates HELLO per the injected handler. */
class FakeIngress {
  readonly conns = new Set<ConnChannel>();
  readonly readyConns: ConnChannel[] = [];
  helloHandler: (hello: Record<string, unknown>) => "READY" | `ERR ${string}` = () => "READY";
  private server: tls.Server | null = null;
  port = 0;

  constructor(
    private readonly keyPath: string,
    private readonly certPath: string,
  ) {}

  async start(): Promise<void> {
    this.server = tls.createServer(
      {
        key: readFileSync(this.keyPath),
        cert: readFileSync(this.certPath),
        allowHalfOpen: true,
      },
      (sock) => {
        const channel = new ConnChannel(sock);
        this.conns.add(channel);
        // allowHalfOpen: a peer destroy surfaces as 'end', not 'close' —
        // clean up on both or dead conns linger in the ready list.
        const cleanup = (): void => {
          this.conns.delete(channel);
          const idx = this.readyConns.indexOf(channel);
          if (idx !== -1) this.readyConns.splice(idx, 1);
        };
        sock.once("close", cleanup);
        sock.once("end", () => {
          // Peer gone (allowHalfOpen keeps our write side open): the conn is
          // useless — destroy it so server.close() cannot hang on it.
          cleanup();
          sock.destroy();
        });
        void this.onHello(channel);
      },
    );
    await new Promise<void>((resolve) => {
      this.server?.listen(0, "127.0.0.1", () => resolve());
    });
    const address = this.server.address();
    this.port = typeof address === "object" && address !== null ? address.port : 0;
  }

  private async onHello(channel: ConnChannel): Promise<void> {
    let line: string;
    try {
      line = await channel.readLine();
    } catch {
      return;
    }
    let hello: Record<string, unknown>;
    try {
      hello = JSON.parse(line) as Record<string, unknown>;
    } catch {
      channel.sock.end("ERR bad_hello\n");
      return;
    }
    const answer = this.helloHandler(hello);
    if (answer !== "READY") {
      channel.sock.end(`${answer}\n`);
      return;
    }
    channel.sock.write("READY\n");
    this.readyConns.push(channel);
  }

  /** Simulate the loopback proxy claiming a READY conn for one stream. */
  claimOpen(host: string, port: number): ConnChannel {
    // Skip conns destroyed by earlier tests (close events are async).
    let channel = this.readyConns.shift();
    while (channel?.sock.destroyed) {
      channel = this.readyConns.shift();
    }
    if (channel === undefined) throw new Error("no READY conn to claim");
    channel.sock.write(`OPEN ${JSON.stringify({ host, port })}\n`);
    return channel;
  }

  destroyAll(): void {
    for (const channel of [...this.conns]) channel.sock.destroy();
  }

  async stop(): Promise<void> {
    this.destroyAll();
    const server = this.server;
    this.server = null;
    if (server !== null) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }
}

async function waitFor(fn: () => boolean, timeoutMs: number, label: string): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (fn()) return;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
    await new Promise((r) => setTimeout(r, 25));
  }
}

interface Ctx {
  dir: string;
  ingress: FakeIngress;
  target: net.Server;
  targetPort: number;
  grant: EgressGrant;
  otherPin: string;
}

const ctx: Ctx = {} as Ctx;

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for the manager tests");
  ctx.dir = mkdtempSync(join(tmpdir(), "muzzle-egress-manager-"));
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
  const selfSigned = (name: string): void => {
    run([
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-keyout",
      `${name}.key`,
      "-out",
      `${name}.crt`,
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=localhost",
    ]);
  };
  selfSigned("ingress");
  selfSigned("other");

  ctx.ingress = new FakeIngress(join(ctx.dir, "ingress.key"), join(ctx.dir, "ingress.crt"));
  await ctx.ingress.start();

  ctx.target = net.createServer((sock) => {
    sock.on("data", (chunk) => sock.write(chunk));
  });
  await new Promise<void>((resolve) => ctx.target.listen(0, "127.0.0.1", resolve));
  const address = ctx.target.address();
  ctx.targetPort = typeof address === "object" && address !== null ? address.port : 0;

  const pin = spkiPinOfCertificate(new X509Certificate(readFileSync(join(ctx.dir, "ingress.crt"))));
  ctx.otherPin = spkiPinOfCertificate(
    new X509Certificate(readFileSync(join(ctx.dir, "other.crt"))),
  );
  ctx.grant = {
    sessionId: SESSION_ID,
    exclaveId: EXCLAVE_ID,
    token: TOKEN,
    grantExpiresAt: Date.now() + 3_600_000,
    hubBootId: HUB_BOOT_ID,
    ingressHost: "127.0.0.1",
    ingressPort: ctx.ingress.port,
    ingressSpkiPins: [pin],
    allowlist: ["example.com"],
    allowedPorts: [ctx.targetPort],
  };
});

afterAll(async () => {
  await ctx.ingress.stop();
  await new Promise<void>((resolve) => ctx.target.close(() => resolve()));
  rmSync(ctx.dir, { recursive: true, force: true });
});

function makeManager(overrides: { grant?: EgressGrant; poolSize?: number }): EgressManager {
  return new EgressManager({
    grant: overrides.grant ?? ctx.grant,
    poolSize: overrides.poolSize ?? 2,
    allowPrivateTargets: true, // test-only: target is loopback
    resolveAll: async () => ["127.0.0.1"],
    dialTimeoutMs: 2_000,
  });
}

describe.skipIf(!hasOpenssl)("EgressManager pool", () => {
  test("fills the pool and waitReady resolves on the first READY", async () => {
    const manager = makeManager({});
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool fill");
    expect(manager.isReady).toBe(true);
    manager.stop("test done");
    expect(manager.isStopped).toBe(true);
    // Stopping is idempotent and answers late waiters false.
    manager.stop("again");
    expect(await manager.waitReady(100)).toBe(false);
  });

  test("an ingress SPKI pin mismatch is fatal (no retries)", async () => {
    const manager = makeManager({
      grant: { ...ctx.grant, sessionId: "bs_pin", ingressSpkiPins: [ctx.otherPin] },
    });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(false);
    expect(manager.isStopped).toBe(true);
    const connsBefore = ctx.ingress.conns.size;
    await new Promise((r) => setTimeout(r, 1_200));
    // No reconnect storm: the conn count does not grow back.
    expect(ctx.ingress.conns.size).toBeLessThanOrEqual(connsBefore + 1);
  });

  test("accepts the presented cert pin as the first entry (current pin)", async () => {
    const currentPin = ctx.grant.ingressSpkiPins[0];
    if (currentPin === undefined) throw new Error("test grant must carry a pin");
    const manager = makeManager({
      grant: {
        ...ctx.grant,
        sessionId: "bs_pin_current",
        ingressSpkiPins: [currentPin, ctx.otherPin],
      },
    });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    expect(manager.isStopped).toBe(false);
    manager.stop("test done");
  });

  test("accepts the presented cert pin as a later entry (next pin during rotation)", async () => {
    const currentPin = ctx.grant.ingressSpkiPins[0];
    if (currentPin === undefined) throw new Error("test grant must carry a pin");
    const manager = makeManager({
      grant: {
        ...ctx.grant,
        sessionId: "bs_pin_next",
        ingressSpkiPins: [ctx.otherPin, currentPin],
      },
    });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    expect(manager.isStopped).toBe(false);
    manager.stop("test done");
  });

  test("a HELLO ERR answer stops the pool without infinite retries", async () => {
    ctx.ingress.helloHandler = () => "ERR auth";
    try {
      const manager = makeManager({ grant: { ...ctx.grant, sessionId: "bs_auth" } });
      manager.start();
      expect(await manager.waitReady(5_000)).toBe(false);
      expect(manager.isStopped).toBe(true);
    } finally {
      ctx.ingress.helloHandler = () => "READY";
    }
  });

  test("refills the pool after a connection drop (backoff-bounded)", async () => {
    const manager = makeManager({ grant: { ...ctx.grant, sessionId: "bs_refill" } });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool fill");
    // Drop one ingress-side connection; the manager must re-dial.
    const victim = ctx.ingress.readyConns[0];
    expect(victim).toBeDefined();
    victim?.sock.destroy();
    await waitFor(() => manager.readyCount === 2, 8_000, "pool refill");
    manager.stop("test done");
  });
});

describe.skipIf(!hasOpenssl)("EgressManager OPEN serving", () => {
  test("serves OPEN through the policy dialer and pipes raw bytes", async () => {
    const manager = makeManager({ grant: { ...ctx.grant, sessionId: "bs_open" } });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool fill");

    const channel = ctx.ingress.claimOpen("example.com", ctx.targetPort);
    expect(await channel.readLine()).toBe("OK");
    // Raw pipe: ingress -> target echo -> ingress.
    channel.sock.write("ping-through-tunnel");
    const echoed = await channel.readBytes("ping-through-tunnel".length);
    expect(echoed.toString()).toBe("ping-through-tunnel");
    channel.sock.destroy();
    manager.stop("test done");
  });

  test("denies an OPEN outside the allowlist with ERR not_allowed", async () => {
    const manager = makeManager({ grant: { ...ctx.grant, sessionId: "bs_deny" } });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool fill");

    const channel = ctx.ingress.claimOpen("evil.example.net", ctx.targetPort);
    expect(await channel.readLine()).toBe("ERR not_allowed");
    channel.sock.destroy();
    manager.stop("test done");
  });

  test("denies an OPEN to a non-public answer with ERR dns_denied", async () => {
    // Same allowlisted host, but the resolver now returns a private answer
    // and the test-only knob is OFF for this manager.
    const manager = new EgressManager({
      grant: { ...ctx.grant, sessionId: "bs_dns" },
      poolSize: 1,
      allowPrivateTargets: false,
      resolveAll: async () => ["127.0.0.1"],
      dialTimeoutMs: 2_000,
    });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 1, 5_000, "pool fill");

    const channel = ctx.ingress.claimOpen("example.com", ctx.targetPort);
    expect(await channel.readLine()).toBe("ERR dns_denied");
    channel.sock.destroy();
    manager.stop("test done");
  });

  test("revoke propagates: dropped conns re-HELLO into ERR revoked and stop", async () => {
    const manager = makeManager({ grant: { ...ctx.grant, sessionId: "bs_revoke" } });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool fill");

    // Hub closed the session: the navigator kills the pool and rejects
    // re-HELLOs with ERR revoked.
    ctx.ingress.helloHandler = (hello) =>
      hello.sessionId === "bs_revoke" ? "ERR revoked" : "READY";
    ctx.ingress.destroyAll();
    try {
      await waitFor(() => manager.isStopped, 15_000, "manager stop after revoke");
    } finally {
      ctx.ingress.helloHandler = () => "READY";
    }
    expect(await manager.waitReady(100)).toBe(false);
  });
});

describe.skipIf(!hasOpenssl)("EgressManager R3 hardening", () => {
  test("ERR pool_full is nonfatal: the pool survives and recovers when the cap frees", async () => {
    ctx.ingress.helloHandler = () => "ERR pool_full";
    const manager = makeManager({ grant: { ...ctx.grant, sessionId: "bs_poolfull" } });
    try {
      manager.start();
      // Every HELLO is refused with pool_full: the manager must NOT stop.
      await new Promise((r) => setTimeout(r, 1_500));
      expect(manager.isStopped).toBe(false);
      expect(manager.readyCount).toBe(0);
      // When the navigator-side cap frees, the backoff refill recovers.
      ctx.ingress.helloHandler = () => "READY";
      expect(await manager.waitReady(10_000)).toBe(true);
      expect(manager.isStopped).toBe(false);
    } finally {
      ctx.ingress.helloHandler = () => "READY";
      manager.stop("test done");
    }
  }, 20_000);

  test("other HELLO ERR codes remain fatal", async () => {
    ctx.ingress.helloHandler = () => "ERR revoked";
    try {
      const manager = makeManager({ grant: { ...ctx.grant, sessionId: "bs_fatal" } });
      manager.start();
      expect(await manager.waitReady(5_000)).toBe(false);
      expect(manager.isStopped).toBe(true);
    } finally {
      ctx.ingress.helloHandler = () => "READY";
    }
  });

  test("defaultDialIngress bounds a blackholed TLS handshake with the dial timeout", async () => {
    // A TCP server that accepts and never answers the TLS ClientHello:
    // secureConnect never fires, so only the dial timeout can unblock.
    const held: net.Socket[] = [];
    const blackhole = net.createServer((sock) => {
      held.push(sock);
      sock.on("error", () => {});
      // Hold the socket open without reading or writing.
    });
    await new Promise<void>((resolve) => blackhole.listen(0, "127.0.0.1", resolve));
    const address = blackhole.address();
    const blackholePort = typeof address === "object" && address !== null ? address.port : 0;
    try {
      const grant: EgressGrant = {
        ...ctx.grant,
        sessionId: "bs_blackhole",
        ingressHost: "127.0.0.1",
        ingressPort: blackholePort,
      };
      const started = Date.now();
      await expect(defaultDialIngress(grant, 300)).rejects.toThrow(/timed out/);
      expect(Date.now() - started).toBeLessThan(5_000);
    } finally {
      // Destroy the held server-side sockets so close() cannot hang on them.
      for (const sock of held) sock.destroy();
      await new Promise<void>((resolve) => blackhole.close(() => resolve()));
    }
  });

  test("MAX_POOL_SIZE is aligned with the navigator READY cap (8)", async () => {
    const { MAX_POOL_SIZE } = await import("./manager");
    expect(MAX_POOL_SIZE).toBe(8);
  });
});
