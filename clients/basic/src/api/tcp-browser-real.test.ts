/**
 * Real-path browser.open integration test (round-4 verification gap).
 *
 * Drives the REAL client path end-to-end on loopback, without Docker:
 *   MCP tool (BrowserOpenTool.execute) -> real TcpApi.browserOpen -> real
 *   grant validation -> REAL EgressManager (real TLS dial + real SPKI pin
 *   verification against the plural ingressSpkiPins list) -> a real TLS
 *   ingress speaking HELLO/READY on loopback.
 *
 * The only fake is the ExclaveSession transport (the mTLS tunnel to the Hub),
 * which answers the browser.open op with a grant — the same seam the unit
 * tests use. Everything below it (grant parsing, manager construction, TLS,
 * pin verification, READY wait, MCP tool result) is the production code path.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import type { EgressGrant } from "@muzzle/protocol/egress-policy";
import { spkiPinOfCertificate } from "@muzzle/protocol/x509";
import type { ExclaveOutboundMessage } from "@muzzle/tunnel/exclave";
import type { Op } from "@muzzle/wire";
import { OpResult } from "@muzzle/wire";
import type { Config } from "../config";
import type {
  ExclaveEvent,
  ExclaveLimits,
  ExclaveOpAnswer,
  ExclaveSession,
  ExclaveSessionState,
  ExclaveSessionStateChange,
} from "../exclave/session";
import { BrowserOpenTool } from "../tools/browser";
import { TcpApi } from "./tcp";

const hasOpenssl = Bun.which("openssl") !== null;

const CONFIG: Config = {
  baseUrl: "http://muzzle.test",
  tcpPort: 8443,
  clientCert: "test-client-cert",
  clientKey: "test-client-key",
  serverCert: "test-server-cert",
  serverCerts: ["test-server-cert"],
  exclaveId: "ex_real-1",
  execdSocketPath: "/run/muzzle/exec.sock",
  execdVersionAllowed: "*",
  version: "0.2.0",
};

const HUB_BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";
/** Well-formed pin that never matches a real certificate (plural-list entry). */
const DUMMY_PIN = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

/** Minimal ExclaveSession fake: records ops, delivers scripted answers. */
class FakeSession implements ExclaveSession {
  readonly sentOps: Op[] = [];
  advertisedCapabilities = ["browser.open", "browser.close"];
  advertisedLimits: ExclaveLimits = { maxOpFrameBytes: 131_072, maxConcurrentOps: 4 };
  private readonly messageCallbacks: ((answer: ExclaveOpAnswer) => void)[] = [];
  private readonly eventCallbacks: ((event: ExclaveEvent) => void)[] = [];
  private readonly stateCallbacks: ((change: ExclaveSessionStateChange) => void)[] = [];

  constructor(private readonly answerFor: (op: Op) => Record<string, unknown>) {}

  state(): ExclaveSessionState {
    return "ready";
  }
  sessionId(): string | null {
    return "sess-fake";
  }
  isReady(): boolean {
    return true;
  }
  capabilities(): string[] {
    return this.advertisedCapabilities;
  }
  limits(): ExclaveLimits {
    return this.advertisedLimits;
  }
  sudoEnabled(): boolean {
    return false;
  }
  send(message: ExclaveOutboundMessage): boolean {
    this.sentOps.push(message as Op);
    return true;
  }
  onMessage(callback: (answer: ExclaveOpAnswer) => void): void {
    this.messageCallbacks.push(callback);
  }
  onEvent(callback: (event: ExclaveEvent) => void): () => void {
    this.eventCallbacks.push(callback);
    return () => {};
  }
  onStateChange(callback: (change: ExclaveSessionStateChange) => void): void {
    this.stateCallbacks.push(callback);
  }
  stop(): Promise<void> {
    return Promise.resolve();
  }

  lastOp(): Op {
    const op = this.sentOps.at(-1);
    if (op === undefined) throw new Error("no op was sent");
    return op;
  }

  /** Answer the last sent op with the scripted result. */
  answerLastOp(): void {
    const op = this.lastOp();
    const result = this.answerFor(op);
    for (const callback of [...this.messageCallbacks]) {
      callback(OpResult.build({ opId: op.opId, durationMs: 1, result }) as ExclaveOpAnswer);
    }
  }
}

/** Buffered line reader over one ingress-side TLS connection. */
class ConnChannel {
  private buf = Buffer.alloc(0);
  private readonly waiters: Array<(line: string) => void> = [];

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
      const idx = this.buf.indexOf(0x0a);
      if (idx === -1) return;
      const line = this.buf.subarray(0, idx).toString("utf8");
      this.buf = this.buf.subarray(idx + 1);
      this.waiters.shift();
      waiter(line);
    }
  }

  readLine(timeoutMs = 5_000): Promise<string> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("readLine timed out")), timeoutMs);
      this.waiters.push((line) => {
        clearTimeout(timer);
        resolve(line);
      });
      this.pump();
    });
  }
}

/** Real TLS ingress on loopback speaking HELLO/READY (validates the token). */
class FakeIngress {
  readonly hellos: Record<string, unknown>[] = [];
  private server: tls.Server | null = null;
  port = 0;

  constructor(
    private readonly keyPath: string,
    private readonly certPath: string,
    private readonly expectedToken: string,
  ) {}

  async start(): Promise<void> {
    this.server = tls.createServer(
      { key: readFileSync(this.keyPath), cert: readFileSync(this.certPath) },
      (sock) => {
        const channel = new ConnChannel(sock);
        void (async () => {
          let line: string;
          try {
            line = await channel.readLine();
          } catch {
            sock.destroy();
            return;
          }
          let hello: Record<string, unknown>;
          try {
            hello = JSON.parse(line) as Record<string, unknown>;
          } catch {
            sock.end("ERR bad_hello\n");
            return;
          }
          this.hellos.push(hello);
          if (hello.token !== this.expectedToken) {
            sock.end("ERR auth\n");
            return;
          }
          sock.write("READY\n");
          // Keep the READY conn open until the test tears down.
        })();
      },
    );
    await new Promise<void>((resolve) => {
      this.server?.listen(0, "127.0.0.1", () => resolve());
    });
    const address = this.server.address();
    this.port = typeof address === "object" && address !== null ? address.port : 0;
  }

  async stop(): Promise<void> {
    const server = this.server;
    this.server = null;
    if (server !== null) {
      server.close();
      await new Promise<void>((resolve) => setTimeout(resolve, 50));
    }
  }
}

interface Ctx {
  dir: string;
  ingress: FakeIngress;
  pin: string;
  token: string;
}

const ctx: Ctx = {} as Ctx;

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for the real-path test");
  ctx.dir = mkdtempSync(join(tmpdir(), "muzzle-tcp-browser-real-"));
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
  ctx.token = "b".repeat(64);
  ctx.pin = spkiPinOfCertificate(new X509Certificate(readFileSync(join(ctx.dir, "ingress.crt"))));
  ctx.ingress = new FakeIngress(
    join(ctx.dir, "ingress.key"),
    join(ctx.dir, "ingress.crt"),
    ctx.token,
  );
  await ctx.ingress.start();
});

afterAll(async () => {
  await ctx.ingress.stop();
  rmSync(ctx.dir, { recursive: true, force: true });
});

function makeGrant(sessionId: string, pins: string[]): EgressGrant {
  return {
    sessionId,
    exclaveId: CONFIG.exclaveId,
    token: ctx.token,
    grantExpiresAt: Date.now() + 3_600_000,
    hubBootId: HUB_BOOT_ID,
    ingressHost: "127.0.0.1",
    ingressPort: ctx.ingress.port,
    ingressSpkiPins: pins,
    allowlist: ["example.com"],
    allowedPorts: [443],
  };
}

/** TcpApi whose browser.open op is answered with the given grant. */
function makeApi(sessionId: string, pins: string[]): { api: TcpApi; session: FakeSession } {
  const grant = makeGrant(sessionId, pins);
  const session = new FakeSession((op) => {
    if (op.method === "browser.open") return { sessionId, grant };
    if (op.method === "browser.close") return { ok: true };
    return {};
  });
  const api = new TcpApi(CONFIG, session, {
    egress: { poolSize: 2, readyTimeoutMs: 8_000, allowPrivateTargets: true },
  });
  return { api, session };
}

describe.skipIf(!hasOpenssl)(
  "real-path browser.open (TcpApi -> EgressManager -> TLS ingress)",
  () => {
    test("MCP tool path: BrowserOpenTool.execute drives the real grant consumption", async () => {
      const sessionId = "bs_real-tool";
      const { api, session } = makeApi(sessionId, [ctx.pin, DUMMY_PIN]);
      const tool = new BrowserOpenTool(api);
      const pending = tool.execute({});
      // The tool awaits api.browserOpen, which awaits the op answer: deliver it.
      await new Promise((r) => setTimeout(r, 10));
      expect(session.lastOp().method).toBe("browser.open");
      session.answerLastOp();
      const result = (await pending) as { sessionId: string };
      // The MCP-facing result carries ONLY the sessionId — never the grant.
      expect(result).toEqual({ sessionId });
      // The real EgressManager dialed the real TLS ingress and passed the real
      // SPKI pin check against the plural list (current + dummy next pin).
      await new Promise((r) => setTimeout(r, 300));
      expect(ctx.ingress.hellos.length).toBeGreaterThanOrEqual(1);
      expect(ctx.ingress.hellos[0]?.sessionId).toBe(sessionId);
      expect(ctx.ingress.hellos[0]?.token).toBe(ctx.token);
      api.stopAllEgress("test done");
    });

    test("wrong pin list fails closed through the real path", async () => {
      const sessionId = "bs_real-badpin";
      const { api, session } = makeApi(sessionId, [DUMMY_PIN]);
      const pending = api.browserOpen();
      await new Promise((r) => setTimeout(r, 10));
      session.answerLastOp();
      // The real manager rejects the handshake (pin not in the list), never
      // reaches READY, and TcpApi fails closed.
      await expect(pending).rejects.toThrow("egress tunnel did not become ready");
      // No HELLO with a valid token ever completed: the pin check happens at
      // the TLS layer, before any protocol data flows.
      expect(ctx.ingress.hellos.find((h) => h.sessionId === sessionId)).toBeUndefined();
    });

    test("browserClose stops the real manager", async () => {
      const sessionId = "bs_real-close";
      const { api, session } = makeApi(sessionId, [ctx.pin]);
      const pending = api.browserOpen();
      await new Promise((r) => setTimeout(r, 10));
      session.answerLastOp();
      await expect(pending).resolves.toEqual({ sessionId });
      const closing = api.browserClose(sessionId);
      await new Promise((r) => setTimeout(r, 10));
      expect(session.lastOp().method).toBe("browser.close");
      session.answerLastOp();
      await expect(closing).resolves.toEqual({ ok: true });
    });
  },
);
