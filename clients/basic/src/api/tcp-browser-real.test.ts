/**
 * Real-path browser.open integration test (HTTP wire).
 *
 * Drives the REAL client path end-to-end on loopback, without Docker:
 *   MCP tool (BrowserOpenTool.execute) -> real TcpApi.browserOpen -> real
 *   grant validation -> REAL EgressManager (real TLS dial + real SPKI pin
 *   verification against the plural ingressSpkiPins list) -> a TLS ingress
 *   on loopback speaking the HTTP wire (phase-1 POST /egress/ready
 *   upgrade, then CONNECT per stream).
 *
 * The fakes are the same seams the old HELLO-wire version of this file
 * used: the ExclaveSession transport (the mTLS tunnel to the Hub, which
 * answers the browser.open op with a grant) and the ingress SERVER side.
 * Nothing on the client transport path (tool, TcpApi, grant parsing,
 * manager construction, TLS dial, pin verification, READY wait, CONNECT
 * serving, MCP tool result) is mocked.
 *
 * Bun 1.4.5 note (found while rewriting this file, since fixed in the
 * ingress): the node:http client automatically appends `Content-Length: 0`
 * to an empty POST, so the real manager's phase-1 request always carries
 * that header. The real navigator EgressIngress now accepts a zero
 * Content-Length as an empty body (and still rejects non-zero/malformed
 * Content-Length and any Transfer-Encoding), so the real manager completes
 * phase 1 against it. The HTTP-speaking fake ingress below mirrors that
 * rule, and the real-EgressIngress describe block runs both the wrong-pin
 * case (refused at the TLS layer, before any HTTP) and the full happy path
 * with the plural pin list.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import {
  EGRESS_HEADER_ERROR,
  EGRESS_HEADER_EXCLAVE_ID,
  EGRESS_HEADER_GRANT_EXPIRES_AT,
  EGRESS_HEADER_HUB_BOOT_ID,
  EGRESS_HEADER_SESSION_ID,
  EGRESS_READY_PATH,
  EGRESS_UPGRADE_TOKEN,
  type EgressGrant,
} from "@muzzle/protocol/egress-policy";
import { spkiPinOfCertificate } from "@muzzle/protocol/x509";
import type { ExclaveOutboundMessage } from "@muzzle/tunnel/exclave";
import type { Op } from "@muzzle/wire";
import { OpResult } from "@muzzle/wire";
import { EgressIngress } from "../../../../navigator/src/egress-ingress";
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

const STATUS_TEXT: Record<number, string> = {
  400: "Bad Request",
  401: "Unauthorized",
};

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(fn: () => boolean, timeoutMs: number, label: string): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (fn()) return;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
    await sleep(25);
  }
}

interface ParsedHead {
  line: string;
  headers: Record<string, string>;
}

function parseHead(head: string): ParsedHead {
  const lines = head.split("\r\n");
  const headers: Record<string, string> = {};
  for (const line of lines.slice(1)) {
    if (line === "") break;
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
  }
  return { line: lines[0] ?? "", headers };
}

/**
 * Read one HTTP head (up to CRLFCRLF) off a socket. The socket is paused
 * before resolving and any coalesced bytes after the head are unshifted
 * back, so a following raw pipe loses nothing. The next reader must resume
 * the socket explicitly (attaching a 'data' listener does not resume an
 * explicitly paused socket on Bun 1.4.5).
 */
function readHead(sock: tls.TLSSocket, label: string, timeoutMs = 5_000): Promise<string> {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const cleanup = (): void => {
      clearTimeout(timer);
      sock.off("data", onData);
      sock.off("close", onClose);
      sock.off("error", onClose);
    };
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`${label} timed out`));
    }, timeoutMs);
    const onData = (chunk: Buffer): void => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf("\r\n\r\n");
      if (idx === -1) return;
      cleanup();
      sock.pause();
      const rest = buf.subarray(idx + 4);
      if (rest.length > 0) sock.unshift(rest);
      resolve(buf.subarray(0, idx + 4).toString("latin1"));
    };
    const onClose = (): void => {
      cleanup();
      reject(new Error(`${label}: socket closed`));
    };
    sock.on("data", onData);
    sock.once("close", onClose);
    sock.once("error", onClose);
    sock.resume();
  });
}

/** Read exactly `n` payload bytes off a socket, resuming it first. */
function readPayload(sock: tls.TLSSocket, n: number, timeoutMs = 5_000): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error("readPayload timed out"));
    }, timeoutMs);
    const cleanup = (): void => {
      clearTimeout(timer);
      sock.off("data", onData);
    };
    const onData = (chunk: Buffer): void => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length < n) return;
      cleanup();
      resolve(buf.subarray(0, n));
    };
    sock.on("data", onData);
    sock.resume();
  });
}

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

interface RecordedPhase1 {
  sessionId: string;
  token: string;
  exclaveId: string;
  hubBootId: string;
  grantExpiresAt: string;
}

interface FakeSessionConfig {
  token: string;
  exclaveId: string;
  hubBootId: string;
  grantExpiresAt: number;
}

/**
 * Fake navigator ingress speaking the HTTP wire with raw parsing. Phase 1:
 * raw-read the POST /egress/ready upgrade head, validate the grant headers
 * against the registered session configs (unknown session / mismatch => 401
 * auth, like the real ingress), answer 101 Switching Protocols and park the
 * socket, or an error status with X-Muzzle-Error. Phase 2: claimConnect()
 * writes a raw CONNECT over a parked socket and raw-reads the answer.
 *
 * NOTE: a zero Content-Length is accepted as an empty body, mirroring the
 * fixed real ingress (Bun's http client auto-appends `Content-Length: 0`
 * to empty POSTs — see the file-header note).
 */
class FakeIngress {
  readonly conns = new Set<tls.TLSSocket>();
  readonly parked: Array<{ sock: tls.TLSSocket; sessionId: string }> = [];
  readonly phase1Requests: RecordedPhase1[] = [];
  private readonly sessions = new Map<string, FakeSessionConfig>();
  private server: tls.Server | null = null;
  port = 0;

  constructor(
    private readonly keyPath: string,
    private readonly certPath: string,
  ) {}

  registerSession(sessionId: string, cfg: FakeSessionConfig): void {
    this.sessions.set(sessionId, cfg);
  }

  parkedFor(sessionId: string): Array<{ sock: tls.TLSSocket; sessionId: string }> {
    return this.parked.filter((p) => p.sessionId === sessionId && !p.sock.destroyed);
  }

  async start(): Promise<void> {
    this.server = tls.createServer(
      {
        key: readFileSync(this.keyPath),
        cert: readFileSync(this.certPath),
        allowHalfOpen: true,
      },
      (sock) => this.onConnection(sock),
    );
    await new Promise<void>((resolve) => {
      this.server?.listen(0, "127.0.0.1", () => resolve());
    });
    const address = this.server.address();
    this.port = typeof address === "object" && address !== null ? address.port : 0;
  }

  private onConnection(sock: tls.TLSSocket): void {
    this.conns.add(sock);
    const cleanup = (): void => {
      this.conns.delete(sock);
      const idx = this.parked.findIndex((p) => p.sock === sock);
      if (idx !== -1) this.parked.splice(idx, 1);
    };
    sock.once("close", cleanup);
    sock.once("end", () => {
      cleanup();
      sock.destroy();
    });
    sock.on("error", () => {});
    void this.handlePhase1(sock).catch(() => {
      cleanup();
      sock.destroy();
    });
  }

  private answerFor(
    sessionId: string,
    headers: Record<string, string>,
  ): "accept" | { status: number; code: string } {
    const cfg = this.sessions.get(sessionId);
    if (cfg === undefined) return { status: 401, code: "auth" };
    if (headers.authorization !== `Bearer ${cfg.token}`) return { status: 401, code: "auth" };
    if (headers[EGRESS_HEADER_EXCLAVE_ID] !== cfg.exclaveId) return { status: 401, code: "auth" };
    if (headers[EGRESS_HEADER_HUB_BOOT_ID] !== cfg.hubBootId) return { status: 401, code: "auth" };
    if (headers[EGRESS_HEADER_GRANT_EXPIRES_AT] !== String(cfg.grantExpiresAt)) {
      return { status: 401, code: "auth" };
    }
    return "accept";
  }

  private async handlePhase1(sock: tls.TLSSocket): Promise<void> {
    const head = await readHead(sock, "phase-1 request");
    const { line, headers } = parseHead(head);
    const [method = "", path = ""] = line.split(" ");
    const sessionId = headers[EGRESS_HEADER_SESSION_ID] ?? "";
    this.phase1Requests.push({
      sessionId,
      token: (headers.authorization ?? "").replace(/^Bearer /, ""),
      exclaveId: headers[EGRESS_HEADER_EXCLAVE_ID] ?? "",
      hubBootId: headers[EGRESS_HEADER_HUB_BOOT_ID] ?? "",
      grantExpiresAt: headers[EGRESS_HEADER_GRANT_EXPIRES_AT] ?? "",
    });
    let answer: "accept" | { status: number; code: string };
    if (
      method !== "POST" ||
      path !== EGRESS_READY_PATH ||
      !(headers.connection ?? "").toLowerCase().includes("upgrade") ||
      (headers.upgrade ?? "").toLowerCase() !== EGRESS_UPGRADE_TOKEN
    ) {
      answer = { status: 400, code: "bad_request" };
    } else {
      answer = this.answerFor(sessionId, headers);
    }
    if (answer === "accept") {
      sock.write(
        "HTTP/1.1 101 Switching Protocols\r\n" +
          `Connection: Upgrade\r\nUpgrade: ${EGRESS_UPGRADE_TOKEN}\r\n\r\n`,
      );
      this.parked.push({ sock, sessionId });
      return;
    }
    const text = STATUS_TEXT[answer.status] ?? "Error";
    sock.end(
      `HTTP/1.1 ${answer.status} ${text}\r\n` +
        `${EGRESS_HEADER_ERROR}: ${answer.code}\r\n` +
        "Connection: close\r\nContent-Length: 0\r\n\r\n",
      () => sock.destroy(),
    );
    const fallback = setTimeout(() => sock.destroy(), 500);
    fallback.unref?.();
  }

  /** Claim a parked READY conn of the session and send a raw CONNECT. */
  async claimConnect(
    sessionId: string,
    authority: string,
  ): Promise<{ status: number; code: string | null; sock: tls.TLSSocket }> {
    const entry = this.parkedFor(sessionId)[0];
    if (entry === undefined) throw new Error(`no parked READY conn for ${sessionId}`);
    const idx = this.parked.indexOf(entry);
    this.parked.splice(idx, 1);
    const sock = entry.sock;
    sock.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
    const head = await readHead(sock, "CONNECT response");
    const { line, headers } = parseHead(head);
    const status = Number(line.split(" ")[1] ?? 0);
    return { status, code: headers[EGRESS_HEADER_ERROR] ?? null, sock };
  }

  async stop(): Promise<void> {
    for (const sock of [...this.conns]) sock.destroy();
    const server = this.server;
    this.server = null;
    if (server !== null) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }
}

interface Ctx {
  dir: string;
  ingress: FakeIngress;
  realIngress: EgressIngress;
  realIngressLogs: Array<Record<string, unknown>>;
  echoTarget: net.Server;
  echoPort: number;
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

  ctx.ingress = new FakeIngress(join(ctx.dir, "ingress.key"), join(ctx.dir, "ingress.crt"));
  await ctx.ingress.start();

  ctx.realIngressLogs = [];
  ctx.realIngress = new EgressIngress({
    host: "127.0.0.1",
    port: 0,
    tlsKeyPath: join(ctx.dir, "ingress.key"),
    tlsCertPath: join(ctx.dir, "ingress.crt"),
    log: (fields) => ctx.realIngressLogs.push(fields),
  });
  await ctx.realIngress.start();

  ctx.echoTarget = net.createServer((sock) => {
    sock.on("data", (chunk) => sock.write(chunk));
  });
  await new Promise<void>((resolve) => ctx.echoTarget.listen(0, "127.0.0.1", resolve));
  const address = ctx.echoTarget.address();
  ctx.echoPort = typeof address === "object" && address !== null ? address.port : 0;
});

afterAll(async () => {
  await ctx.ingress.stop();
  await ctx.realIngress.stop();
  await new Promise<void>((resolve) => ctx.echoTarget.close(() => resolve()));
  rmSync(ctx.dir, { recursive: true, force: true });
});

interface ApiOptions {
  ingressPort?: number;
  grantExpiresAt?: number;
  allowedPorts?: number[];
}

/**
 * TcpApi whose browser.open op is answered with the given grant. The grant's
 * auth fields are also registered on the fake ingress so its phase-1
 * validation mirrors the real ingress. Returns the grant so tests can
 * register the same session on the real ingress.
 */
function makeApi(
  sessionId: string,
  pins: string[],
  opts: ApiOptions = {},
): { api: TcpApi; session: FakeSession; grant: EgressGrant } {
  const grant: EgressGrant = {
    sessionId,
    exclaveId: CONFIG.exclaveId,
    token: ctx.token,
    grantExpiresAt: opts.grantExpiresAt ?? Date.now() + 3_600_000,
    hubBootId: HUB_BOOT_ID,
    ingressHost: "127.0.0.1",
    ingressPort: opts.ingressPort ?? ctx.ingress.port,
    ingressSpkiPins: pins,
    allowedPorts: opts.allowedPorts ?? [443],
  };
  ctx.ingress.registerSession(sessionId, {
    token: grant.token,
    exclaveId: grant.exclaveId,
    hubBootId: grant.hubBootId,
    grantExpiresAt: grant.grantExpiresAt,
  });
  const session = new FakeSession((op) => {
    if (op.method === "browser.open") return { sessionId, grant };
    if (op.method === "browser.close") return { ok: true };
    return {};
  });
  const api = new TcpApi(CONFIG, session, {
    egress: { poolSize: 2, readyTimeoutMs: 8_000, allowPrivateTargets: true },
  });
  return { api, session, grant };
}

describe.skipIf(!hasOpenssl)(
  "real-path browser.open (TcpApi -> EgressManager -> TLS -> HTTP ingress)",
  () => {
    test("MCP tool path: BrowserOpenTool.execute drives the real grant consumption", async () => {
      const sessionId = "bs_real-tool";
      const { api, session } = makeApi(sessionId, [ctx.pin, DUMMY_PIN]);
      const tool = new BrowserOpenTool(api);
      const pending = tool.execute({});
      // The tool awaits api.browserOpen, which awaits the op answer: deliver it.
      await sleep(10);
      expect(session.lastOp().method).toBe("browser.open");
      session.answerLastOp();
      const result = (await pending) as { sessionId: string };
      // The MCP-facing result carries ONLY the sessionId — never the grant.
      expect(result).toEqual({ sessionId });
      // The real EgressManager dialed the ingress over real TLS, passed the
      // real SPKI pin check against the plural list (current + dummy next
      // pin) and sent a well-formed phase-1 POST upgrade with the grant
      // headers, which the ingress validated and answered 101.
      await waitFor(() => ctx.ingress.parkedFor(sessionId).length >= 1, 5_000, "parked READY conn");
      const reqs = ctx.ingress.phase1Requests.filter((r) => r.sessionId === sessionId);
      expect(reqs.length).toBeGreaterThanOrEqual(1);
      expect(reqs[0]?.token).toBe(ctx.token);
      expect(reqs[0]?.exclaveId).toBe(CONFIG.exclaveId);
      expect(reqs[0]?.hubBootId).toBe(HUB_BOOT_ID);
      api.stopAllEgress("test done");
    });

    test("wrong pin list fails closed through the real path", async () => {
      const sessionId = "bs_real-badpin";
      const { api, session } = makeApi(sessionId, [DUMMY_PIN]);
      const pending = api.browserOpen();
      await sleep(10);
      session.answerLastOp();
      // The real manager rejects the handshake (pin not in the list), never
      // reaches READY, and TcpApi fails closed.
      await expect(pending).rejects.toThrow("egress tunnel did not become ready");
      // No phase-1 request with a valid token ever completed: the pin check
      // happens at the TLS layer, before any HTTP data flows.
      expect(ctx.ingress.phase1Requests.find((r) => r.sessionId === sessionId)).toBeUndefined();
      api.stopAllEgress("test done");
    });

    test("browserClose stops the real manager and tears down its pool", async () => {
      const sessionId = "bs_real-close";
      const { api, session } = makeApi(sessionId, [ctx.pin]);
      const pending = api.browserOpen();
      await sleep(10);
      session.answerLastOp();
      await expect(pending).resolves.toEqual({ sessionId });
      await waitFor(() => ctx.ingress.parkedFor(sessionId).length === 2, 5_000, "pool fill");
      const closing = api.browserClose(sessionId);
      await sleep(10);
      expect(session.lastOp().method).toBe("browser.close");
      session.answerLastOp();
      await expect(closing).resolves.toEqual({ ok: true });
      // browserClose stops the manager in a finally: the pool connections
      // die and leave the ingress-side parked list.
      await waitFor(() => ctx.ingress.parkedFor(sessionId).length === 0, 5_000, "pool teardown");
    });

    test("data plane: a CONNECT through the TcpApi-created manager echoes end-to-end", async () => {
      // IP-literal target: the TcpApi-created manager gets no resolver
      // injection, so the dial must not depend on DNS. The loopback literal
      // passes only because makeApi sets the test-only allowPrivateTargets
      // knob (production denies non-public IPs).
      const sessionId = "bs_real-echo";
      const { api, session } = makeApi(sessionId, [ctx.pin], {
        allowedPorts: [ctx.echoPort],
      });
      const pending = api.browserOpen();
      await sleep(10);
      session.answerLastOp();
      await expect(pending).resolves.toEqual({ sessionId });
      await waitFor(() => ctx.ingress.parkedFor(sessionId).length >= 1, 5_000, "parked READY conn");
      const { status, sock } = await ctx.ingress.claimConnect(
        sessionId,
        `127.0.0.1:${ctx.echoPort}`,
      );
      expect(status).toBe(200);
      const payload = "real-path-ping";
      sock.write(payload);
      const echoed = await readPayload(sock, payload.length);
      expect(echoed.toString("latin1")).toBe(payload);
      sock.destroy();
      api.stopAllEgress("test done");
    });
  },
);

describe.skipIf(!hasOpenssl)("real navigator EgressIngress integration", () => {
  test("wrong pin is refused at the TLS layer before any HTTP reaches the real ingress", async () => {
    const sessionId = "bs_real-ingress-badpin";
    const { api, session, grant } = makeApi(sessionId, [DUMMY_PIN], {
      ingressPort: ctx.realIngress.port,
    });
    ctx.realIngress.registerSession({
      sessionId,
      exclaveId: grant.exclaveId,
      token: grant.token,
      grantExpiresAt: grant.grantExpiresAt,
      hubBootId: grant.hubBootId,
    });
    const pending = api.browserOpen();
    await sleep(10);
    session.answerLastOp();
    await expect(pending).rejects.toThrow("egress tunnel did not become ready");
    // The pin check happens client-side right after the handshake: the real
    // ingress never parked a READY conn and never logged a phase-1 outcome
    // for this session.
    expect(ctx.realIngress.readyCount(sessionId)).toBe(0);
    expect(
      ctx.realIngressLogs.filter(
        (e) => e.event === "egress.conn.ready" && e.sessionId === sessionId,
      ),
    ).toEqual([]);
    api.stopAllEgress("test done");
  });

  // Happy path against the REAL ingress: the session is registered on it and
  // the full real path runs with the plural pin list (current + dummy next
  // pin). Bun's http client auto-appends `Content-Length: 0` to the manager's
  // empty phase-1 POST; the ingress accepts that as an empty body (see the
  // file-header note).
  test("happy path against the real ingress with the plural pin list", async () => {
    const sessionId = "bs_real-ingress-happy";
    const { api, session, grant } = makeApi(sessionId, [ctx.pin, DUMMY_PIN], {
      ingressPort: ctx.realIngress.port,
    });
    ctx.realIngress.registerSession({
      sessionId,
      exclaveId: grant.exclaveId,
      token: grant.token,
      grantExpiresAt: grant.grantExpiresAt,
      hubBootId: grant.hubBootId,
    });
    const pending = api.browserOpen();
    await sleep(10);
    session.answerLastOp();
    await expect(pending).resolves.toEqual({ sessionId });
    await waitFor(
      () => ctx.realIngress.readyCount(sessionId) >= 1,
      5_000,
      "real ingress READY pool",
    );
    api.stopAllEgress("test done");
  });
});
