#!/usr/bin/env bun

/**
 * External contract bench for the Muzzle server: starts the server from its
 * public entrypoint on a temp SQLite DB and verifies the HTTP/WS contract
 * end to end (30 checks), then prints startup/latency/RSS metrics. The
 * exclave TCP channel is exercised with the native v2 wire — the same codec
 * (`WireFrameReader` + `decodeFrame` + `encodeWireMessage`) the server and
 * the real client use, like `server/test/helpers.ts`.
 *
 * Usage:
 *   bun scripts/contract-bench.ts [--dir <worktree>] [--port 18112]
 *
 * `--dir` defaults to the current working directory; the label defaults to
 * the directory's basename. The server is started with MUZZLE_BUILD_MOCK=1
 * and a known admin password; every check uses the public contract only.
 */

import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { FIELD_MARKERS } from "@muzzle/protocol/vocabulary";
import {
  type BunTlsOptionsWithSigalgs,
  createCsr,
  TLS_SIGALGS_WITH_MLDSA,
  tlsSigalgsForCerts,
} from "@muzzle/protocol/x509";
import {
  Attest,
  decodeFrame,
  encodeWireMessage,
  Hello,
  isWireError,
  MESSAGE_TYPE,
  type WireCloseCode,
  WireFrameReader,
  type WireMessage,
} from "@muzzle/wire";
import { buildExclaveWithArtifact } from "../server/test/build-exclave";

/** The `deadlineMs` every bench OP frame carries; the v2 schema requires it. */
const BENCH_OP_DEADLINE_MS = 30_000;

type Check = { name: string; ok: boolean; detail?: string };
type Metrics = {
  label: string;
  dir: string;
  startupMs: number | null;
  rssKb: number | null;
  latencyMs: { p50: number; p95: number; mean: number } | null;
  checks: Check[];
  error?: string;
};
type WsMessage = Record<string, unknown>;

interface Args {
  label: string;
  dir: string;
  port: number;
  password: string;
  entry: string;
}

function argValue(argv: string[], name: string, fallback?: string): string | undefined {
  const index = argv.indexOf(`--${name}`);
  return index >= 0 ? argv[index + 1] : fallback;
}

function parseArgs(): Args {
  const argv = process.argv.slice(2);
  const dir = argValue(argv, "dir", process.cwd()) ?? process.cwd();
  return {
    label: argValue(argv, "label", basename(dir)) ?? basename(dir),
    dir,
    port: Number(argValue(argv, "port", "18112")),
    password: argValue(argv, "password", "test") ?? "test",
    entry: argValue(argv, "entry", "server/src/index.ts") ?? "server/src/index.ts",
  };
}

const args = parseArgs();
const checks: Check[] = [];
const tempRoot = await mkdtemp(join(tmpdir(), "muzzle-bench-"));
const dbPath = join(tempRoot, "muzzle.db");
const artifactDir = join(tempRoot, "artifacts");
const staticDir = join(tempRoot, "static");
const logPath = join(tempRoot, "server.log");
await mkdir(staticDir, { recursive: true });
await writeFile(join(staticDir, "index.html"), "<!doctype html><html><body>spa-ok</body></html>");

let server: ReturnType<typeof Bun.spawn> | null = null;
const base = `http://127.0.0.1:${args.port}`;
let token = "";
let startupMs: number | null = null;
let rssKb: number | null = null;

function record(name: string, ok: boolean, detail?: string) {
  checks.push({ name, ok, detail });
  const mark = ok ? "ok  " : "FAIL";
  console.log(`[${mark}] ${name}${detail ? ` — ${detail}` : ""}`);
}

async function check(name: string, fn: () => Promise<unknown>) {
  try {
    const detail = await fn();
    record(name, true, typeof detail === "string" ? detail : undefined);
  } catch (error) {
    record(name, false, error instanceof Error ? error.message : String(error));
  }
}

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function envFor(extra: Record<string, string> = {}): Record<string, string> {
  return {
    ...process.env,
    NODE_ENV: "production",
    API_PORT: String(args.port),
    MUZZLE_WEB_PASSWORD: args.password,
    MUZZLE_DB_PATH: dbPath,
    MUZZLE_ARTIFACT_DIR: artifactDir,
    MUZZLE_BUILD_MOCK: "1",
    MUZZLE_STATIC_DIR: staticDir,
    MUZZLE_SESSION_HEARTBEAT_MS: "1000",
    MUZZLE_SESSION_TIMEOUT_MS: "5000",
    MUZZLE_EXCLAVE_TCP_PORT: String(args.port + 1),
    ...extra,
  } as Record<string, string>;
}

async function probeHealth(): Promise<boolean> {
  try {
    const response = await fetch(`${base}/api/health`, { signal: AbortSignal.timeout(500) });
    return response.ok;
  } catch {
    return false;
  }
}

async function startServer(extra: Record<string, string> = {}, measure = false): Promise<void> {
  const started = performance.now();
  const command = `exec bun ${JSON.stringify(args.entry)} >> ${JSON.stringify(logPath)} 2>&1`;
  server = Bun.spawn(["sh", "-c", command], {
    cwd: args.dir,
    env: envFor(extra),
    stdout: "ignore",
    stderr: "ignore",
  });

  const deadline = Date.now() + 45_000;
  while (Date.now() < deadline) {
    if (await probeHealth()) {
      if (measure) startupMs = Math.round(performance.now() - started);
      return;
    }
    await Bun.sleep(10);
  }
  throw new Error(`server did not become healthy; see ${logPath}`);
}

async function stopServer(signal: number | NodeJS.Signals = "SIGTERM"): Promise<void> {
  if (!server) return;
  try {
    server.kill(signal);
  } catch {
    // already dead
  }
  await Promise.race([server.exited, Bun.sleep(3_000)]);
  server = null;
  await Bun.sleep(150);
}

async function login(password = args.password): Promise<Response> {
  return fetch(`${base}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ password }),
  });
}

async function api(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (token) headers.set("authorization", `Bearer ${token}`);
  if (init.body && !headers.has("content-type")) headers.set("content-type", "application/json");
  return fetch(`${base}${path}`, { ...init, headers });
}

async function json<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await api(path, init);
  const text = await response.text();
  if (!response.ok) {
    throw new Error(`${init.method ?? "GET"} ${path} -> ${response.status}: ${text}`);
  }
  return JSON.parse(text) as T;
}

/**
 * 0.10.8 T22: production secret defaults are deny-by-default (no exclave
 * grants, approval required, empty allowed_bins deny-all). Bench secrets that
 * a mock exclave must read or inject opt into access explicitly — scope
 * 'all' plus approval off, and the bins the check injects through — the same
 * explicit opt-in the e2e helpers use.
 */
async function createBenchSecret(body: Record<string, unknown>): Promise<{ id: string }> {
  const created = await json<{ id: string }>("/api/secrets", {
    method: "POST",
    body: JSON.stringify({ requireApproval: false, ...body }),
  });
  await json(`/api/secrets/${created.id}/exclave-acl`, {
    method: "PATCH",
    body: JSON.stringify({ scope: "all", exclaveIds: [] }),
  });
  return created;
}

function wsAdminUrl(): string {
  return `ws://127.0.0.1:${args.port}/ws/admin`;
}

interface ExclaveBenchCreds {
  clientCert: string;
  clientKey: string;
  serverCert: string;
  tcpPort: number;
}

const credsByExclaveId = new Map<string, ExclaveBenchCreds>();

/**
 * Minimal WebSocket-shaped adapter over the exclave mTLS TCP channel, so the
 * bench's waiters (open/message/close) keep working unchanged. The wire is
 * the native v2 channel (10-byte header, typed messages): frames are parsed
 * with `WireFrameReader` + `decodeFrame` and written with `encodeWireMessage`,
 * exactly like `server/test/helpers.ts`; only the event surface stays
 * WebSocket-shaped, and every decoded message reaches the waiters as-is (its
 * `type` is the numeric `MESSAGE_TYPE`).
 */
class TcpWsAdapter {
  private readonly listeners = new Map<string, Set<(event: never) => void>>();
  private socket: Bun.Socket<undefined> | undefined;
  private readonly reader = new WireFrameReader();
  private bye: { code: number; reason: string; retryAfterMs?: number } | undefined;
  /** The last close (BYE or fallback), replayed to close listeners that register late. */
  private lastClose: { code: number; reason: string; retryAfterMs?: number } | undefined;
  private opened = false;
  private closeEmitted = false;
  /**
   * TLS handshake gate: Bun drops a frame written before the handshake
   * settles, so early writes are buffered and flushed once it does — the same
   * guard the tunnel's own dialer and the test helpers carry.
   */
  private handshakeSettled = false;
  private readonly pendingWrites: Uint8Array[] = [];

  private constructor() {}

  static async connect(creds: ExclaveBenchCreds | undefined): Promise<TcpWsAdapter> {
    const adapter = new TcpWsAdapter();
    // `sigalgs` is honoured at runtime but missing from bun-types, same as in
    // the exclave client and the server listener.
    const tls: BunTlsOptionsWithSigalgs = creds
      ? {
          cert: creds.clientCert,
          key: creds.clientKey,
          ca: creds.serverCert,
          serverName: "127.0.0.1",
          rejectUnauthorized: true,
          // Bun 1.4.5 omits mldsa65 from the default list; this adapter is a
          // second v2 client, so it must ask like the real one.
          sigalgs: tlsSigalgsForCerts([creds.serverCert, creds.clientCert]),
        }
      : {
          // No client cert, but the server may still present ML-DSA-65.
          rejectUnauthorized: false,
          sigalgs: TLS_SIGALGS_WITH_MLDSA,
        };
    const socket = await Bun.connect({
      hostname: "127.0.0.1",
      port: creds?.tcpPort ?? args.port + 1,
      tls,
      socket: {
        open(s) {
          adapter.socket = s;
          adapter.markOpened();
        },
        handshake() {
          adapter.handshakeSettled = true;
          adapter.flushPending();
        },
        data(_s, chunk) {
          adapter.onData(chunk);
        },
        close() {
          adapter.handshakeSettled = true;
          adapter.emitClose(adapter.bye ?? { code: 1006, reason: "closed" });
        },
        error(_s, error) {
          adapter.emit("error", error as never);
        },
      },
    });
    adapter.socket = socket;
    adapter.markOpened();
    return adapter;
  }

  addEventListener(type: string, fn: (event: never) => void): void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(fn);
    // Replay: a waiter may register after the socket already opened or closed
    // (both can happen while `connect` is still resolving), and the single
    // emit would otherwise be lost to it.
    if (type === "open" && this.opened) fn({} as never);
    if (type === "close" && this.closeEmitted && this.lastClose !== undefined) {
      fn(this.lastClose as never);
    }
  }

  removeEventListener(type: string, fn: (event: never) => void): void {
    this.listeners.get(type)?.delete(fn);
  }

  private emit(type: string, event: never): void {
    for (const fn of this.listeners.get(type) ?? []) fn(event);
  }

  private markOpened(): void {
    if (this.opened) return;
    this.opened = true;
    this.emit("open", {} as never);
  }

  private emitClose(close: { code: number; reason: string; retryAfterMs?: number }): void {
    if (this.closeEmitted) return;
    this.closeEmitted = true;
    this.lastClose = close;
    this.emit("close", close as never);
  }

  private flushPending(): void {
    for (const bytes of this.pendingWrites.splice(0)) {
      try {
        this.socket?.write(bytes);
      } catch {
        // Already gone.
      }
    }
  }

  /** Writes one encoded v2 frame, buffering it until the TLS handshake settles. */
  private write(message: WireMessage): void {
    let bytes: Uint8Array;
    try {
      bytes = encodeWireMessage(message);
    } catch {
      // An unencodable message simply does not go out, like in the tunnel.
      return;
    }
    if (!this.handshakeSettled) {
      this.pendingWrites.push(bytes);
      return;
    }
    try {
      this.socket?.write(bytes);
    } catch {
      // Already gone.
    }
  }

  private onData(chunk: Uint8Array): void {
    let frames: ReturnType<WireFrameReader["push"]>;
    try {
      frames = this.reader.push(chunk);
    } catch (error) {
      if (isWireError(error) && error.code === "too_large") {
        this.emitClose({ code: 1009, reason: "frame_too_large" });
        return;
      }
      throw error;
    }
    for (const frame of frames) {
      const message = decodeFrame(frame);
      if (message.type === MESSAGE_TYPE.BYE) {
        this.bye = {
          code: message.code,
          reason: message.reason,
          ...(message.retryAfterMs === undefined ? {} : { retryAfterMs: message.retryAfterMs }),
        };
        continue;
      }
      // Kernel-plane mirrors: answer the server's pings like the real client,
      // and ack a shutdown DRAIN so `hubServer.shutdown` never waits out its
      // 5 s drain deadline.
      if (message.type === MESSAGE_TYPE.PING) {
        this.write({ type: MESSAGE_TYPE.PONG, ts: Date.now(), echo: message.ts });
      }
      if (message.type === MESSAGE_TYPE.DRAIN) {
        this.write({ type: MESSAGE_TYPE.DRAIN_ACK, inFlight: 0 });
      }
      this.emit("message", { data: message } as never);
    }
  }

  send(data: string): void {
    this.write(JSON.parse(data) as WireMessage);
  }

  close(code = 1000, reason = ""): void {
    this.bye = { code, reason };
    this.write({ type: MESSAGE_TYPE.BYE, code: code as WireCloseCode, reason });
    this.flushPending();
    this.socket?.end();
  }
}

/** Exclave transport: mTLS TCP (v2 wire); unknown ids connect without a client cert. */
async function exclaveConnect(exclaveId: string): Promise<WebSocket> {
  const creds = credsByExclaveId.get(exclaveId);
  return (await TcpWsAdapter.connect(creds)) as unknown as WebSocket;
}

/** Admin transport: a Bearer session token (what the web BFF forwards). */
function adminConnect(): WebSocket {
  return new WebSocket(wsAdminUrl(), { headers: { authorization: `Bearer ${token}` } });
}

interface MessageWaiter {
  ws: WebSocket;
  predicate: (value: WsMessage) => boolean;
  resolve: (value: WsMessage) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
  onMessage: (event: MessageEvent) => void;
  onClose: (event: CloseEvent) => void;
}

function parseWsMessage(data: unknown): WsMessage | undefined {
  // The admin WS delivers JSON strings; the exclave adapter already delivers
  // decoded v2 wire messages.
  if (typeof data === "object" && data !== null) return data as WsMessage;
  try {
    return JSON.parse(String(data)) as WsMessage;
  } catch {
    return undefined;
  }
}

function cleanupWaiter(waiter: MessageWaiter): void {
  clearTimeout(waiter.timer);
  waiter.ws.removeEventListener("message", waiter.onMessage);
  waiter.ws.removeEventListener("close", waiter.onClose);
}

function handleWaiterMessage(waiter: MessageWaiter, event: MessageEvent): void {
  const value = parseWsMessage(event.data);
  if (!value || !waiter.predicate(value)) return;
  cleanupWaiter(waiter);
  waiter.resolve(value);
}

function handleWaiterClose(waiter: MessageWaiter, event: CloseEvent): void {
  cleanupWaiter(waiter);
  waiter.reject(new Error(`WebSocket closed while waiting: ${event.code} ${event.reason}`));
}

function waitForMessage(
  ws: WebSocket,
  predicate: (value: WsMessage) => boolean,
  timeoutMs = 5_000,
): Promise<WsMessage> {
  return new Promise((resolve, reject) => {
    const waiter = { ws, predicate, resolve, reject } as MessageWaiter;
    waiter.onMessage = handleWaiterMessage.bind(null, waiter);
    waiter.onClose = handleWaiterClose.bind(null, waiter);
    waiter.timer = setTimeout(() => {
      cleanupWaiter(waiter);
      reject(new Error("timeout waiting for WebSocket message"));
    }, timeoutMs);
    ws.addEventListener("message", waiter.onMessage);
    ws.addEventListener("close", waiter.onClose);
  });
}

function waitForOpen(ws: WebSocket, timeoutMs = 5_000): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timeout opening WebSocket")), timeoutMs);
    ws.addEventListener("open", () => {
      clearTimeout(timer);
      resolve();
    });
    ws.addEventListener("error", () => {
      clearTimeout(timer);
      reject(new Error("WebSocket error during open"));
    });
  });
}

function waitForClose(ws: WebSocket, timeoutMs = 5_000): Promise<CloseEvent> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timeout closing WebSocket")), timeoutMs);
    ws.addEventListener("close", (event) => {
      clearTimeout(timer);
      resolve(event);
    });
  });
}

/** The full HELLO the bench client sends; the hub's `onHello` ignores the fields. */
function makeHello(): WireMessage {
  return Hello.build({
    tenant: "bench",
    agentId: "contract-bench-agent",
    instanceId: crypto.randomUUID(),
    bootId: crypto.randomUUID(),
    nonce: crypto.randomUUID(),
    resume: null,
    capabilities: [],
    clientTime: new Date().toISOString(),
  });
}

/** The ATTEST the bench client sends; no pins, so the rotation gate stays open. */
function makeAttest(): WireMessage {
  return Attest.build({ pins: [], posture: {}, binaryVersion: "contract-bench" });
}

/**
 * Drives the v2 handshake — HELLO → WELCOME → ATTEST → READY — and resolves
 * with the WELCOME. The session row is created at admission (READY), so every
 * check that expects a session must complete the handshake, not just await
 * the WELCOME.
 */
async function v2Handshake(ws: WebSocket): Promise<WsMessage> {
  ws.send(JSON.stringify(makeHello()));
  const welcome = await waitForMessage(ws, (message) => message.type === MESSAGE_TYPE.WELCOME);
  ws.send(JSON.stringify(makeAttest()));
  await waitForMessage(ws, (message) => message.type === MESSAGE_TYPE.READY);
  return welcome;
}

/** Sends one v2 op and waits for the RESULT/ERROR frame echoing its opId. */
async function opRequest(
  ws: WebSocket,
  opId: number,
  method: string,
  params: Record<string, unknown> = {},
  timeoutMs = 5_000,
): Promise<WsMessage> {
  const response = waitForMessage(
    ws,
    (message) =>
      (message.type === MESSAGE_TYPE.RESULT || message.type === MESSAGE_TYPE.ERROR) &&
      message.opId === opId,
    timeoutMs,
  );
  ws.send(
    JSON.stringify({
      type: MESSAGE_TYPE.OP,
      opId,
      method,
      params,
      deadlineMs: BENCH_OP_DEADLINE_MS,
    }),
  );
  return response;
}

interface BuiltExclave {
  exclave: { id: string; name: string; token: string; sizeBytes: number; status: string };
  fileName: string;
  exclaveId: string;
}

async function buildMockExclave(name: string): Promise<BuiltExclave> {
  const { response: payload, artifact: download } = await buildExclaveWithArtifact(api, {
    name,
    baseUrl: "http://127.0.0.1",
    port: args.port,
    target: "bun-linux-x64",
  });
  const body = await download.text();
  try {
    const artifact = JSON.parse(body) as {
      runtime?: {
        exclaveTcpPort?: number;
        clientCert?: string;
        clientKey?: string;
        enrollToken?: string;
        serverCert?: string;
      };
    };
    const runtime = artifact.runtime;
    if (runtime?.clientCert && runtime?.clientKey && runtime?.serverCert) {
      credsByExclaveId.set(payload.exclave.id, {
        clientCert: runtime.clientCert,
        clientKey: runtime.clientKey,
        serverCert: runtime.serverCert,
        tcpPort: runtime.exclaveTcpPort || args.port + 1,
      });
    } else if (runtime?.enrollToken && runtime?.serverCert) {
      // 0.10.10 T24b: the default mock artifact carries no client key — only an
      // enrollment token. Enroll a fresh keypair through the real endpoint,
      // exactly like the compiled binary does at first run.
      const csr = createCsr({ cn: payload.exclave.id, algorithm: "ml-dsa-65" });
      const enroll = await fetch(`${base}/api/exclaves/${payload.exclave.id}/enroll`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${runtime.enrollToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ csr: csr.csrPem }),
      });
      if (enroll.status !== 200) {
        throw new Error(`enrollment failed: ${enroll.status} ${await enroll.text()}`);
      }
      const issued = (await enroll.json()) as { certificate: string };
      credsByExclaveId.set(payload.exclave.id, {
        clientCert: issued.certificate,
        clientKey: csr.keyPem,
        serverCert: runtime.serverCert,
        tcpPort: runtime.exclaveTcpPort || args.port + 1,
      });
    }
  } catch {
    // real binary, no embedded credentials available
  }
  assert(
    credsByExclaveId.has(payload.exclave.id),
    "mock artifact did not contain mTLS credentials",
  );
  return { ...payload, exclaveId: payload.exclave.id };
}

async function measureLatency(): Promise<{ p50: number; p95: number; mean: number }> {
  for (let i = 0; i < 20; i += 1) await api("/api/secrets");
  const samples: number[] = [];
  for (let i = 0; i < 200; i += 1) {
    const started = performance.now();
    const response = await api("/api/secrets");
    await response.arrayBuffer();
    samples.push(performance.now() - started);
  }
  samples.sort((a, b) => a - b);
  return {
    p50: Number(percentile(samples, 0.5).toFixed(2)),
    p95: Number(percentile(samples, 0.95).toFixed(2)),
    mean: Number((samples.reduce((a, b) => a + b, 0) / samples.length).toFixed(2)),
  };
}

/** Extracts `exclave.id` from a WS event payload without trusting its shape. */
function messageExclaveId(message: WsMessage): string | undefined {
  const exclave = message.exclave;
  if (typeof exclave !== "object" || exclave === null || !("id" in exclave)) return undefined;
  return typeof exclave.id === "string" ? exclave.id : undefined;
}

function percentile(sortedSamples: number[], p: number): number {
  return (
    sortedSamples[Math.min(sortedSamples.length - 1, Math.floor(p * sortedSamples.length))] ?? 0
  );
}

async function rss(): Promise<number | null> {
  if (!server) return null;
  try {
    const result = Bun.spawnSync(["ps", "-o", "rss=", "-p", String(server.pid)]);
    const value = Number(result.stdout.toString().trim());
    return Number.isFinite(value) ? value : null;
  } catch {
    return null;
  }
}

async function main(): Promise<Metrics> {
  await startServer({}, true);

  await check("health is public and reports the product version", async () => {
    const response = await fetch(`${base}/api/health`);
    assert(response.ok, `status ${response.status}`);
    const body = (await response.json()) as { ok?: boolean; version?: unknown; commit?: unknown };
    assert(body.ok === true, "missing ok:true");
    // The console reads both from here; `dev` is the working-tree commit.
    assert(
      typeof body.version === "string" && /^\d+\.\d+\.\d+/.test(body.version),
      `version ${String(body.version)}`,
    );
    assert(typeof body.commit === "string" && body.commit.length > 0, "missing commit");
  });

  await check("unauthenticated exclaves -> 401", async () => {
    const response = await fetch(`${base}/api/exclaves`);
    assert(response.status === 401, `status ${response.status}`);
  });

  await check("login returns a session token and no cookie", async () => {
    const response = await login();
    assert(response.ok, `status ${response.status}`);
    assert(!response.headers.has("set-cookie"), "server must not set a browser cookie");
    const body = (await response.json()) as {
      token?: string;
      user?: { name?: string };
      expiresAt?: string;
    };
    assert(typeof body.token === "string" && body.token.length > 0, "missing token");
    assert(body.user?.name, "missing user.name");
    assert(body.expiresAt, "missing expiresAt");
    token = body.token;
  });

  await check("wrong password -> 401", async () => {
    const response = await login("definitely-wrong");
    assert(response.status === 401, `status ${response.status}`);
  });

  await check("session endpoint returns user", async () => {
    const body = await json<{ authenticated?: boolean; user?: { name?: string } }>(
      "/api/auth/session",
    );
    assert(body.authenticated === true, "missing authenticated:true");
    assert(body.user?.name, "missing user.name");
  });

  await check("pairing code is six digits and redeems once for a bearer", async () => {
    const issue = await api("/api/auth/pair", { method: "POST" });
    assert(issue.ok, `issue status ${issue.status}`);
    assert(!issue.headers.has("set-cookie"), "issuing a code must not set a cookie");

    const { code, expires_in } = (await issue.json()) as { code?: string; expires_in?: number };
    assert(typeof code === "string" && /^\d{6}$/.test(code), `expected 6 digits, got ${code}`);
    assert(expires_in === 300, `unexpected expires_in ${expires_in}`);

    const redeem = await fetch(`${base}/api/auth/pair/consume`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code }),
    });
    assert(redeem.ok, `redeem status ${redeem.status}`);
    assert(!redeem.headers.has("set-cookie"), "consume must not set a cookie");
    const body = (await redeem.json()) as { token?: string };
    assert(typeof body.token === "string" && body.token.length > 0, "missing token");

    const again = await fetch(`${base}/api/auth/pair/consume`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code }),
    });
    assert(again.status === 401, `second redeem status ${again.status}`);
  });

  let browserCookie = "";

  await check("redeem sets the HttpOnly browser cookie once", async () => {
    const issue = await api("/api/auth/pair", { method: "POST" });
    const { code } = (await issue.json()) as { code: string };

    // A real browser always sends Origin on a POST; the strict redeem guard
    // (0.10.5) requires the non-empty same-origin one.
    const redeem = await fetch(`${base}/api/auth/pair/redeem`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: base },
      body: JSON.stringify({ code: `${code.slice(0, 3)} ${code.slice(3)}` }),
    });
    assert(redeem.status === 200, `redeem status ${redeem.status}`);
    const setCookie = redeem.headers.get("set-cookie") ?? "";
    assert(setCookie.includes("HttpOnly"), "cookie is not HttpOnly");
    assert(setCookie.includes("SameSite=Lax"), "cookie is not SameSite=Lax");
    browserCookie = setCookie.split(";")[0] ?? "";
    assert(browserCookie.length > 20, "missing browser cookie");

    const again = await fetch(`${base}/api/auth/pair/redeem`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: base },
      body: JSON.stringify({ code }),
    });
    assert(again.status === 401, `second redeem status ${again.status}`);
  });

  await check("a cross-origin redeem is blocked and does not spend the code", async () => {
    const issue = await api("/api/auth/pair", { method: "POST" });
    const { code } = (await issue.json()) as { code: string };

    const blocked = await fetch(`${base}/api/auth/pair/redeem`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: "https://evil.example" },
      body: JSON.stringify({ code }),
    });
    assert(blocked.status === 403, `blocked status ${blocked.status}`);

    const redeem = await fetch(`${base}/api/auth/pair/consume`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code }),
    });
    assert(redeem.ok, `code spent by a blocked attempt: ${redeem.status}`);
  });

  await check("the sixth bad guess from one IP gets 429", async () => {
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const response = await fetch(`${base}/api/auth/pair/consume`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ code: "000000" }),
      });
      assert(response.status === 401, `attempt ${attempt} status ${response.status}`);
    }

    const blocked = await fetch(`${base}/api/auth/pair/consume`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code: "000000" }),
    });
    assert(blocked.status === 429, `blocked status ${blocked.status}`);
    assert(Number(blocked.headers.get("retry-after")) > 0, "missing retry-after");
  });

  await check("the browser cookie authenticates /api directly", async () => {
    const response = await fetch(`${base}/api/auth/session`, {
      headers: { cookie: browserCookie },
    });
    assert(response.ok, `status ${response.status}`);
    const body = (await response.json()) as { authenticated?: boolean };
    assert(body.authenticated === true, "missing authenticated:true");
  });

  await check("cross-site mutations with the cookie are blocked", async () => {
    const response = await fetch(`${base}/api/secrets`, {
      method: "POST",
      headers: {
        cookie: browserCookie,
        origin: "https://evil.example",
        "content-type": "application/json",
      },
      body: JSON.stringify({}),
    });
    assert(response.status === 403, `status ${response.status}`);
  });

  await check("logout clears the browser cookie", async () => {
    const response = await fetch(`${base}/api/auth/logout`, {
      method: "POST",
      headers: { cookie: browserCookie, origin: base },
    });
    assert(response.ok, `status ${response.status}`);
    assert((response.headers.get("set-cookie") ?? "").includes("Max-Age=0"), "cookie not cleared");
  });

  await check("exclaves is an array", async () => {
    const body = await json<unknown>("/api/exclaves");
    assert(Array.isArray(body), "response is not an array");
  });

  await check("secrets is an array", async () => {
    const body = await json<unknown>("/api/secrets");
    assert(Array.isArray(body), "response is not an array");
  });

  await check("secret create/list/patch/delete", async () => {
    const key = `bench_${Date.now()}`;
    const created = await json<{ id: string; key: string; modes: { plain: boolean } }>(
      "/api/secrets",
      {
        method: "POST",
        body: JSON.stringify({
          key,
          value: "bench-value-1234",
          modes: { plain: false, inject: true, browser: true },
          allowedDomains: ["example.com"],
          allowedBins: [],
        }),
      },
    );
    assert(created.key === key, "key mismatch");
    assert(created.modes.plain === false, "plain should be false");
    const list =
      await json<Array<{ key: string; maskedFields?: Record<string, unknown> }>>("/api/secrets");
    const row = list.find((item) => item.key === key);
    assert(row, "created secret missing from list");
    assert(!("value" in row), "list leaked value");
    assert(row?.maskedFields?.value, "missing maskedFields.value");
    const patched = await json<{ modes: { plain: boolean } }>(`/api/secrets/${created.id}`, {
      method: "PATCH",
      body: JSON.stringify({ modes: { plain: true, inject: true, browser: true } }),
    });
    assert(patched.modes.plain === true, "patch did not toggle plain");
    const deleted = await api(`/api/secrets/${created.id}`, { method: "DELETE" });
    assert(deleted.status === 204, `delete status ${deleted.status}`);
  });

  let built: BuiltExclave | null = null;

  await check("build mock exclave + download", async () => {
    built = await buildMockExclave(`bench${Date.now().toString(36)}`);
    assert(built.exclave.status === "active", "exclave not active");
    assert(built.exclave.sizeBytes > 0, "sizeBytes is zero");
    assert(built.fileName, "missing fileName");
    assert(built.exclave.token.includes("•"), "token is not masked");
  });

  await check("exclave list contains built exclave", async () => {
    assert(built, "no built exclave");
    const list = await json<Array<{ id: string }>>("/api/exclaves");
    assert(
      list.some((item) => item.id === built?.exclave.id),
      "built exclave missing",
    );
  });

  await check("exclave WS welcome + ping/pong + session close", async () => {
    assert(built, "no built exclave");
    const ws = await exclaveConnect(built.exclaveId);
    await waitForOpen(ws);
    const welcome = await v2Handshake(ws);
    assert(welcome.sessionId, "welcome missing sessionId");
    const pongPromise = waitForMessage(
      ws,
      (message) => message.type === MESSAGE_TYPE.PONG && message.echo === 42,
    );
    ws.send(JSON.stringify({ type: MESSAGE_TYPE.PING, ts: 42 }));
    const pong = await pongPromise;
    assert(pong.echo === 42, "pong echo mismatch");
    ws.close(1000, "bench");
    await waitForClose(ws);
    await Bun.sleep(100);
    const sessions = await json<Array<{ disconnectedAt: string | null }>>(
      `/api/exclaves/${built.exclave.id}/sessions`,
    );
    assert(sessions.length > 0, "no session recorded");
    assert(
      sessions.some((session) => session.disconnectedAt),
      "session not closed",
    );
  });

  await check("invalid exclave token closes 4401", async () => {
    const ws = await exclaveConnect("not-a-real-token");
    const close = await waitForClose(ws, 5_000);
    assert(close.code === 4401, `close code ${close.code}`);
  });

  await check("second concurrent session rejected 4409 (single-session invariant)", async () => {
    assert(built, "no built exclave");
    const exclave = built.exclave;
    const admin = adminConnect();
    const snapshotPromise = waitForMessage(admin, (message) => message.type === "snapshot");
    const conflictPromise = waitForMessage(admin, (message) => message.type === "session.conflict");
    await waitForOpen(admin);
    await snapshotPromise;

    const first = await exclaveConnect(built.exclaveId);
    await waitForOpen(first);
    await v2Handshake(first);

    // The challenger loses the slot at ATTEST time: it gets the WELCOME, then
    // the 4409 BYE instead of READY.
    const second = await exclaveConnect(built.exclaveId);
    const secondClose = waitForClose(second, 5_000);
    second.send(JSON.stringify(makeHello()));
    await waitForMessage(second, (message) => message.type === MESSAGE_TYPE.WELCOME);
    second.send(JSON.stringify(makeAttest()));
    const closed = await secondClose;
    assert(closed.code === 4409, `second close code ${closed.code}`);
    // The operator-tuned stale window (2 × the 1000 ms heartbeat pinned by
    // envFor) rides the conflict close as `retryAfterMs`.
    const retryAfterMs = (closed as { retryAfterMs?: number }).retryAfterMs;
    assert(retryAfterMs === 2_000, `conflict retryAfterMs ${String(retryAfterMs)}`);

    const conflict = await conflictPromise;
    assert(messageExclaveId(conflict) === exclave.id, "conflict event exclave mismatch");
    assert(conflict.occurredAt, "conflict event missing occurredAt");

    const list = await json<Array<{ id: string; conflictCount?: number }>>("/api/exclaves");
    const row = list.find((item) => item.id === exclave.id);
    assert((row?.conflictCount ?? 0) >= 1, "conflictCount not exposed or not incremented");

    const pongPromise = waitForMessage(
      first,
      (message) => message.type === MESSAGE_TYPE.PONG && message.echo === 7,
    );
    first.send(JSON.stringify({ type: MESSAGE_TYPE.PING, ts: 7 }));
    const pong = await pongPromise;
    assert(pong.echo === 7, "existing session broken by the conflict attempt");

    first.close(1000, "bench");
    await waitForClose(first);
    admin.close(1000, "bench");
    await waitForClose(admin);
    await Bun.sleep(100);
  });

  await check("admin WS snapshot + exclave.connected event", async () => {
    assert(built, "no built exclave");
    const exclave = built.exclave;
    const admin = adminConnect();
    const snapshotPromise = waitForMessage(admin, (message) => message.type === "snapshot");
    await waitForOpen(admin);
    const snapshot = await snapshotPromise;
    assert(Array.isArray(snapshot.exclaves), "snapshot.exclaves is not an array");
    const connectedPromise = waitForMessage(
      admin,
      (message) => message.type === "exclave.connected",
    );
    const client = await exclaveConnect(built.exclaveId);
    await waitForOpen(client);
    // `exclave.connected` lands at admission: drive the full v2 handshake.
    await v2Handshake(client);
    const event = await connectedPromise;
    assert(messageExclaveId(event) === exclave.id, "event exclave mismatch");
    const disconnectedPromise = waitForMessage(
      admin,
      (message) => message.type === "exclave.disconnected",
    );
    client.close(1000, "bench");
    await disconnectedPromise;
    admin.close(1000, "bench");
    await waitForClose(admin);
  });

  await check("stats has expected shape", async () => {
    const body = await json<{
      exclaves?: { total?: number };
      secrets?: { total?: number };
      sessions?: { total?: number };
    }>("/api/stats");
    assert(typeof body.exclaves?.total === "number", "missing exclaves.total");
    assert(typeof body.secrets?.total === "number", "missing secrets.total");
    assert(typeof body.sessions?.total === "number", "missing sessions.total");
  });

  await check("SPA fallback serves index.html", async () => {
    const response = await fetch(`${base}/exclaves`);
    assert(response.ok, `status ${response.status}`);
    const body = await response.text();
    assert(body.includes("spa-ok"), "SPA fallback did not serve index.html");
  });

  await check("API 404 is JSON", async () => {
    const response = await api("/api/definitely-not-a-route");
    assert(response.status === 404, `status ${response.status}`);
    const body = (await response.json()) as { error?: unknown };
    assert(typeof body.error === "string", "error is not a string");
  });

  await check("revoke exclave -> download 410", async () => {
    assert(built, "no built exclave");
    // Soft revoke specifically; DELETE is a hard delete (record gone, 404s).
    const revoked = await api(`/api/exclaves/${built.exclave.id}/revoke`, {
      method: "POST",
    });
    assert([200, 204].includes(revoked.status), `revoke status ${revoked.status}`);
    const download = await api(`/api/exclaves/${built.exclave.id}/download`);
    assert(download.status === 410, `download status ${download.status}`);
  });

  rssKb = await rss();
  const latencyMs = await measureLatency();

  // MUST be the last step of this server session: once the per-IP credential
  // limiter trips, every admin request from 127.0.0.1 gets 429, so latency and
  // RSS have to be measured first. The restart block below starts a fresh
  // process, which resets the in-memory limiter.
  await check("failed Basic attempts hit the per-IP credential limit", async () => {
    const wrong = `Basic ${btoa(`operator:definitely-wrong`)}`;
    // Adaptive: earlier checks (unauthenticated probes, the bad login, the
    // invalid WS token) already recorded failures against the same budget.
    let blocked: Response | null = null;
    for (let attempt = 0; attempt < 12; attempt += 1) {
      const response = await fetch(`${base}/api/secrets`, { headers: { authorization: wrong } });
      if (response.status === 429) {
        blocked = response;
        break;
      }
      assert(response.status === 401, `unexpected status ${response.status}`);
    }
    assert(blocked, "credential limit never tripped");
    assert(blocked.headers.has("retry-after"), "missing retry-after header");
    assert(Number(blocked.headers.get("retry-after")) > 0, "retry-after is not a positive number");
  });

  await stopServer();

  // Restart reconciliation: open a session, SIGKILL the server, restart on the
  // same DB, and verify the open session was closed with server_restart.
  await check("restart marks open sessions server_restart", async () => {
    await startServer();
    const response = await login();
    token = ((await response.json()) as { token: string }).token;
    const client = await buildMockExclave(`restart${Date.now().toString(36)}`);
    console.log(
      `[restart] exclave=${client.exclave.id} tokenSuffix=${client.exclave.token.slice(-8)}`,
    );
    const ws = await exclaveConnect(client.exclaveId);
    await waitForOpen(ws);
    // The session row is created at admission (READY); a SIGKILL before that
    // would leave nothing for the restart to reconcile. READY can reach the
    // client while the server's admission chain is still committing the row
    // (WAL commit), and a kill mid-commit rolls it back — so wait for the row
    // to appear (bounded) before killing, instead of racing the commit.
    await v2Handshake(ws);
    let sessionsBeforeKill: Array<{ id: string }> = [];
    for (let attempt = 0; attempt < 40 && sessionsBeforeKill.length === 0; attempt += 1) {
      sessionsBeforeKill = await json<Array<{ id: string }>>(
        `/api/exclaves/${client.exclave.id}/sessions`,
      );
      if (sessionsBeforeKill.length === 0) await Bun.sleep(50);
    }
    assert(sessionsBeforeKill.length > 0, "the session row never appeared before the kill");
    await stopServer(9);
    await Bun.sleep(250);
    await startServer();
    const sessions = await json<
      Array<{ closeReason: string | null; disconnectedAt: string | null }>
    >(`/api/exclaves/${client.exclave.id}/sessions`);
    assert(sessions.length > 0, "no sessions after restart");
    assert(
      sessions.some(
        (session) => session.closeReason === "server_restart" && session.disconnectedAt,
      ),
      `no server_restart session: ${JSON.stringify(sessions)}`,
    );
  });

  await check("secrets ops: list + get over live session", async () => {
    const stamp = Date.now().toString(36);
    const plainKey = `bench_plain_${stamp}`;
    const injectKey = `bench_inject_${stamp}`;

    await createBenchSecret({
      key: plainKey,
      value: "plain-bench-value",
      modes: { plain: true, inject: false, browser: false },
    });
    await createBenchSecret({
      key: injectKey,
      value: "inject-bench-value",
      modes: { plain: false, inject: true, browser: false },
    });

    const exclave = await buildMockExclave(`ops${stamp}`);
    const ws = await exclaveConnect(exclave.exclaveId);
    await waitForOpen(ws);
    const welcome = await v2Handshake(ws);
    // No protocol negotiation: the welcome answers limits and capabilities
    // only (0.2.0 removed HELLO min/max and WELCOME version outright; the frame
    // header byte carries the one wire revision).
    assert(!("version" in welcome), `welcome still carries version ${String(welcome.version)}`);
    // envFor() pins MUZZLE_SESSION_HEARTBEAT_MS=1000, so the welcome carries
    // it back as `heartbeatMs`; the limits are the wire-shaped ones (the
    // `sessionStaleMs` has no welcome field — it rides the 4409 close as
    // `retryAfterMs`, checked in the conflict check).
    assert(welcome.heartbeatMs === 1_000, `welcome.heartbeatMs ${String(welcome.heartbeatMs)}`);
    const expectedLimits = {
      maxBody: 131_072,
      maxInflight: 4,
      opsPerWindow: 20,
      windowMs: 10_000,
      sendWindowBytes: 0,
      eventWindow: 0,
    };
    assert(
      Bun.deepEquals(welcome.limits, expectedLimits),
      `welcome.limits mismatch: ${JSON.stringify(welcome.limits)}`,
    );
    assert(
      Bun.deepEquals(welcome.capabilities, [
        "secrets.list",
        "secrets.get",
        "secrets.inject",
        "sudo.request",
        // 0.10.0 PR 2 retired sudo.status — the operation lifecycle rides
        // the operations.* methods + the operations.v1 capability below.
        "sudo.report",
        "sudo.execdDownloadToken",
        "update.check",
        "update.fetch",
        "operations.get",
        "operations.wait",
        "operations.claim",
        "operations.cancel",
        "operations.v1",
        // 0.10.6 T21: capability-gated OP_CANCEL frame for in-flight aborts.
        "op_cancel.v1",
      ]),
      `welcome.capabilities mismatch: ${JSON.stringify(welcome.capabilities)}`,
    );

    const list = await opRequest(ws, 1, "secrets.list");
    assert(list.type === MESSAGE_TYPE.RESULT, `list -> ${JSON.stringify(list)}`);
    const listed = list.result as {
      secrets?: Array<{ key?: string; modes?: unknown; fields?: Record<string, unknown> }>;
      total?: number;
    };
    assert(Array.isArray(listed.secrets), "list.secrets is not an array");
    const listedKeys = listed.secrets.map((entry) => entry.key);
    assert(listedKeys.includes(plainKey), "plain secret missing from list");
    assert(listedKeys.includes(injectKey), "inject secret missing from list");
    for (const entry of listed.secrets) {
      assert(entry.modes && typeof entry.modes === "object", "secret entry missing modes");
    }
    // Marker whitelist: a list entry only ever carries presence markers, so
    // neither a value nor its size can slip through the shape.
    const markers = new Set(FIELD_MARKERS);
    for (const entry of listed.secrets) {
      for (const [name, marker] of Object.entries(entry.fields ?? {})) {
        assert(
          typeof marker === "string" && markers.has(marker),
          `list field "${name}" carried a non-marker: ${JSON.stringify(marker)}`,
        );
      }
    }
    const plainEntry = listed.secrets.find((entry) => entry.key === plainKey);
    assert(
      JSON.stringify(plainEntry?.fields) === JSON.stringify({ value: "<REDACTED>" }),
      `plain secret fields are not a present marker: ${JSON.stringify(plainEntry?.fields)}`,
    );
    const listPayload = JSON.stringify(list);
    assert(!listPayload.includes("maskedValue"), "list leaked maskedValue");
    assert(!listPayload.includes("plain-bench-value"), "list leaked the plain value");

    const got = await opRequest(ws, 2, "secrets.get", { key: plainKey });
    assert(got.type === MESSAGE_TYPE.RESULT, `get -> ${JSON.stringify(got)}`);
    assert(
      (got.result as { value?: string }).value === "plain-bench-value",
      "get returned a wrong value",
    );

    const denied = await opRequest(ws, 3, "secrets.get", { key: injectKey });
    assert(
      denied.type === MESSAGE_TYPE.ERROR,
      `denied get did not answer: ${JSON.stringify(denied)}`,
    );
    assert(denied.code === "mode_forbidden", `denied code ${String(denied.code)}`);

    const unknown = await opRequest(ws, 4, "no.such");
    assert(unknown.type === MESSAGE_TYPE.ERROR, "unknown method did not answer an error");
    assert(unknown.code === "unknown_op", `unknown code ${String(unknown.code)}`);

    ws.close(1000, "bench");
    await waitForClose(ws);
  });

  await check("inject gate + revoke breaks live session", async () => {
    const stamp = Date.now().toString(36);
    const key = `bench_inject_gate_${stamp}`;
    await createBenchSecret({
      key,
      value: "gated-inject-value",
      modes: { plain: false, inject: true, browser: false },
      allowedBins: ["sh"],
    });

    const exclave = await buildMockExclave(`gate${stamp}`);
    const ws = await exclaveConnect(exclave.exclaveId);
    await waitForOpen(ws);
    await v2Handshake(ws);

    const allowed = await opRequest(ws, 1, "secrets.inject", {
      key,
      env: { TOKEN: "value" },
      command: "sh",
      args: ["-c", "true"],
    });
    assert(allowed.type === MESSAGE_TYPE.RESULT, `inject -> ${JSON.stringify(allowed)}`);
    assert(
      (allowed.result as { values?: Record<string, string> }).values?.value ===
        "gated-inject-value",
      "inject returned a wrong value",
    );

    const blocked = await opRequest(ws, 2, "secrets.inject", {
      key,
      env: { TOKEN: "value" },
      command: "curl",
    });
    assert(blocked.type === MESSAGE_TYPE.ERROR, "blocked inject did not answer an error");
    assert(blocked.code === "bin_not_allowed", `blocked code ${String(blocked.code)}`);

    const closePromise = waitForClose(ws);
    // Revoke specifically (DELETE is a hard delete: no reconnection at all,
    // the row is gone, so it cannot assert the 4403 reconnect path).
    const revoked = await api(`/api/exclaves/${exclave.exclave.id}/revoke`, {
      method: "POST",
    });
    assert([200, 204].includes(revoked.status), `revoke -> ${revoked.status}`);
    const closed = await closePromise;
    assert(closed.code === 4403, `live session close code ${closed.code}`);

    const reconnect = await waitForClose(await exclaveConnect(exclave.exclaveId));
    assert(reconnect.code === 4403, `revoked reconnect close code ${reconnect.code}`);
  });

  await check(
    "non-TTY startup log carries no live pairing code (0.10.5 banner contract)",
    async () => {
      // The bench spawns the server with output piped into a log file
      // (non-TTY). Since 0.10.5 a live pairing code is printed only on an
      // interactive terminal, so a piped log must never contain one — and must
      // instead point the operator at `bun run pair`. Pairing itself keeps
      // working through the API (checked above: issue + consume + redeem).
      const log = await readFile(logPath, "utf8");
      assert(!/pairing code: \d{3} \d{3}/.test(log), "piped log leaked a live pairing code");
      assert(/bun run pair/.test(log), "non-TTY log does not point at `bun run pair`");
    },
  );

  await stopServer();

  return {
    label: args.label,
    dir: args.dir,
    startupMs,
    rssKb,
    latencyMs,
    checks,
  };
}

let metrics: Metrics;
try {
  metrics = await main();
} catch (error) {
  metrics = {
    label: args.label,
    dir: args.dir,
    startupMs,
    rssKb,
    latencyMs: null,
    checks,
    error: error instanceof Error ? `${error.message}\n${error.stack ?? ""}` : String(error),
  };
} finally {
  await stopServer();
  if (!process.env.KEEP) {
    await rm(tempRoot, { recursive: true, force: true }).catch(() => {});
  } else {
    console.log(`kept temp dir: ${tempRoot}`);
  }
}

const failed = metrics.checks.filter((check) => !check.ok);
console.log("\n=== SUMMARY ===");
console.log(JSON.stringify(metrics, null, 2));
if (metrics.error) {
  console.error(metrics.error);
  process.exit(2);
}
if (failed.length > 0) process.exit(1);
