import { afterAll, beforeAll, beforeEach } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  encodeFrame,
  FRAME_BYE,
  FrameParser,
  FrameTooLarge,
  frameTypeForPayload,
} from "@muzzle/protocol/frame";
import { TLS_SIGALGS_WITH_MLDSA } from "@muzzle/protocol/x509";
import type { ServerConfig } from "../src/core/config";
import type { BuildExclaveResponse, ExclaveRecord } from "../src/features/exclaves";
import { type MuzzleServer, startMuzzleServer } from "../src/index";

export interface MockExclaveCredentials {
  exclaveId: string;
  clientCert: string;
  clientKey: string;
  serverCert: string;
  tcpPort: number;
}

export interface TestContext {
  instance: MuzzleServer;
  baseUrl: string;
  wsUrl: string;
  /** Bound exclave mTLS TCP port. */
  tcpPort: number;
  /** Server TLS certificate PEM (pin). */
  serverCert: string;
  dir: string;
  staticDir: string;
  password: string;
  /** The Bearer session token obtained by the most recent `login()`. */
  token: string;
  /** `cookie: muzzle_session=<token>` — for tests that check a cookie alone is refused. */
  cookie: string;
  api(path: string, init?: RequestInit): Promise<Response>;
  login(password?: string): Promise<string>;
  loginAttempt(password: string): Promise<Response>;
  buildMockExclave(name?: string): Promise<{
    exclave: ExclaveRecord;
    credentials: MockExclaveCredentials;
    fileName: string;
  }>;
  cleanup(): Promise<void>;
}

const TEST_PASSWORD = "test-password";
const credentialsByExclaveId = new Map<string, MockExclaveCredentials>();

export async function makeTestServer(overrides: Partial<ServerConfig> = {}): Promise<TestContext> {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-bun-test-"));
  const staticDir = join(dir, "static");
  mkdirSync(staticDir, { recursive: true });
  writeFileSync(
    join(staticDir, "index.html"),
    '<!doctype html><html><body><div id="root">SPA-INDEX</div></body></html>',
  );
  mkdirSync(join(staticDir, "assets"), { recursive: true });
  writeFileSync(join(staticDir, "assets", "app.js"), "console.log('spa');");

  const instance = await startMuzzleServer({
    port: 0,
    exclaveTcpPort: 0,
    password: TEST_PASSWORD,
    dbPath: join(dir, "muzzle.db"),
    artifactDir: join(dir, "artifacts"),
    staticDir,
    buildMock: true,
    seedDemo: false,
    heartbeatIntervalMs: 30_000,
    sessionTimeoutMs: 90_000,
    ...overrides,
  });

  const port = instance.server.port;
  if (port === undefined) {
    await instance.stop();
    rmSync(dir, { recursive: true, force: true });
    throw new Error("Server did not bind a TCP port");
  }

  const baseUrl = `http://127.0.0.1:${port}`;
  const ctx: TestContext = {
    instance,
    baseUrl,
    wsUrl: `ws://127.0.0.1:${port}`,
    tcpPort: instance.exclaveTcpPort,
    serverCert: instance.serverCertificate.certPem,
    dir,
    staticDir,
    password: overrides.password ?? TEST_PASSWORD,
    token: "",
    cookie: "",
    api(path, init) {
      const headers = new Headers(init?.headers);
      if (ctx.token) headers.set("authorization", `Bearer ${ctx.token}`);
      if (init?.body && !headers.has("content-type")) {
        headers.set("content-type", "application/json");
      }
      return fetch(`${baseUrl}${path}`, { ...init, headers });
    },
    async login(password = ctx.password) {
      const response = await ctx.loginAttempt(password);
      if (response.status !== 200) {
        throw new Error(`Login failed: ${response.status} ${await response.text()}`);
      }
      const body = (await response.json()) as { token: string };
      ctx.token = body.token;
      ctx.cookie = `muzzle_session=${body.token}`;
      return ctx.token;
    },
    loginAttempt(password) {
      return fetch(`${baseUrl}/api/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ password }),
      });
    },
    async buildMockExclave(name = `exclave-${crypto.randomUUID().slice(0, 8)}`) {
      const response = await ctx.api("/api/exclaves/build", {
        method: "POST",
        body: JSON.stringify({
          name,
          baseUrl: "http://127.0.0.1",
          port,
          target: "bun-linux-x64",
        }),
      });
      if (response.status !== 201) {
        throw new Error(`Build failed: ${response.status} ${await response.text()}`);
      }

      const body = (await response.json()) as BuildExclaveResponse;
      const artifactResponse = await ctx.api(`/api/exclaves/${body.exclave.id}/download`);
      if (artifactResponse.status !== 200) {
        throw new Error(`Download failed: ${artifactResponse.status}`);
      }

      const artifact = (await artifactResponse.json()) as {
        runtime: {
          exclaveTcpPort: number;
          clientCert: string;
          clientKey: string;
          serverCert: string;
        };
      };
      const credentials: MockExclaveCredentials = {
        exclaveId: body.exclave.id,
        clientCert: artifact.runtime.clientCert,
        clientKey: artifact.runtime.clientKey,
        serverCert: artifact.runtime.serverCert,
        tcpPort: artifact.runtime.exclaveTcpPort || ctx.tcpPort,
      };
      credentialsByExclaveId.set(credentials.exclaveId, credentials);

      return {
        exclave: body.exclave,
        credentials,
        fileName: body.fileName,
      };
    },
    async cleanup() {
      await instance.stop();
      rmSync(dir, { recursive: true, force: true });
    },
  };

  return ctx;
}

/**
 * The standard per-file test server: starts in beforeAll, logs in before
 * each test (unless `{ login: false }`), and is torn down in afterAll.
 */
export function useTestServer(
  overrides: Partial<ServerConfig> = {},
  { login = true }: { login?: boolean } = {},
): TestContext {
  let started: TestContext | undefined;

  beforeAll(async () => {
    started = await makeTestServer(overrides);
  });

  afterAll(async () => {
    await started?.cleanup();
  });

  beforeEach(async () => {
    if (login) await started?.login();
  });

  return new Proxy({} as TestContext, {
    get(_target, property) {
      if (!started) {
        throw new Error(`Test server is not running (accessed ${String(property)} outside tests)`);
      }
      const value = Reflect.get(started, property);
      return typeof value === "function" ? value.bind(started) : value;
    },
  });
}

/** A live exclave TCP channel in tests; `send` writes one binary frame. */
export interface TcpConnection {
  socket: Bun.Socket<undefined>;
  messages: unknown[];
  opened: Promise<void>;
  closed: Promise<{ code: number; reason: string }>;
  waitFor<T>(predicate: (message: unknown) => boolean, timeoutMs?: number): Promise<T>;
  /** Sends one binary frame with a JSON-object payload. */
  send(payload: Record<string, unknown>): void;
  /** Sends one binary frame with a raw (possibly non-JSON) payload text. */
  sendRaw(text: string, type?: number): void;
  close(code?: number, reason?: string): void;
}

export interface OkFrame {
  type: "ok";
  opId: number;
  result: Record<string, unknown>;
}

export interface ErrFrame {
  type: "err";
  opId: number | null;
  code: string;
  message: string;
  details?: Record<string, unknown>;
}

export function isType(message: unknown, type: string): boolean {
  return (
    typeof message === "object" && message !== null && (message as { type?: unknown }).type === type
  );
}

/** Sends one Ops v1 request frame over the exclave TCP channel. */
export function sendOp(
  connection: TcpConnection,
  opId: number,
  method: string,
  params: Record<string, unknown> = {},
): void {
  connection.send({ type: "op", opId, method, params });
}

/** Waits for the single `ok`/`err` frame echoing `opId` (`null` = protocol-level). */
export function opResponse<T>(
  connection: TcpConnection,
  opId: number | null,
  timeoutMs = 2_000,
): Promise<T> {
  return connection.waitFor<T>(
    (message) =>
      (isType(message, "ok") || isType(message, "err")) &&
      (message as { opId?: unknown }).opId === opId,
    timeoutMs,
  );
}

function resolveCredentials(input: string | MockExclaveCredentials): MockExclaveCredentials {
  if (typeof input !== "string") return input;
  const found = credentialsByExclaveId.get(input);
  if (!found) {
    throw new Error("Unknown exclave id: pass MockExclaveCredentials or buildMockExclave first");
  }
  return found;
}

interface ConnectOpts {
  /** Override the client certificate (e.g. a rogue one). */
  clientCert?: string;
  clientKey?: string;
  /** Override the pinned server certificate (e.g. a rogue server). */
  serverCert?: string;
  /** Present no client certificate at all. */
  noClientCert?: boolean;
  /**
   * TLS signature_algorithms. Defaults to TLS_SIGALGS_WITH_MLDSA (the default
   * cert algorithm is ml-dsa-65 and Bun 1.4.5 omits mldsa65 from its default
   * list); pass `null` to connect WITHOUT sigalgs (negative tests), or an
   * explicit list to override.
   */
  sigalgs?: string | null;
}

/**
 * Opens an exclave mTLS TCP connection and resolves once `welcome` arrived.
 * Raw frames are parsed with the shared `muzzle-tcp-v1` framing.
 */
export async function openExclave(
  ctx: TestContext,
  credentialsInput: string | MockExclaveCredentials,
  opts: ConnectOpts = {},
): Promise<{ connection: TcpConnection; welcome: Record<string, unknown> }> {
  const credentials = resolveCredentials(credentialsInput);
  const connection = await connectExclaveTcp(ctx, credentials, opts);
  const welcome = await connection.waitFor<Record<string, unknown>>((message) =>
    isType(message, "welcome"),
  );
  return { connection, welcome };
}

/** Low-level connect; resolves on TLS open, before any frame. */
export function connectExclaveTcp(
  ctx: TestContext,
  credentialsInput: string | MockExclaveCredentials,
  opts: ConnectOpts = {},
): Promise<TcpConnection> {
  const credentials = resolveCredentials(credentialsInput);

  const messages: unknown[] = [];
  const parser = new FrameParser(1_048_576);
  let openedResolve!: () => void;
  let openedReject!: (error: Error) => void;
  let closedResolve!: (close: { code: number; reason: string }) => void;
  const opened = new Promise<void>((resolve, reject) => {
    openedResolve = resolve;
    openedReject = reject;
  });
  const closed = new Promise<{ code: number; reason: string }>((resolve) => {
    closedResolve = resolve;
  });
  let bye: { code: number; reason: string } | undefined;
  let selfBye: { code: number; reason: string } | undefined;

  return Bun.connect({
    hostname: "127.0.0.1",
    port: credentials.tcpPort || ctx.tcpPort,
    tls: {
      ...(opts.noClientCert
        ? {}
        : {
            cert: opts.clientCert ?? credentials.clientCert,
            key: opts.clientKey ?? credentials.clientKey,
          }),
      ca: opts.serverCert ?? credentials.serverCert,
      serverName: "127.0.0.1",
      rejectUnauthorized: true,
      // undefined → default list (ML-DSA-capable); null → omit sigalgs entirely.
      ...(opts.sigalgs === undefined
        ? { sigalgs: TLS_SIGALGS_WITH_MLDSA }
        : opts.sigalgs !== null
          ? { sigalgs: opts.sigalgs }
          : {}),
    },
    socket: {
      open(socket) {
        openedResolve();
        void socket;
      },
      data(_socket, chunk) {
        let frames: ReturnType<FrameParser["push"]>;
        try {
          frames = parser.push(chunk);
        } catch (error) {
          if (error instanceof FrameTooLarge) {
            closedResolve({ code: 1009, reason: "frame_too_large" });
            return;
          }
          throw error;
        }
        for (const frame of frames) {
          if (frame.type === FRAME_BYE) {
            try {
              const parsed = JSON.parse(frame.payloadText) as { code?: number; reason?: string };
              bye = {
                code: typeof parsed.code === "number" ? parsed.code : 1002,
                reason: typeof parsed.reason === "string" ? parsed.reason : "bye",
              };
            } catch {
              bye = { code: 1002, reason: "bye" };
            }
            continue;
          }
          try {
            messages.push(JSON.parse(frame.payloadText));
          } catch {
            messages.push(frame.payloadText);
          }
        }
      },
      close() {
        closedResolve(bye ?? selfBye ?? { code: 1006, reason: "closed" });
      },
      error(socket, error) {
        openedReject(new Error(`exclave tcp error: ${error.message}`));
        void socket;
      },
    },
  }).then((socket) => {
    const connection: TcpConnection = {
      socket,
      messages,
      opened,
      closed,
      async waitFor<T>(predicate: (message: unknown) => boolean, timeoutMs = 2_000): Promise<T> {
        const started = Date.now();
        while (Date.now() - started < timeoutMs) {
          const found = messages.find(predicate);
          if (found !== undefined) return found as T;
          await Bun.sleep(5);
        }
        throw new Error(`Timed out waiting for a TCP message: ${JSON.stringify(messages)}`);
      },
      send(payload) {
        socket.write(encodeFrame(frameTypeForPayload(payload), payload));
      },
      sendRaw(text, type = 0x02) {
        const frame = Buffer.allocUnsafe(5 + Buffer.byteLength(text, "utf8"));
        const body = Buffer.from(text, "utf8");
        frame.writeUInt32BE(1 + body.length, 0);
        frame.writeUInt8(type, 4);
        body.copy(frame, 5);
        socket.write(frame);
      },
      close(code = 1000, reason = "done") {
        selfBye = { code, reason };
        try {
          socket.write(encodeFrame(FRAME_BYE, { code, reason }));
        } catch {
          // Already gone.
        }
        socket.end();
      },
    };
    return connection;
  });
}

/**
 * Runs an exclave TCP connect expecting the server to close it; resolves with
 * the `bye` code/reason (or `1006` when the socket drops without one).
 */
export async function closeCodeForExclave(
  ctx: TestContext,
  credentialsInput: string | MockExclaveCredentials,
  opts: ConnectOpts = {},
): Promise<{ code: number; reason: string }> {
  const connection = await connectExclaveTcp(ctx, credentialsInput, opts);
  return connection.closed;
}

/** Builds a mock exclave through the admin API, then opens its mTLS TCP channel. */
export async function connectExclave(ctx: TestContext): Promise<{
  connection: TcpConnection;
  credentials: MockExclaveCredentials;
  exclaveId: string;
  welcome: Record<string, unknown>;
}> {
  const built = await ctx.buildMockExclave();
  const { connection, welcome } = await openExclave(ctx, built.credentials);
  return {
    connection,
    credentials: built.credentials,
    exclaveId: built.exclave.id,
    welcome,
  };
}

const trackedConnections: TcpConnection[] = [];

export function trackConnection(connection: TcpConnection): TcpConnection {
  trackedConnections.push(connection);
  return connection;
}

export async function closeTrackedConnections(): Promise<void> {
  for (const connection of trackedConnections.splice(0)) {
    connection.close();
    await connection.closed;
  }
}

/** Raw WS connection (admin channel); messages arrive as parsed JSON. */
export interface WsConnection {
  ws: WebSocket;
  messages: unknown[];
  opened: Promise<void>;
  closed: Promise<{ code: number; reason: string }>;
  waitFor<T>(predicate: (message: unknown) => boolean, timeoutMs?: number): Promise<T>;
  close(code?: number, reason?: string): void;
}

function waitSocketOpen(ws: WebSocket): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("WebSocket open timeout")), 2_000);
    ws.addEventListener(
      "open",
      () => {
        clearTimeout(timer);
        resolve();
      },
      { once: true },
    );
    ws.addEventListener(
      "error",
      () => {
        clearTimeout(timer);
        reject(new Error("WebSocket error before open"));
      },
      { once: true },
    );
  });
}

function waitSocketClosed(ws: WebSocket): Promise<{ code: number; reason: string }> {
  return new Promise<{ code: number; reason: string }>((resolve) => {
    ws.addEventListener("close", (event) => {
      resolve({ code: event.code, reason: event.reason });
    });
  });
}

export function connectWs(
  url: string,
  options?: { headers?: Record<string, string> },
): WsConnection {
  const ws = new WebSocket(url, options);
  const messages: unknown[] = [];

  ws.addEventListener("message", (event) => {
    try {
      messages.push(JSON.parse(String(event.data)));
    } catch {
      messages.push(event.data);
    }
  });

  return {
    ws,
    messages,
    opened: waitSocketOpen(ws),
    closed: waitSocketClosed(ws),
    async waitFor<T>(predicate: (message: unknown) => boolean, timeoutMs = 2_000): Promise<T> {
      const started = Date.now();
      while (Date.now() - started < timeoutMs) {
        const found = messages.find(predicate);
        if (found !== undefined) return found as T;
        await Bun.sleep(5);
      }
      throw new Error(`Timed out waiting for a WebSocket message: ${JSON.stringify(messages)}`);
    },
    close(code = 1000, reason = "done") {
      ws.close(code, reason);
    },
  };
}

export function closeCodeFor(
  url: string,
  headers?: Record<string, string>,
): Promise<{ code: number; reason: string }> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { headers });
    const timer = setTimeout(() => reject(new Error("WebSocket close timeout")), 2_000);

    ws.addEventListener("close", (event) => {
      clearTimeout(timer);
      resolve({ code: event.code, reason: event.reason });
    });
    ws.addEventListener("error", () => {
      // A rejected upgrade still produces a close event with the close code.
    });
  });
}

/** Admin WS endpoint: auth travels in headers (cookie or Basic), never the URL. */
export function adminWsUrl(ctx: TestContext): string {
  return `${ctx.wsUrl}/ws/admin`;
}

/** Bearer headers for exclave channels and admin WS connects: `Authorization: Bearer <token>`. */
export function bearerHeaders(token: string): Record<string, string> {
  return { authorization: `Bearer ${token}` };
}

/** Cookie pass-through for admin WS connects and cookie-auth API calls. */
export function cookieHeaders(ctx: TestContext): Record<string, string> {
  return { cookie: ctx.cookie };
}

/** The admin WebSocket transport speaks Bearer (the web BFF's path). */
export function adminWsHeaders(ctx: TestContext): Record<string, string> {
  return bearerHeaders(ctx.token);
}

export function basicAuth(password = TEST_PASSWORD): string {
  return `Basic ${Buffer.from(`operator:${password}`).toString("base64")}`;
}

export async function waitFor(
  check: () => Promise<boolean> | boolean,
  timeoutMs = 2_000,
): Promise<void> {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (await check()) return;
    await Bun.sleep(5);
  }
  throw new Error("Timed out waiting for a condition");
}

/** Runs `fn` with `console.warn` captured; restores it in `finally`. */
export async function captureWarnings<T>(
  fn: () => T | Promise<T>,
): Promise<{ result: T; warnings: string[] }> {
  const warnings: string[] = [];
  const original = console.warn;
  console.warn = (message?: unknown) => warnings.push(String(message));
  try {
    return { result: await fn(), warnings };
  } finally {
    console.warn = original;
  }
}

export { TEST_PASSWORD };
