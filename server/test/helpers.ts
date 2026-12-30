import { afterAll, beforeAll, beforeEach } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createCsr, TLS_SIGALGS_WITH_MLDSA } from "@muzzle/protocol/x509";
import {
  decodeFrame,
  encodeWireFrame,
  encodeWireMessage,
  isWireError,
  MESSAGE_TYPE,
  type Ready,
  type Welcome,
  type WireCloseCode,
  WireFrameReader,
  type WireMessage,
} from "@muzzle/wire";
import type { ServerConfig } from "../src/core/config";
import { cookieName } from "../src/core/cookies";
import { PRODUCT_VERSION } from "../src/core/version";
import { SESSION_COOKIE } from "../src/features/auth";
import type { ExclaveRecord } from "../src/features/exclaves";
import { type MuzzleServer, startMuzzleServer } from "../src/index";
import { buildExclaveWithArtifact } from "./build-exclave";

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

/**
 * Enrolls a freshly generated keypair through the real enrollment endpoint
 * (0.10.10 T24b) — the same flow the compiled binary runs at first start.
 * Returns the issued certificate plus the generated private key, ready to
 * dial the exclave TCP channel with.
 */
async function enrollMockIdentity(
  baseUrl: string,
  exclaveId: string,
  enrollToken: string,
  algorithm: "ed25519" | "ml-dsa-65",
): Promise<{ clientCert: string; clientKey: string }> {
  const csr = createCsr({ cn: exclaveId, algorithm });
  const response = await fetch(`${baseUrl}/api/exclaves/${exclaveId}/enroll`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${enrollToken}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({ csr: csr.csrPem }),
  });
  if (response.status !== 200) {
    throw new Error(`Enrollment failed: ${response.status} ${await response.text()}`);
  }
  const body = (await response.json()) as { certificate: string };
  return { clientCert: body.certificate, clientKey: csr.keyPem };
}

/**
 * The `deadlineMs` every test OP frame carries. The v2 schema requires it; the
 * hub never reads it, so any positive value keeps the frames identical.
 */
export const TEST_OP_DEADLINE_MS = 30_000;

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
      // The browser holds the cookie under the name the server set for this
      // host:port (port-suffixed) — mirror that exactly (0.10.5 port rule:
      // an unsuffixed cookie is only read back on a portless host).
      ctx.cookie = `${cookieName(new Request(baseUrl), SESSION_COOKIE)}=${body.token}`;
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
      const { response: body, artifact: artifactResponse } = await buildExclaveWithArtifact(
        ctx.api,
        { name, baseUrl: "http://127.0.0.1", port, target: "bun-linux-x64" },
      );

      const artifact = (await artifactResponse.json()) as {
        runtime: {
          exclaveTcpPort: number;
          clientCert?: string;
          clientKey?: string;
          enrollToken?: string;
          serverCert: string;
        };
      };
      let clientCert = artifact.runtime.clientCert;
      let clientKey = artifact.runtime.clientKey;
      if (clientCert === undefined || clientKey === undefined) {
        // 0.10.10 T24b: the default mock artifact carries no client key — only
        // an enrollment token. Enroll a freshly generated keypair through the
        // real enrollment endpoint, exactly like the compiled binary does at
        // first run, and dial with the issued certificate.
        if (artifact.runtime.enrollToken === undefined) {
          throw new Error(
            "Mock artifact carries neither client credentials nor an enrollment token",
          );
        }
        const enrolled = await enrollMockIdentity(
          ctx.baseUrl,
          body.exclave.id,
          artifact.runtime.enrollToken,
          // Mirror the fleet config: a binary built under this Hub's
          // exclaveCertAlg generates its keypair with that algorithm (the Hub
          // accepts both ed25519 and ml-dsa-65 CSR keys at enrollment).
          ctx.instance.config.exclaveCertAlg,
        );
        clientCert = enrolled.clientCert;
        clientKey = enrolled.clientKey;
      }
      const credentials: MockExclaveCredentials = {
        exclaveId: body.exclave.id,
        clientCert,
        clientKey,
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

/** A live exclave TCP channel in tests; `send` writes one v2 wire frame. */
export interface TcpConnection {
  socket: Bun.Socket<undefined>;
  /** Decoded v2 messages received from the hub; the terminal BYE goes to `closed` instead. */
  messages: WireMessage[];
  opened: Promise<void>;
  closed: Promise<{ code: number; reason: string }>;
  waitFor<T>(predicate: (message: unknown) => boolean, timeoutMs?: number): Promise<T>;
  /** Sends one v2 wire message as a single frame. */
  send(message: WireMessage): void;
  /**
   * Writes one frame without the message codec: a 10-byte v2 header with the
   * given `type` and `body` as the payload. Negative tests use it for frames
   * the registry does not know (skipped by length) or bodies the schema
   * rejects, and for payloads the client codec itself would refuse to encode.
   */
  sendRaw(body: string | Uint8Array, type?: number): void;
  close(code?: number, reason?: string): void;
}

/** The `result` frame answering an op. */
export interface OkFrame {
  type: MESSAGE_TYPE.RESULT;
  opId: number;
  result: Record<string, unknown>;
}

/** The `error` frame answering an op. */
export interface ErrFrame {
  type: MESSAGE_TYPE.ERROR;
  opId: number | null;
  code: string;
  message: string;
  retryable: boolean;
  details?: Record<string, unknown>;
}

/** A decoded v2 wire message of the given registry type. */
export function isMessage(message: unknown, type: number): boolean {
  return (
    typeof message === "object" && message !== null && (message as { type?: unknown }).type === type
  );
}

/** A JSON admin-channel message of the given `type`. */
export function isType(message: unknown, type: string): boolean {
  return (
    typeof message === "object" && message !== null && (message as { type?: unknown }).type === type
  );
}

/** Sends one Ops v2 request frame over the exclave TCP channel. */
export function sendOp(
  connection: TcpConnection,
  opId: number,
  method: string,
  params: Record<string, unknown> = {},
  idempotencyKey?: string,
): void {
  connection.send({
    type: MESSAGE_TYPE.OP,
    opId,
    method,
    params,
    deadlineMs: TEST_OP_DEADLINE_MS,
    ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
  });
}

/** Waits for the single RESULT/ERROR frame echoing `opId` (`null` = protocol-level). */
export function opResponse<T>(
  connection: TcpConnection,
  opId: number | null,
  timeoutMs = 2_000,
): Promise<T> {
  return connection.waitFor<T>(
    (message) =>
      (isMessage(message, MESSAGE_TYPE.RESULT) || isMessage(message, MESSAGE_TYPE.ERROR)) &&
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
  /** Normalized fingerprints for the ATTEST pins (the rotation gate); empty by default. */
  pins?: readonly string[];
  /**
   * The `Attest.posture` object (the sudo gate reads it). Empty `{}` by
   * default — the posture-less handshake that leaves `last_posture_json`
   * untouched.
   */
  posture?: object;
  /** Override the `Attest.binaryVersion` (defaults to the compiled-in product version). */
  binaryVersion?: string;
  /** HELLO `capabilities` the test client advertises (default: none). */
  helloCapabilities?: readonly string[];
}

/**
 * Opens an exclave mTLS TCP connection and resolves once the v2 handshake
 * finished: HELLO → WELCOME → ATTEST → READY. Frames are parsed with the
 * shared v2 wire codec (`WireFrameReader` + `decodeFrame`). The ATTEST carries
 * `opts.pins` (the rotation gate) and `opts.posture` (the sudo gate); the
 * answer is the reconciled WELCOME and the READY frame (its `sudoEnabled`
 * reflects the persisted gate state at attest time).
 */
export async function openExclave(
  ctx: TestContext,
  credentialsInput: string | MockExclaveCredentials,
  opts: ConnectOpts = {},
): Promise<{ connection: TcpConnection; welcome: Welcome; ready: Ready }> {
  const credentials = resolveCredentials(credentialsInput);
  const connection = await connectExclaveTcp(ctx, credentials, opts);
  connection.send(makeHello(opts.helloCapabilities ?? []));
  const welcome = await connection.waitFor<Welcome>((message) =>
    isMessage(message, MESSAGE_TYPE.WELCOME),
  );
  connection.send(makeAttest(opts.pins ?? [], opts.posture ?? {}, opts.binaryVersion));
  const ready = await connection.waitFor<Ready>((message) =>
    isMessage(message, MESSAGE_TYPE.READY),
  );
  return { connection, welcome: reconcileWelcome(ctx, credentials.exclaveId, welcome), ready };
}

/** The full HELLO the test client sends; `capabilities` defaults to none. */
export function makeHello(capabilities: readonly string[] = []): WireMessage {
  return {
    type: MESSAGE_TYPE.HELLO,
    tenant: "test",
    agentId: "exclave-test-agent",
    instanceId: crypto.randomUUID(),
    bootId: crypto.randomUUID(),
    nonce: crypto.randomUUID(),
    resume: null,
    capabilities: [...capabilities],
    clientTime: new Date().toISOString(),
  };
}

/**
 * The ATTEST the test client sends; the pins feed the rotation gate and the
 * posture the sudo gate (an empty posture leaves the persisted one untouched).
 */
export function makeAttest(
  pins: readonly string[] = [],
  posture: object = {},
  binaryVersion: string = PRODUCT_VERSION,
): WireMessage {
  return {
    type: MESSAGE_TYPE.ATTEST,
    pins: [...pins],
    posture: posture as Record<string, unknown>,
    // The product version this build would embed: a hardcoded string here
    // would rot at the next release and read as an invalid SemVer.
    binaryVersion,
  };
}

/**
 * The hub mints `welcome.sessionId` in `onHello` and the session row reuses
 * it when it is created at ATTEST time (`onAdmitted`), so the client's id
 * and the row's id are the same one by construction. The lookup stays as the
 * guard that reports the session of record (the admin channel and the ops
 * log carry the row's id) either way.
 */
function reconcileWelcome(ctx: TestContext, exclaveId: string, welcome: Welcome): Welcome {
  if (!exclaveId) return welcome;
  const row = ctx.instance.db
    .query("SELECT id FROM sessions WHERE exclave_id = ? AND disconnected_at IS NULL")
    .get(exclaveId) as { id: string } | null | undefined;
  return row === undefined || row === null ? welcome : { ...welcome, sessionId: row.id };
}

/** Low-level connect; resolves on TLS open, before any frame. */
export function connectExclaveTcp(
  ctx: TestContext,
  credentialsInput: string | MockExclaveCredentials,
  opts: ConnectOpts = {},
): Promise<TcpConnection> {
  const credentials = resolveCredentials(credentialsInput);

  const messages: WireMessage[] = [];
  const reader = new WireFrameReader();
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

  // Bun fires `open` on the TCP connect once a `handshake` handler is present,
  // and a write before the TLS handshake settles is dropped. The handshake (or
  // a close/error ending it) therefore gates the resolve, exactly like the
  // tunnel's own dialer: a frame written before the handshake would be lost.
  let handshakeSettled = false;
  let settleHandshake!: () => void;
  const handshakeDone = new Promise<void>((resolve) => {
    settleHandshake = resolve;
  });
  const settleHandshakeOnce = (): void => {
    if (handshakeSettled) return;
    handshakeSettled = true;
    settleHandshake();
  };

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
      handshake(_socket, _success, _error) {
        settleHandshakeOnce();
      },
      data(_socket, chunk) {
        let frames: ReturnType<WireFrameReader["push"]>;
        try {
          frames = reader.push(chunk);
        } catch (error) {
          if (isWireError(error) && error.code === "too_large") {
            closedResolve({ code: 1009, reason: "frame_too_large" });
            return;
          }
          throw error;
        }
        for (const frame of frames) {
          const message = decodeFrame(frame);
          if (message.type === MESSAGE_TYPE.BYE) {
            bye = { code: message.code, reason: message.reason };
            continue;
          }
          messages.push(message);
          // The real client answers a DRAIN with DRAIN_ACK; the test double
          // does the same, so a shutdown settles without the drain deadline.
          if (message.type === MESSAGE_TYPE.DRAIN) {
            _socket.write(encodeWireMessage({ type: MESSAGE_TYPE.DRAIN_ACK, inFlight: 0 }));
          }
          // ...and an EVENT with EVENT_ACK, exactly like the real
          // `packages/tunnel` exclave client, so a pushed nudge settles
          // without a manual ack in every test.
          if (message.type === MESSAGE_TYPE.EVENT) {
            _socket.write(
              encodeWireMessage({ type: MESSAGE_TYPE.EVENT_ACK, eventId: message.eventId }),
            );
          }
        }
      },
      close() {
        settleHandshakeOnce();
        closedResolve(bye ?? selfBye ?? { code: 1006, reason: "closed" });
      },
      error(socket, error) {
        settleHandshakeOnce();
        openedReject(new Error(`exclave tcp error: ${error.message}`));
        void socket;
      },
    },
  }).then(async (socket) => {
    // A frame written before the TLS handshake settles is dropped, so the
    // connection resolves only once the handshake (or its end) has settled.
    if (!handshakeSettled) await handshakeDone;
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
      send(message) {
        socket.write(encodeWireMessage(message));
      },
      sendRaw(body, type = MESSAGE_TYPE.OP) {
        const bytes = typeof body === "string" ? Buffer.from(body, "utf8") : body;
        socket.write(encodeWireFrame({ type }, bytes));
      },
      close(code = 1000, reason = "done") {
        selfBye = { code, reason };
        try {
          // `code` is a caller-supplied number; the wire only carries the
          // frozen close codes, and an unencodable one throws into the catch.
          socket.write(
            encodeWireMessage({ type: MESSAGE_TYPE.BYE, code: code as WireCloseCode, reason }),
          );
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
 * Drives the handshake until the server closes: the hub rejects an unknown or
 * revoked certificate BEFORE any frame (a BYE from `resolvePeer`) and a cap
 * refusal as a bare close, while the slot conflict (4409) only lands once the
 * ATTEST reaches `admit`. Whichever close arrives first wins.
 */
async function driveHandshakeUntilClosed(
  connection: TcpConnection,
  opts: ConnectOpts,
): Promise<void> {
  try {
    connection.send(makeHello());
  } catch {
    // The socket may already be gone (a cap refusal terminates it at accept).
    return;
  }
  const welcomed = await Promise.race([
    connection
      .waitFor((message) => isMessage(message, MESSAGE_TYPE.WELCOME))
      .then(
        () => true,
        () => false,
      ),
    connection.closed.then(() => false),
  ]);
  if (!welcomed) return;
  try {
    connection.send(makeAttest(opts.pins ?? [], opts.posture ?? {}, opts.binaryVersion));
  } catch {
    // The socket may already be gone.
  }
  await Promise.race([
    connection
      .waitFor((message) => isMessage(message, MESSAGE_TYPE.READY))
      .then(
        () => true,
        () => false,
      ),
    connection.closed.then(() => false),
  ]);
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
  void driveHandshakeUntilClosed(connection, opts);
  return connection.closed;
}

/** Builds a mock exclave through the admin API, then opens its mTLS TCP channel. */
export async function connectExclave(
  ctx: TestContext,
  opts: ConnectOpts = {},
): Promise<{
  connection: TcpConnection;
  credentials: MockExclaveCredentials;
  exclaveId: string;
  welcome: Welcome;
  ready: Ready;
}> {
  const built = await ctx.buildMockExclave();
  const { connection, welcome, ready } = await openExclave(ctx, built.credentials, opts);
  return {
    connection,
    credentials: built.credentials,
    exclaveId: built.exclave.id,
    welcome,
    ready,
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
