import { afterAll, beforeAll, beforeEach } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ServerConfig } from "../src/core/config";
import type { BuildEnclaveResponse, EnclaveRecord } from "../src/features/enclaves";
import { type MuzzleServer, startMuzzleServer } from "../src/index";

export interface TestContext {
  instance: MuzzleServer;
  baseUrl: string;
  wsUrl: string;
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
  buildMockEnclave(name?: string): Promise<{
    enclave: EnclaveRecord;
    token: string;
    fileName: string;
  }>;
  cleanup(): Promise<void>;
}

const TEST_PASSWORD = "test-password";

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
    async buildMockEnclave(name = `enclave-${crypto.randomUUID().slice(0, 8)}`) {
      const response = await ctx.api("/api/enclaves/build", {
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

      const body = (await response.json()) as BuildEnclaveResponse;
      const artifactResponse = await ctx.api(`/api/enclaves/${body.enclave.id}/download`);
      if (artifactResponse.status !== 200) {
        throw new Error(`Download failed: ${artifactResponse.status}`);
      }

      const artifact = (await artifactResponse.json()) as { runtime: { token: string } };
      return {
        enclave: body.enclave,
        token: artifact.runtime.token,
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
 * The returned TestContext forwards to the server created inside beforeAll,
 * so every member reads as usual at call sites inside tests.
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

export interface WsConnection {
  ws: WebSocket;
  messages: unknown[];
  opened: Promise<void>;
  closed: Promise<{ code: number; reason: string }>;
  waitFor<T>(predicate: (message: unknown) => boolean, timeoutMs?: number): Promise<T>;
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

/** Sends one Ops v1 request frame. */
export function sendOp(
  connection: WsConnection,
  opId: number,
  method: string,
  params: Record<string, unknown> = {},
): void {
  connection.ws.send(JSON.stringify({ type: "op", opId, method, params }));
}

/** Waits for the single `ok`/`err` frame echoing `opId` (`null` = protocol-level). */
export function opResponse<T>(
  connection: WsConnection,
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

/** Connects an enclave socket and resolves once its `welcome` arrived. */
export async function openEnclave(
  wsUrl: string,
  token: string,
): Promise<{ connection: WsConnection; welcome: Record<string, unknown> }> {
  const connection = connectWs(`${wsUrl}/ws/enclave`, { headers: bearerHeaders(token) });
  await connection.opened;
  const welcome = await connection.waitFor<Record<string, unknown>>((message) =>
    isType(message, "welcome"),
  );
  return { connection, welcome };
}

/** Builds a mock enclave through the admin API, then opens its socket. */
export async function connectEnclave(ctx: TestContext): Promise<{
  connection: WsConnection;
  token: string;
  enclaveId: string;
  welcome: Record<string, unknown>;
}> {
  const built = await ctx.buildMockEnclave();
  const { connection, welcome } = await openEnclave(ctx.wsUrl, built.token);
  return { connection, token: built.token, enclaveId: built.enclave.id, welcome };
}

const trackedConnections: WsConnection[] = [];

/** Registers a socket for the suite's `afterEach` close, so tests don't repeat it. */
export function trackConnection(connection: WsConnection): WsConnection {
  trackedConnections.push(connection);
  return connection;
}

export async function closeTrackedConnections(): Promise<void> {
  for (const connection of trackedConnections.splice(0)) {
    connection.close();
    await connection.closed;
  }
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

  const opened = new Promise<void>((resolve, reject) => {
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

  const closed = new Promise<{ code: number; reason: string }>((resolve) => {
    ws.addEventListener("close", (event) => {
      resolve({ code: event.code, reason: event.reason });
    });
  });

  return {
    ws,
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

/** Enclave WS endpoint headers: `Authorization: Bearer <token>`. */
export function bearerHeaders(token: string): Record<string, string> {
  return { authorization: `Bearer ${token}` };
}

/** Cookie pass-through for tests that assert a cookie alone is refused. */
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

export { TEST_PASSWORD };
