/**
 * Shared full-stack browser test harness: a real Hub server with the browser
 * feature enabled plus a fake navigator control API, driven through the real
 * exclave mTLS ops wire.
 *
 * Each suite creates its own harness with `createBrowserStackHarness` at module
 * scope, so the cleanup registry and the op-id counter stay isolated per file
 * (no mutable cleanup/counter state is shared across suites). The harness
 * parameterizes the per-suite differences: the navigator bearer token, the
 * extra temp-dir prefix and its ownership (suites whose server temp dir is
 * owned by `makeTestServer` pass no prefix), extra config defaults (the profile
 * suites raise the session caps) and the HELLO capabilities of the exclave
 * handshake. The cleanup order is fixed for every suite: exclave connection,
 * Hub server, fake navigator, then the owned temp dir.
 */
import { afterEach } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { ServerConfig } from "../src/core/config";
import { type FakeNavigator, startFakeNavigator } from "./browser-helpers";
import {
  type MockExclaveCredentials,
  makeTestServer,
  openExclave,
  opResponse,
  sendOp,
  type TcpConnection,
  type TestContext,
} from "./helpers";

/** The egress ingress endpoint every browser stack suite configures (and asserts). */
export const TEST_INGRESS_HOST = "navigator.test";
export const TEST_INGRESS_PORT = 9444;
export const TEST_INGRESS_SPKI_PINS = ["sha256/dGVzdC1pbmdyZXNzLXNwa2ktcGluLWZvci10ZXN0cyE="];

/** A live full stack: Hub context, fake navigator, exclave credentials and ops connection. */
export interface BrowserStack {
  ctx: TestContext;
  navigator: FakeNavigator;
  creds: MockExclaveCredentials;
  conn: TcpConnection;
  /**
   * The reconciled WELCOME of the exclave handshake. Suites that assert
   * handshake capabilities read it here; the others ignore it.
   */
  welcome: { capabilities: readonly string[]; sessionId: string };
  cleanup: () => Promise<void>;
}

/** A settled op frame; error frames carry code/message/details, result frames carry result. */
export interface OpReply {
  type: number;
  opId: number | null;
  result: Record<string, unknown>;
  code?: string;
  message?: string;
  details?: Record<string, unknown>;
}

/** The exclave handshake options a suite can pass to `setupBrowserStack`. */
export interface BrowserConnectOpts {
  /** HELLO `capabilities` the test client advertises (default: none). */
  helloCapabilities?: readonly string[];
}

export interface BrowserStackOptions {
  /** Bearer token the fake navigator expects (per-suite value). */
  navigatorToken: string;
  /**
   * When set, every stack owns an extra temp dir with this prefix, removed at
   * cleanup. Omit it when the server temp dir is owned by `makeTestServer`.
   */
  tempPrefix?: string;
  /** Config defaults merged under the shared base and over the per-call overrides. */
  configDefaults?: Partial<ServerConfig>;
}

export interface BrowserStackHarness {
  /** Sends one op and awaits its RESULT/ERROR frame (8s timeout). */
  callOp(conn: TcpConnection, method: string, params?: Record<string, unknown>): Promise<OpReply>;
  /** The next op id, for tests that drive raw sendOp/opResponse frames. */
  nextOpId(): number;
  /**
   * Builds a full stack and registers its cleanup. `overrides` win over the
   * harness config defaults; `connectOpts` feed the exclave handshake.
   */
  setupBrowserStack(
    overrides?: Partial<ServerConfig>,
    connectOpts?: BrowserConnectOpts,
  ): Promise<BrowserStack>;
  /** Registers an ad-hoc cleanup (hand-built servers outside the standard stack). */
  track(cleanup: () => Promise<void>): void;
}

export function createBrowserStackHarness(options: BrowserStackOptions): BrowserStackHarness {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const cleanup = cleanups.pop();
      await cleanup?.();
    }
  });

  let opIdCounter = 1;

  async function callOp(
    conn: TcpConnection,
    method: string,
    params: Record<string, unknown> = {},
  ): Promise<OpReply> {
    const opId = opIdCounter++;
    sendOp(conn, opId, method, params);
    const frame = (await opResponse(conn, opId, 8000)) as Record<string, unknown>;
    return { result: {}, ...frame } as unknown as OpReply;
  }

  async function setupBrowserStack(
    overrides: Partial<ServerConfig> = {},
    connectOpts: BrowserConnectOpts = {},
  ): Promise<BrowserStack> {
    const dir =
      options.tempPrefix !== undefined
        ? fs.mkdtempSync(path.join(os.tmpdir(), options.tempPrefix))
        : null;
    const navigator = await startFakeNavigator(options.navigatorToken);
    const ctx = await makeTestServer({
      navigatorUrl: navigator.url,
      navigatorToken: options.navigatorToken,
      // The fake navigator serves plain HTTP — explicit dev opt-in.
      browserAllowInsecureNavigator: true,
      browserEgressIngressHost: TEST_INGRESS_HOST,
      browserEgressIngressPort: TEST_INGRESS_PORT,
      browserEgressIngressSpkiPins: TEST_INGRESS_SPKI_PINS,
      browserSessionIdleMs: 600_000,
      browserHealthMs: 60_000,
      ...options.configDefaults,
      ...overrides,
    });
    await ctx.login();
    const built = await ctx.buildMockExclave();
    const creds = built.credentials;
    const { connection, welcome } = await openExclave(ctx, creds, connectOpts);
    const stack: BrowserStack = {
      ctx,
      navigator,
      creds,
      conn: connection,
      welcome,
      cleanup: async () => {
        connection.close();
        await connection.closed.catch(() => {});
        await ctx.cleanup();
        await navigator.stop();
        if (dir !== null) fs.rmSync(dir, { recursive: true, force: true });
      },
    };
    cleanups.push(stack.cleanup);
    return stack;
  }

  return {
    callOp,
    nextOpId: () => opIdCounter++,
    setupBrowserStack,
    track: (cleanup) => {
      cleanups.push(cleanup);
    },
  };
}
