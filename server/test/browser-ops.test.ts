/**
 * POC browser ops tests: full in-process stack (real Hub server with
 * the browser feature enabled, fake navigator control API) driven through
 * the real exclave mTLS ops wire path. The egress data path itself (grant
 * consumption, READY pool, policy dialer) is covered by the navigator and
 * clients/basic unit tests and the compose e2e suite.
 */
import { afterEach, describe, expect, spyOn, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { MAX_BATCH_ACTIONS } from "@muzzle/protocol/browser-dto";
import {
  BROWSER_DIRECT_MEDIA_CAPABILITY,
  type DownloadArtifactDescriptor,
  type EgressGrant,
} from "@muzzle/protocol/egress-policy";
import { MESSAGE_TYPE } from "@muzzle/wire";
import type { ServerConfig } from "../src/core/config";
import { NavigatorError } from "../src/features/browser/navigator-client";
import {
  asBrowserServiceError,
  type BrowserServiceErrorCode,
} from "../src/features/browser/service";
import { insertBindingRow } from "../src/features/external/repository";
import { insertSecretRow } from "../src/features/secrets/repository";
import { validateSecretCreate } from "../src/features/secrets/validation";
import { insertSourceRow } from "../src/features/sources/repository";
import { validateSourceCreate } from "../src/features/sources/validation";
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

const NAVIGATOR_TOKEN = "test-navigator-token";
const SECRET_PASSWORD = "s3cret-poc-password";
const INGRESS_HOST = "navigator.test";
const INGRESS_PORT = 9444;
const INGRESS_SPKI_PINS = ["sha256/dGVzdC1pbmdyZXNzLXNwa2ktcGluLWZvci10ZXN0cyE="];

/** The fake navigator's default snapshot body (browser-helpers.ts) and its UTF-8 byte length. */
const FAKE_SNAPSHOT_TEXT = '- heading "Fake"\n- textbox "user" [ref=e1]';
const FAKE_SNAPSHOT_BYTES = Buffer.byteLength(FAKE_SNAPSHOT_TEXT, "utf8");

interface BrowserStack {
  ctx: TestContext;
  navigator: FakeNavigator;
  dir: string;
  creds: MockExclaveCredentials;
  conn: TcpConnection;
  welcome: { capabilities: readonly string[]; sessionId: string };
  cleanup: () => Promise<void>;
}

const stacks: BrowserStack[] = [];

afterEach(async () => {
  while (stacks.length > 0) {
    const stack = stacks.pop();
    await stack?.cleanup();
  }
});

let opIdCounter = 1;

/** A settled op frame; error frames carry code/message/details, result frames carry result. */
interface OpReply {
  type: number;
  opId: number | null;
  result: Record<string, unknown>;
  code?: string;
  message?: string;
  details?: Record<string, unknown>;
}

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
  connectOpts: { helloCapabilities?: readonly string[] } = {},
): Promise<BrowserStack> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "muzzle-browser-ops-"));
  const navigator = await startFakeNavigator(NAVIGATOR_TOKEN);
  const ctx = await makeTestServer({
    navigatorUrl: navigator.url,
    navigatorToken: NAVIGATOR_TOKEN,
    // The fake navigator serves plain HTTP — explicit dev opt-in.
    browserAllowInsecureNavigator: true,
    browserEgressIngressHost: INGRESS_HOST,
    browserEgressIngressPort: INGRESS_PORT,
    browserEgressIngressSpkiPins: INGRESS_SPKI_PINS,
    browserSessionIdleMs: 600_000,
    browserHealthMs: 60_000,
    ...overrides,
  });
  await ctx.login();
  const built = await ctx.buildMockExclave();
  const creds = built.credentials;
  const { connection, welcome } = await openExclave(ctx, creds, connectOpts);
  const stack: BrowserStack = {
    ctx,
    navigator,
    dir,
    creds,
    conn: connection,
    welcome,
    cleanup: async () => {
      connection.close();
      await connection.closed.catch(() => {});
      await ctx.cleanup();
      await navigator.stop();
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
  stacks.push(stack);
  return stack;
}

/** Creates a login secret through the REST API (operator contour). */
async function createLoginSecret(
  stack: BrowserStack,
  key: string,
  extra: Record<string, unknown> = {},
): Promise<void> {
  // 0.10.8 T22: new secrets default to all modes off, approval ON, a
  // deny-all exclave scope and an empty-domain deny. These tests exercise
  // the fill flow, so they opt in explicitly: browser mode on, the test host
  // allowed, approval off, and legacy-style exclave access after create.
  const response = await stack.ctx.api("/api/secrets", {
    method: "POST",
    body: JSON.stringify({
      key,
      type: "login",
      data: { type: "login", username: "alice", password: SECRET_PASSWORD, ...extra },
      modes: { plain: false, inject: false, browser: true },
      allowedDomains: ["login.test"],
      requireApproval: false,
    }),
  });
  expect(response.status).toBe(201);
  stack.ctx.instance.db.query("UPDATE secrets SET exclave_scope = 'all' WHERE key = ?").run(key);
}

/**
 * Inserts a provider-bound (external) login secret straight into the test DB:
 * source row + policy row (no local value payload) + binding row. The app's
 * real provider registry resolves the source through `loadProviderSlot`.
 */
function insertExternalLoginSecret(
  stack: BrowserStack,
  key: string,
  opts: {
    presence?: Record<string, boolean>;
    allowedDomains?: string[];
    breakDriver?: boolean;
  } = {},
): void {
  const db = stack.ctx.instance.db;
  const source = insertSourceRow(
    db,
    validateSourceCreate({
      name: "vw",
      kind: "vaultwarden",
      baseUrl: "https://vault.example.com",
      config: { email: "ops@example.com", masterPassword: "test-master-password" },
    }),
  );
  if (opts.breakDriver) {
    // A stored kind no driver claims: loadProviderSlot returns undefined and
    // the registry answers RegistryError("disabled"). The kind must be
    // registered in the reference table first (FK), like a restored DB row.
    db.query("INSERT OR IGNORE INTO source_kinds (kind) VALUES (?)").run("no-such-driver");
    db.query("UPDATE secret_sources SET kind = ? WHERE id = ?").run("no-such-driver", source.id);
  }
  const row = insertSecretRow(db, {
    ...validateSecretCreate({
      key,
      type: "login",
      data: { type: "login", username: "alice", password: SECRET_PASSWORD },
      // 0.10.8 T22: see createLoginSecret — explicit browser mode, approval
      // off and legacy-style exclave access; the domain policy defaults to
      // the test host (empty now means deny-all).
      modes: { plain: false, inject: false, browser: true },
      requireApproval: false,
    }),
    exclaveScope: "all",
  });
  // A pure external secret carries no local value payload.
  db.query("DELETE FROM secret_values WHERE secret_id = ?").run(row.id);
  db.query("UPDATE secrets SET allowed_domains = ? WHERE id = ?").run(
    JSON.stringify(opts.allowedDomains ?? ["login.test"]),
    row.id,
  );
  insertBindingRow(db, {
    secretId: row.id,
    sourceId: source.id,
    externalRef: "item-1",
    itemType: "login",
    providerItemType: "login",
    presenceJson: JSON.stringify(opts.presence ?? { username: true, password: true }),
    urisJson: "[]",
    revision: "rev-1",
    updatedAt: null,
  });
}

interface OpenedSession {
  sessionId: string;
  grant: EgressGrant;
}

/**
 * browser.open: asserts the grant shape delivered in the internal op result
 * and the egress registration the Hub sent to the navigator.
 */
async function openSession(stack: BrowserStack): Promise<OpenedSession> {
  const res = await callOp(stack.conn, "browser.open", {});
  expect(res.type).toBe(MESSAGE_TYPE.RESULT);
  const sessionId = res.result.sessionId as string;
  const grant = res.result.grant as EgressGrant;
  // Grant shape: everything the exclave needs to dial the navigator ingress.
  expect(grant.sessionId).toBe(sessionId);
  expect(grant.exclaveId).toBe(stack.creds.exclaveId);
  expect(grant.token).toMatch(/^[0-9a-f]{64}$/);
  expect(grant.grantExpiresAt).toBeGreaterThan(Date.now());
  expect(grant.hubBootId).toBe(stack.ctx.instance.browserService?.bootId ?? "");
  expect(grant.ingressHost).toBe(INGRESS_HOST);
  expect(grant.ingressPort).toBe(INGRESS_PORT);
  expect(grant.ingressSpkiPins).toEqual(INGRESS_SPKI_PINS);
  expect(grant.allowedPorts).toEqual([443]);
  // The navigator received the matching egress registration (same token,
  // expiry and boot id) — and no proxy URL anymore.
  const openBody = stack.navigator.openBodies.at(-1) as Record<string, unknown>;
  expect(openBody.sessionId).toBe(sessionId);
  expect(openBody.exclaveId).toBe(stack.creds.exclaveId);
  expect(openBody.token).toBe(grant.token);
  expect(openBody.grantExpiresAt).toBe(grant.grantExpiresAt);
  expect(openBody.hubBootId).toBe(grant.hubBootId);
  expect(openBody.proxyUrl).toBeUndefined();
  return { sessionId, grant };
}

function opsLogRows(
  stack: BrowserStack,
  methodPattern: string,
): Array<{
  method: string;
  params: string;
  status: string;
  error_code: string | null;
}> {
  return stack.ctx.instance.db
    .query("SELECT method, params, status, error_code FROM ops_log WHERE method LIKE ? ORDER BY id")
    .all(methodPattern) as Array<{
    method: string;
    params: string;
    status: string;
    error_code: string | null;
  }>;
}

/**
 * Structural leak check: true when any nested value in parsed audit params
 * equals one of the target numbers. Used instead of a substring match so a
 * random session id that happens to contain the digits cannot flake the test.
 */
function paramsContainNumber(value: unknown, targets: readonly number[]): boolean {
  if (typeof value === "number") return targets.includes(value);
  if (Array.isArray(value)) return value.some((item) => paramsContainNumber(item, targets));
  if (value !== null && typeof value === "object") {
    return Object.values(value).some((item) => paramsContainNumber(item, targets));
  }
  return false;
}

describe("fail-closed defaults", () => {
  test("a default server advertises no browser.* capability and answers unknown_op", async () => {
    const ctx = await makeTestServer();
    stacks.push({
      ctx,
      navigator: null as unknown as FakeNavigator,
      dir: "",
      creds: null as unknown as MockExclaveCredentials,
      conn: null as unknown as TcpConnection,
      welcome: { capabilities: [], sessionId: "" },
      cleanup: async () => {
        await ctx.cleanup();
      },
    });
    await ctx.login();
    const built = await ctx.buildMockExclave();
    const { connection, welcome } = await openExclave(ctx, built.credentials);
    expect(welcome.capabilities.some((c) => c.startsWith("browser."))).toBe(false);
    const res = await callOp(connection, "browser.open", {});
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("unknown_op");
    connection.close();
    await connection.closed.catch(() => {});
  });

  test("a configured navigator URL without its token fails startup loudly", async () => {
    await expect(
      makeTestServer({
        navigatorUrl: "https://navigator.test:9300",
        browserEgressIngressHost: INGRESS_HOST,
        browserEgressIngressSpkiPins: INGRESS_SPKI_PINS,
      }),
    ).rejects.toThrow(/MUZZLE_NAVIGATOR_URL/);
  });

  test("a configured navigator URL without the egress ingress endpoint fails startup loudly", async () => {
    const navigator = await startFakeNavigator(NAVIGATOR_TOKEN);
    try {
      await expect(
        makeTestServer({
          navigatorUrl: navigator.url,
          navigatorToken: NAVIGATOR_TOKEN,
          browserAllowInsecureNavigator: true,
        }),
      ).rejects.toThrow(/MUZZLE_BROWSER_EGRESS_INGRESS_HOST/);
    } finally {
      await navigator.stop();
    }
  });

  test("a plaintext navigator URL with insecure mode off fails startup (no token sent)", async () => {
    const navigator = await startFakeNavigator(NAVIGATOR_TOKEN);
    try {
      await expect(
        makeTestServer({
          navigatorUrl: navigator.url, // http:// — insecure mode NOT opted in
          navigatorToken: NAVIGATOR_TOKEN,
          browserEgressIngressHost: INGRESS_HOST,
          browserEgressIngressSpkiPins: INGRESS_SPKI_PINS,
        }),
      ).rejects.toThrow(/MUZZLE_NAVIGATOR_URL must be https:\/\//);
      // Startup refused before the service sent its first authenticated request.
      expect(navigator.requests).toHaveLength(0);
    } finally {
      await navigator.stop();
    }
  });

  test("an https navigator URL with no CA cert and insecure mode off fails startup", async () => {
    await expect(
      makeTestServer({
        navigatorUrl: "https://navigator.test:9300",
        navigatorToken: NAVIGATOR_TOKEN,
        browserEgressIngressHost: INGRESS_HOST,
        browserEgressIngressSpkiPins: INGRESS_SPKI_PINS,
      }),
    ).rejects.toThrow(/MUZZLE_NAVIGATOR_CA_CERT/);
  });

  test("an unreadable CA cert path with insecure mode off fails startup", async () => {
    await expect(
      makeTestServer({
        navigatorUrl: "https://navigator.test:9300",
        navigatorToken: NAVIGATOR_TOKEN,
        navigatorCaCert: "/nonexistent/muzzle-test-ca.pem",
        browserEgressIngressHost: INGRESS_HOST,
        browserEgressIngressSpkiPins: INGRESS_SPKI_PINS,
      }),
    ).rejects.toThrow(/missing or unreadable/);
  });
});

describe("browser.open", () => {
  test("binds the session to exclave + hub session and issues the egress grant", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    // Navigator received exactly one open with the egress registration.
    expect(stack.navigator.openBodies.length).toBe(1);
    // The service registry carries the binding.
    const service = stack.ctx.instance.browserService;
    const bound = service?.listSessions().find((s) => s.sessionId === opened.sessionId);
    expect(bound?.status).toBe("active");
    expect(bound?.exclaveId).toBe(stack.creds.exclaveId);
    expect(typeof bound?.hubSessionId).toBe("string");
    expect(
      service?.getForCaller(opened.sessionId, stack.creds.exclaveId, bound?.hubSessionId ?? ""),
    ).not.toBeNull();
    // The grant token never lands in the ops audit log.
    for (const row of opsLogRows(stack, "browser.%")) {
      expect(row.params).not.toContain(opened.grant.token);
    }
  });

  test("session caps: global limit fails closed with rate_limited and the global cap message", async () => {
    // Global cap of 1: the second open must be refused.
    const stack = await setupBrowserStack({ browserMaxSessions: 1 });
    const opened = await openSession(stack);
    const second = await callOp(stack.conn, "browser.open", {});
    expect(second.type).toBe(MESSAGE_TYPE.ERROR);
    expect(second.code).toBe("rate_limited");
    // 0.9.8: the agent-visible frame message names the cap kind and limit,
    // not the generic ops-window text.
    expect(second.message).toBe(
      "Global browser session limit reached (1); close an active browser session or retry later.",
    );
    expect(second.details).toMatchObject({ cap: "global", limit: 1 });
    // No other session's identifiers leak into the message or details.
    expect(second.message).not.toContain(opened.sessionId);
    expect(JSON.stringify(second.details)).not.toContain(opened.sessionId);
  });

  test("session caps: per-exclave limit fails closed with rate_limited and the per-exclave cap message", async () => {
    const stack = await setupBrowserStack({
      browserMaxSessions: 10,
      browserMaxSessionsPerExclave: 1,
    });
    const opened = await openSession(stack);
    const second = await callOp(stack.conn, "browser.open", {});
    expect(second.type).toBe(MESSAGE_TYPE.ERROR);
    expect(second.code).toBe("rate_limited");
    expect(second.message).toBe(
      "Per-exclave browser session limit reached (1); another browser session is active on this exclave. Close it or retry after it finishes.",
    );
    expect(second.details).toMatchObject({ cap: "per_exclave", limit: 1 });
    expect(second.message).not.toContain(opened.sessionId);
    expect(JSON.stringify(second.details)).not.toContain(opened.sessionId);
  });

  test("session caps: recording limit fails closed with rate_limited and the recording cap message", async () => {
    const stack = await setupBrowserStack({
      browserMaxSessions: 4,
      browserMaxSessionsPerExclave: 2,
      browserMaxRecordingSessions: 1,
    });
    const opened = await callOp(stack.conn, "browser.open", { recordVideo: true });
    expect(opened.type).toBe(MESSAGE_TYPE.RESULT);
    const second = await callOp(stack.conn, "browser.open", { recordVideo: true });
    expect(second.type).toBe(MESSAGE_TYPE.ERROR);
    expect(second.code).toBe("rate_limited");
    expect(second.message).toBe(
      "Recording session limit reached (1); close an active recording session or retry later.",
    );
    expect(second.details).toMatchObject({ cap: "recording", limit: 1 });
    // A non-recording open still works under the same caps.
    const third = await callOp(stack.conn, "browser.open", {});
    expect(third.type).toBe(MESSAGE_TYPE.RESULT);
  });

  test("session caps: a busy per-exclave slot answers the distinct cap message and open succeeds after close", async () => {
    // Regression (0.9.8): browser_open on an occupied per-exclave slot must
    // return the per-exclave cap message (not the generic ops-window text),
    // and a successful open must still work once the slot is closed.
    const stack = await setupBrowserStack({
      browserMaxSessions: 10,
      browserMaxSessionsPerExclave: 1,
    });
    const opened = await openSession(stack);
    const busy = await callOp(stack.conn, "browser.open", {});
    expect(busy.type).toBe(MESSAGE_TYPE.ERROR);
    expect(busy.code).toBe("rate_limited");
    expect(busy.message).toBe(
      "Per-exclave browser session limit reached (1); another browser session is active on this exclave. Close it or retry after it finishes.",
    );
    expect(busy.message).not.toBe("Operation rate limit exceeded.");

    // Close the occupying session: the slot frees and the next open succeeds.
    const closed = await callOp(stack.conn, "browser.close", {
      sessionId: opened.sessionId,
    });
    expect(closed.type).toBe(MESSAGE_TYPE.RESULT);
    const reopened = await callOp(stack.conn, "browser.open", {});
    expect(reopened.type).toBe(MESSAGE_TYPE.RESULT);
    expect(reopened.result.sessionId).toMatch(/^bs_/);
  });
});

describe("browser.navigate policy", () => {
  test("https scheme is validated Hub-side; ports and hosts are not (dialer owns port enforcement)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const before = stack.navigator.requests.length;

    // A non-HTTPS URL is refused Hub-side before the navigator is called.
    const plainHttp = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "http://login.test/",
    });
    expect(plainHttp.type).toBe(MESSAGE_TYPE.ERROR);
    expect(plainHttp.code).toBe("bad_request");
    expect(stack.navigator.requests.length).toBe(before);

    // NUL/C0 control characters are refused Hub-side too — WHATWG URL
    // parsing would silently strip them and hide the malformed input (A05).
    for (const url of [
      "https://login.test/\u0000",
      "https://login.test/\u0001",
      "https://login.test/a\u001fb",
    ]) {
      const res = await callOp(stack.conn, "browser.navigate", {
        sessionId: opened.sessionId,
        url,
      });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("bad_request");
    }
    expect(stack.navigator.requests.length).toBe(before);

    // No Hub-side port check: an HTTPS URL on a non-443 port is allowed
    // Hub-side — the navigator is called and the op returns a result. Port
    // membership (443) plus SSRF/public-IP are enforced solely by the
    // exclave policy dialer on every egress CONNECT.
    const beforePort = stack.navigator.requests.length;
    const wrongPort = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test:8443/",
    });
    expect(wrongPort.type).toBe(MESSAGE_TYPE.RESULT);
    expect(wrongPort.result.title).toBe("Fake Title");
    expect(stack.navigator.requests.length).toBeGreaterThan(beforePort);

    // No host allowlist: any HTTPS host is allowed and the Hub records
    // the navigation to the final host.
    const other = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://evil.test/",
    });
    expect(other.type).toBe(MESSAGE_TYPE.RESULT);
    expect(other.result.title).toBe("Fake Title");
    const session = stack.ctx.instance.browserService
      ?.listSessions()
      .find((s) => s.sessionId === opened.sessionId);
    expect(session?.currentHost).toBe("evil.test");

    const ok = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    expect(ok.type).toBe(MESSAGE_TYPE.RESULT);
    expect(ok.result.title).toBe("Fake Title");
  });
});

describe("session binding", () => {
  test("a different hub tunnel session of the same exclave cannot use the session", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    // The hub admits one live tunnel per exclave, so a second concurrent
    // tunnel cannot exist on the wire; the binding gate itself is verified
    // here at the service seam: same exclave, different hub session id.
    const service = stack.ctx.instance.browserService;
    const bound = service?.listSessions().find((s) => s.sessionId === opened.sessionId);
    expect(bound).toBeDefined();
    expect(
      service?.getForCaller(opened.sessionId, stack.creds.exclaveId, "another-hub-session"),
    ).toBeNull();
    expect(
      service?.getForCaller(opened.sessionId, stack.creds.exclaveId, bound?.hubSessionId ?? ""),
    ).not.toBeNull();
    // The grant token never lands in the ops audit log.
    for (const row of opsLogRows(stack, "browser.%")) {
      expect(row.params).not.toContain(opened.grant.token);
    }
  });

  test("another exclave cannot use the session", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const other = await stack.ctx.buildMockExclave();
    const second = await openExclave(stack.ctx, other.credentials);
    const res = await callOp(second.connection, "browser.snapshot", {
      sessionId: opened.sessionId,
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("session_not_found");
    second.connection.close();
    await second.connection.closed.catch(() => {});
  });

  test("an unknown session id answers session_not_found", async () => {
    const stack = await setupBrowserStack();
    const res = await callOp(stack.conn, "browser.snapshot", { sessionId: "bs_nope" });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("session_not_found");
  });
});

describe("snapshot and act are action-only", () => {
  test("snapshot returns the aria snapshot; act validates its whitelist", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);

    const snap = await callOp(stack.conn, "browser.snapshot", { sessionId: opened.sessionId });
    expect(snap.type).toBe(MESSAGE_TYPE.RESULT);
    expect(snap.result.snapshot).toContain("textbox");

    const noRef = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
    });
    expect(noRef.type).toBe(MESSAGE_TYPE.ERROR);
    expect(noRef.code).toBe("bad_request");

    const badAction = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "evaluate",
      ref: "e1",
    });
    expect(badAction.type).toBe(MESSAGE_TYPE.ERROR);
    expect(badAction.code).toBe("bad_request");

    const click = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
    });
    expect(click.type).toBe(MESSAGE_TYPE.RESULT);
  });
});

describe("browser.act click_at (viewport coordinate click)", () => {
  test("click_at passes the validated coordinates to the navigator and returns the post-action state", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click_at",
      x: 350,
      y: 175,
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.ok).toBe(true);
    expect(res.result.urlChanged).toBe(false);
    expect(typeof res.result.url).toBe("string");
    // The navigator received exactly the coordinate body (undefined companions
    // are dropped by JSON, like for ref actions).
    expect(stack.navigator.actBodies).toEqual([{ action: "click_at", x: 350, y: 175 }]);
  });

  test("click_at accepts boundary coordinates 0 and 100000 (the DTO cap)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    for (const [x, y] of [
      [0, 0],
      [100_000, 100_000],
    ]) {
      const res = await callOp(stack.conn, "browser.act", {
        sessionId: opened.sessionId,
        action: "click_at",
        x,
        y,
      });
      expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    }
    expect(stack.navigator.actBodies).toEqual([
      { action: "click_at", x: 0, y: 0 },
      { action: "click_at", x: 100_000, y: 100_000 },
    ]);
  });

  test("click_at rejects invalid coordinates and companion conflicts with bad_request before any navigator call", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const badParams: Record<string, unknown>[] = [
      { action: "click_at" }, // x/y missing
      { action: "click_at", x: 1 }, // y missing
      { action: "click_at", y: 1 }, // x missing
      { action: "click_at", x: -1, y: 1 }, // negative
      { action: "click_at", x: 1, y: -1 },
      { action: "click_at", x: 1.5, y: 1 }, // float
      { action: "click_at", x: "1", y: 1 }, // string
      { action: "click_at", x: 1, y: null }, // null
      { action: "click_at", x: 100_001, y: 1 }, // over cap
      { action: "click_at", x: 1, y: 100_001 },
      { action: "click_at", x: 1, y: 2, ref: "e1" }, // ref companion conflict
      { action: "click_at", x: 1, y: 2, text: "a" }, // text companion conflict
      { action: "click_at", x: 1, y: 2, key: "Enter" }, // key companion conflict
      { action: "click_at", x: 1, y: 2, extra: 1 }, // unknown key
      { action: "click", ref: "e1", x: 1, y: 2 }, // x/y on a ref action
    ];
    for (const params of badParams) {
      const res = await callOp(stack.conn, "browser.act", {
        sessionId: opened.sessionId,
        ...params,
      });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("bad_request");
    }
    // None of the rejected calls reached the navigator.
    expect(stack.navigator.actBodies).toEqual([]);
  });

  test("click_at records exactly one metadata-only audit row (coordinates never appear)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click_at",
      x: 350,
      y: 175,
    });
    const rows = opsLogRows(stack, "browser.%");
    const actRows = rows.filter((r) => r.method === "browser.act");
    expect(actRows).toHaveLength(1);
    expect(actRows[0]?.status).toBe("ok");
    expect(actRows[0]?.error_code).toBeNull();
    // Metadata only: sessionId + action name + 0.9.13 batch telemetry — no
    // x/y, no arbitrary keys.
    expect(JSON.parse(actRows[0]?.params ?? "{}")).toEqual({
      sessionId: opened.sessionId,
      action: "click_at",
      isBatched: false,
      batchLen: 1,
    });
    // The coordinates appear nowhere in any audit row.
    for (const row of rows) {
      const params = JSON.parse(row.params) as Record<string, unknown>;
      expect(params.x).toBeUndefined();
      expect(params.y).toBeUndefined();
      expect(paramsContainNumber(params, [350, 175])).toBe(false);
    }
  });
});

describe("browser.act drag (0.9.19)", () => {
  test("drag passes the validated from/to endpoints and steps hint to the navigator", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "drag",
      from: { ref: "e1" },
      to: { x: 350, y: 175 },
      steps: 12,
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.ok).toBe(true);
    // The navigator received exactly the drag body (undefined companions are
    // dropped by JSON, like for the other actions).
    expect(stack.navigator.actBodies).toEqual([
      { action: "drag", from: { ref: "e1" }, to: { x: 350, y: 175 }, steps: 12 },
    ]);
  });

  test("drag accepts coordinate endpoints and a frame-qualified ref endpoint", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "drag",
      from: { x: 0, y: 0 },
      to: { ref: "f1e12" },
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(stack.navigator.actBodies).toEqual([
      { action: "drag", from: { x: 0, y: 0 }, to: { ref: "f1e12" } },
    ]);
  });

  test("drag rejects invalid endpoint shapes and companion conflicts with bad_request before any navigator call", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const badParams: Record<string, unknown>[] = [
      { action: "drag", from: { ref: "e1" } }, // to missing
      { action: "drag", to: { ref: "e1" } }, // from missing
      { action: "drag", from: { ref: "e1" }, to: { ref: "e2" }, ref: "e3" }, // top-level ref
      { action: "drag", from: { ref: "e1" }, to: { ref: "e2" }, text: "a" }, // top-level text
      { action: "drag", from: { ref: "e1" }, to: { ref: "e2" }, x: 1, y: 2 }, // top-level x/y
      { action: "click", ref: "e1", from: { ref: "e1" }, to: { ref: "e2" } }, // drag fields on click
      { action: "click", ref: "e1", steps: 4 }, // steps on a non-drag action
      { action: "drag", from: { ref: "e1", x: 1, y: 2 }, to: { ref: "e2" } }, // ref+x+y mixed
      { action: "drag", from: { x: 1 }, to: { ref: "e2" } }, // partial coordinate endpoint
      { action: "drag", from: { ref: "e1" }, to: { x: 1, y: 100_001 } }, // coordinate over cap
      { action: "drag", from: { ref: "e1" }, to: { ref: "e2" }, steps: 0 }, // steps under range
      { action: "drag", from: { ref: "e1" }, to: { ref: "e2" }, steps: 65 }, // steps over cap
      { action: "drag", from: { ref: "e1" }, to: { ref: "e2" }, steps: 1.5 }, // steps float
      { action: "drag", from: { ref: "e1", extra: 1 }, to: { ref: "e2" } }, // unknown endpoint key
      { action: "drag", from: { ref: "not-a-ref" }, to: { ref: "e2" } }, // bad ref shape
      {
        action: "drag",
        from: { ref: "e1" },
        to: { ref: "e2" },
        actions: [{ action: "click", ref: "e1" }],
      }, // single+batch mode conflict
      { actions: [{ action: "drag", from: { ref: "e1" } }] }, // batch item missing to
    ];
    for (const params of badParams) {
      const res = await callOp(stack.conn, "browser.act", {
        sessionId: opened.sessionId,
        ...params,
      });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("bad_request");
    }
    // None of the rejected calls reached the navigator.
    expect(stack.navigator.actBodies).toEqual([]);
  });

  test("drag records exactly one metadata-only audit row (endpoints, coordinates and steps never appear)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "drag",
      from: { ref: "e1" },
      to: { x: 353, y: 179 },
      steps: 13,
    });
    const rows = opsLogRows(stack, "browser.%");
    const actRows = rows.filter((r) => r.method === "browser.act");
    expect(actRows).toHaveLength(1);
    expect(actRows[0]?.status).toBe("ok");
    expect(actRows[0]?.error_code).toBeNull();
    // Metadata only: sessionId + action name + batch telemetry — no from/to,
    // no coordinates, no steps, no arbitrary keys.
    expect(JSON.parse(actRows[0]?.params ?? "{}")).toEqual({
      sessionId: opened.sessionId,
      action: "drag",
      isBatched: false,
      batchLen: 1,
    });
    // The drag payload appears nowhere in any audit row.
    for (const row of rows) {
      const params = JSON.parse(row.params) as Record<string, unknown>;
      expect(params.from).toBeUndefined();
      expect(params.to).toBeUndefined();
      expect(params.steps).toBeUndefined();
      expect(paramsContainNumber(params, [353, 179, 13])).toBe(false);
    }
  });
});

describe("browser.reload (0.9.19)", () => {
  test("reloads the current page and passes the options to the navigator", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    // Navigate first so the session's current URL is HTTPS (the fake
    // navigator answers the reload with the session's current URL).
    const nav = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    expect(nav.type).toBe(MESSAGE_TYPE.RESULT);
    const res = await callOp(stack.conn, "browser.reload", {
      sessionId: opened.sessionId,
      waitUntil: "domcontentloaded",
      includeSnapshot: true,
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.url).toBe("https://login.test/");
    expect(res.result.title).toBe("Fake Title");
    // No url field rides the reload request — only the options.
    expect(stack.navigator.reloadBodies).toEqual([
      { waitUntil: "domcontentloaded", includeSnapshot: true },
    ]);
  });

  test("reload rejects a url key, invalid options and companion conflicts with bad_request before any navigator call", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const before = stack.navigator.requests.length;
    const badParams: Record<string, unknown>[] = [
      { url: "https://login.test/" }, // reload takes no url
      { waitUntil: "networkidle" },
      { includeSnapshot: "yes" },
      { includeSnapshot: false, snapshotMode: "compact" },
      { snapshotMode: "minimal" },
      { timeoutMs: 5000 }, // no public timeout
      { bogus: 1 },
    ];
    for (const params of badParams) {
      const res = await callOp(stack.conn, "browser.reload", {
        sessionId: opened.sessionId,
        ...params,
      });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("bad_request");
    }
    expect(stack.navigator.requests.length).toBe(before);
    expect(stack.navigator.reloadBodies).toEqual([]);
  });

  test("reload binds the session gate: an unknown session answers session_not_found", async () => {
    const stack = await setupBrowserStack();
    const res = await callOp(stack.conn, "browser.reload", { sessionId: "bs_unknown-1" });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("session_not_found");
    expect(stack.navigator.reloadBodies).toEqual([]);
  });

  test("reload answers not_allowed when the final URL after the reload is not HTTPS", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    // Simulate a downgrade landing after the reload (e.g. a redirect to
    // plain HTTP): the fake navigator answers the reload with it.
    stack.navigator.sessionUrls.set(opened.sessionId, "http://login.test/");
    const res = await callOp(stack.conn, "browser.reload", { sessionId: opened.sessionId });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("not_allowed");
    // Fail-closed: the denied final URL clears the cached host.
    const session = stack.ctx.instance.browserService
      ?.listSessions()
      .find((s) => s.sessionId === opened.sessionId);
    expect(session?.currentHost).toBeNull();
  });

  test("reload records one sanitized metadata-only audit row", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    await callOp(stack.conn, "browser.reload", {
      sessionId: opened.sessionId,
      waitUntil: "load",
    });
    const rows = opsLogRows(stack, "browser.reload");
    expect(rows).toHaveLength(1);
    expect(rows[0]?.status).toBe("ok");
    expect(rows[0]?.error_code).toBeNull();
    // Metadata only: sessionId + the whitelisted flags — never a URL or
    // page content.
    expect(JSON.parse(rows[0]?.params ?? "{}")).toEqual({
      sessionId: opened.sessionId,
      waitUntil: "load",
    });
  });
});

describe("SpeedUp Phase 2: navigate options and batched act pass-through", () => {
  test("browser.navigate passes waitUntil/includeSnapshot to the navigator and passes the snapshot through", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.navigateAnswer = {
      ok: true,
      url: "https://login.test/",
      title: "Fake Title",
      challenge: { detected: false, kind: null },
      snapshot: '- heading "Fake"',
    };
    const res = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
      waitUntil: "domcontentloaded",
      includeSnapshot: true,
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.snapshot).toBe('- heading "Fake"');
    expect(stack.navigator.navigateBodies).toEqual([
      {
        url: "https://login.test/",
        waitUntil: "domcontentloaded",
        includeSnapshot: true,
      },
    ]);
  });

  test("browser.navigate passes a structured snapshot omission through", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.navigateAnswer = {
      ok: true,
      url: "https://login.test/",
      title: "Fake Title",
      challenge: { detected: false, kind: null },
      snapshotOmitted: "snapshot_too_large",
    };
    const res = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
      includeSnapshot: true,
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.snapshotOmitted).toBe("snapshot_too_large");
    expect(res.result.snapshot).toBeUndefined();
  });

  test("browser.navigate normalizes snapshotMode without includeSnapshot to includeSnapshot: true (0.9.7)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.navigateAnswer = {
      ok: true,
      url: "https://login.test/",
      title: "Fake Title",
      challenge: { detected: false, kind: null },
      snapshot: '- heading "Fake"',
    };
    const res = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
      snapshotMode: "compact",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.snapshot).toBe('- heading "Fake"');
    // The normalized includeSnapshot: true reaches the navigator request.
    expect(stack.navigator.navigateBodies).toEqual([
      {
        url: "https://login.test/",
        includeSnapshot: true,
        snapshotMode: "compact",
      },
    ]);
  });

  test("browser.navigate rejects snapshotMode with an explicit includeSnapshot: false (0.9.7)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
      includeSnapshot: false,
      snapshotMode: "compact",
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("bad_request");
    expect(stack.navigator.navigateBodies).toEqual([]);
  });

  test("browser.navigate rejects invalid waitUntil/includeSnapshot with bad_request before any navigator call", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    for (const extra of [
      { waitUntil: "networkidle" },
      { waitUntil: "commit" },
      { includeSnapshot: "yes" },
    ]) {
      const res = await callOp(stack.conn, "browser.navigate", {
        sessionId: opened.sessionId,
        url: "https://login.test/",
        ...extra,
      });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("bad_request");
    }
    expect(stack.navigator.navigateBodies).toEqual([]);
  });

  test("browser.act passes a batched actions[] to the navigator in one op", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      actions: [
        { action: "fill", ref: "e1", text: "alice" },
        { action: "press", ref: "e1", key: "Enter" },
      ],
      includeSnapshot: true,
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(stack.navigator.actBodies).toEqual([
      {
        actions: [
          { action: "fill", ref: "e1", text: "alice" },
          { action: "press", ref: "e1", key: "Enter" },
        ],
        includeSnapshot: true,
      },
    ]);
  });

  test("browser.act normalizes snapshotMode without includeSnapshot to includeSnapshot: true (0.9.7)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
      snapshotMode: "interactive",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    // The normalized includeSnapshot: true reaches the navigator request.
    expect(stack.navigator.actBodies).toEqual([
      {
        action: "click",
        ref: "e1",
        includeSnapshot: true,
        snapshotMode: "interactive",
      },
    ]);
  });

  test("browser.act rejects snapshotMode with an explicit includeSnapshot: false (0.9.7)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
      includeSnapshot: false,
      snapshotMode: "interactive",
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("bad_request");
    expect(stack.navigator.actBodies).toEqual([]);
  });

  test("browser.act passes a fail-fast batch answer through as a structured result", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.actResult = {
      ok: false,
      actions: [{ action: "click", ok: false, code: "act_native_control", message: "refused" }],
      stoppedReason: "error",
      snapshotOmitted: "snapshot_too_large",
    };
    const res = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      actions: [{ action: "click", ref: "e1" }],
    });
    // A well-formed batch answer is a successful op result carrying the
    // per-action statuses — not an op error (single-action failures still
    // answer coded op errors through the throw path).
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.ok).toBe(false);
    expect(res.result.actions).toEqual([
      { action: "click", ok: false, code: "act_native_control", message: "refused" },
    ]);
    expect(res.result.stoppedReason).toBe("error");
    expect(res.result.snapshotOmitted).toBe("snapshot_too_large");
  });

  test("browser.act rejects single-or-batch mode violations with bad_request before any navigator call", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const badParams: Record<string, unknown>[] = [
      {}, // neither mode
      { action: "click", ref: "e1", actions: [{ action: "click", ref: "e2" }] },
      { actions: [{ action: "click", ref: "e1" }], ref: "e9" },
      { actions: [] },
      { actions: [{ action: "fill", ref: "e1" }] },
      { actions: [{ action: "evaluate", ref: "e1" }] },
      { action: "click", ref: "e1", includeSnapshot: "yes" },
    ];
    for (const params of badParams) {
      const res = await callOp(stack.conn, "browser.act", {
        sessionId: opened.sessionId,
        ...params,
      });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("bad_request");
    }
    expect(stack.navigator.actBodies).toEqual([]);
  });
});

describe("browser.fill_secret", () => {
  test("sends only username/password to the navigator and never returns values", async () => {
    const stack = await setupBrowserStack();
    await createLoginSecret(stack, "poc-login");
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });

    const logs: string[] = [];
    const spy = spyOn(console, "log").mockImplementation((...args: unknown[]) => {
      logs.push(args.map(String).join(" "));
    });
    try {
      const res = await callOp(stack.conn, "browser.fill_secret", {
        sessionId: opened.sessionId,
        secretKey: "poc-login",
      });
      expect(res.type).toBe(MESSAGE_TYPE.RESULT);
      expect(res.result.filled).toEqual(["username", "password"]);
      // The response carries no value material.
      expect(JSON.stringify(res.result)).not.toContain(SECRET_PASSWORD);
      expect(JSON.stringify(res.result)).not.toContain("alice");
    } finally {
      spy.mockRestore();
    }

    // The navigator received exactly the fill fields + the TOCTOU expectedHost
    // — never the whole secret.
    expect(stack.navigator.fillBodies.length).toBe(1);
    const fillBody = stack.navigator.fillBodies[0] as Record<string, unknown>;
    expect(Object.keys(fillBody).sort()).toEqual(["expectedHost", "password", "username"]);
    expect(fillBody.username).toBe("alice");
    expect(fillBody.password).toBe(SECRET_PASSWORD);
    expect(fillBody.expectedHost).toBe("login.test");

    // No secret value in the ops audit log or the lifecycle log.
    const rows = opsLogRows(stack, "browser.%");
    for (const row of rows) {
      expect(row.params).not.toContain(SECRET_PASSWORD);
    }
    for (const line of logs) {
      expect(line).not.toContain(SECRET_PASSWORD);
    }
  });

  test("fails closed before any navigation (no session host yet)", async () => {
    const stack = await setupBrowserStack();
    await createLoginSecret(stack, "poc-login");
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "poc-login",
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("not_allowed");
    expect(stack.navigator.fillBodies.length).toBe(0);
  });

  test("a secret with TOTP material fails as needing a human", async () => {
    const stack = await setupBrowserStack();
    await createLoginSecret(stack, "poc-login", { totp: "JBSWY3DPEHPK3PXP" });
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    const res = await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "poc-login",
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("human_required");
    expect(stack.navigator.fillBodies.length).toBe(0);
  });

  test("ref target requires the field companion", async () => {
    const stack = await setupBrowserStack();
    await createLoginSecret(stack, "poc-login");
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    const res = await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "poc-login",
      ref: "e7",
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("bad_request");
  });

  test("SSOT P0 F02: a fiel typo instead of field is rejected, not silently stripped", async () => {
    const stack = await setupBrowserStack();
    await createLoginSecret(stack, "poc-login");
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    // A "fiel" typo must be rejected as an unknown key. If it were silently
    // stripped, the fill would fall back to generic (both username+password)
    // instead of the intended targeted single-field fill, violating field
    // minimization.
    const res = await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "poc-login",
      ref: "e7",
      fiel: "username", // typo: should be "field"
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("bad_request");
  });

  test("SSOT P0 F02: an unknown key in browser.navigate params is rejected", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
      ulr: "https://evil.test/", // typo: should be "url"
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("bad_request");
  });

  test("fill_secret uses the live page URL, not the cached host", async () => {
    const stack = await setupBrowserStack();
    await createLoginSecret(stack, "poc-login");
    // 0.10.8 T22: the domain policy is deny-unless-listed now, so the redirect
    // target must be explicitly covered for the fill to follow the live host.
    stack.ctx.instance.db
      .query("UPDATE secrets SET allowed_domains = ? WHERE key = 'poc-login'")
      .run(JSON.stringify(["login.test", "evil.test"]));
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    // Simulate a client-side redirect to a different HTTPS/443 host: the fake
    // navigator's live URL changes without a Hub-mediated navigate. The domain
    // policy covers both hosts, so the fill follows the live host — the
    // navigator receives the LIVE host as expectedHost, not the cached one.
    stack.navigator.sessionUrls.set(opened.sessionId, "https://evil.test/phish");
    const res = await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "poc-login",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(stack.navigator.fillBodies.length).toBe(1);
    const fillBody = stack.navigator.fillBodies[0] as Record<string, unknown>;
    expect(fillBody.expectedHost).toBe("evil.test");
    // The cached host follows the live URL for audit accuracy.
    const session = stack.ctx.instance.browserService
      ?.listSessions()
      .find((s) => s.sessionId === opened.sessionId);
    expect(session?.currentHost).toBe("evil.test");
  });

  test("fill_secret denies when the live URL is non-HTTPS", async () => {
    const stack = await setupBrowserStack();
    await createLoginSecret(stack, "poc-login");
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    // Simulate a downgrade to plain HTTP (e.g. via client-side redirect).
    stack.navigator.sessionUrls.set(opened.sessionId, "http://login.test/");
    const res = await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "poc-login",
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("not_allowed");
    expect(stack.navigator.fillBodies.length).toBe(0);
    // The denied live URL clears the cached host (mirroring the navigate
    // policy): no stale host lingers on the session.
    const session = stack.ctx.instance.browserService
      ?.listSessions()
      .find((s) => s.sessionId === opened.sessionId);
    expect(session?.currentHost).toBeNull();
  });

  test("fill_secret allows a live URL on a non-443 port — the dialer owns port enforcement", async () => {
    const stack = await setupBrowserStack();
    await createLoginSecret(stack, "poc-login");
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    // Simulate a client-side redirect to a non-443 port: the Hub applies no
    // port check to the live URL (the exclave policy dialer owns port
    // enforcement on every egress CONNECT), so the fill succeeds and the
    // navigator receives the live host as expectedHost.
    stack.navigator.sessionUrls.set(opened.sessionId, "https://login.test:8443/");
    const res = await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "poc-login",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(stack.navigator.fillBodies.length).toBe(1);
    const fillBody = stack.navigator.fillBodies[0] as Record<string, unknown>;
    expect(fillBody.expectedHost).toBe("login.test");
  });
});

describe("browser.fill_secret — external (provider-bound) secrets", () => {
  test("external TOTP presence fails as human_required before any provider call", async () => {
    const stack = await setupBrowserStack();
    insertExternalLoginSecret(stack, "poc-login", {
      presence: { username: true, password: true, totp: true },
    });
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    const res = await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "poc-login",
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("human_required");
    expect(stack.navigator.fillBodies.length).toBe(0);
  });

  test("external secret whose source has no driver fails closed upstream_unavailable", async () => {
    const stack = await setupBrowserStack();
    insertExternalLoginSecret(stack, "poc-login", { breakDriver: true });
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    const res = await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "poc-login",
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("upstream_unavailable");
    // No value material and no raw provider payload in the error frame.
    expect(JSON.stringify(res)).not.toContain(SECRET_PASSWORD);
    expect(stack.navigator.fillBodies.length).toBe(0);
  });

  test("external secret denied by its allowed_domains → not_allowed", async () => {
    const stack = await setupBrowserStack();
    insertExternalLoginSecret(stack, "poc-login", { allowedDomains: ["other.test"] });
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    const res = await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "poc-login",
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("not_allowed");
    expect(stack.navigator.fillBodies.length).toBe(0);
  });
});

describe("browser.close and lifecycle", () => {
  test("close destroys the navigator context (which revokes the ingress pool)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.close", { sessionId: opened.sessionId });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(stack.navigator.closeCalls).toContain(opened.sessionId);
    const after = await callOp(stack.conn, "browser.snapshot", { sessionId: opened.sessionId });
    expect(after.type).toBe(MESSAGE_TYPE.ERROR);
    expect(after.code).toBe("session_not_found");
  });

  test("ending the hub tunnel session tears down the bound browser sessions", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.conn.close();
    await stack.conn.closed.catch(() => {});
    // The audit onTeardown hook closes the navigator context asynchronously.
    const deadline = Date.now() + 5000;
    while (!stack.navigator.closeCalls.includes(opened.sessionId) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 50));
    }
    expect(stack.navigator.closeCalls).toContain(opened.sessionId);
    const rows = opsLogRows(stack, "browser.close");
    expect(rows.some((r) => r.params.includes("hub_session_end"))).toBe(true);
  });

  test("navigator health loss marks sessions terminated and revokes egress", async () => {
    const stack = await setupBrowserStack({ browserHealthMs: 150 });
    const opened = await openSession(stack);
    stack.navigator.failHealth = true;
    const deadline = Date.now() + 5000;
    let res = await callOp(stack.conn, "browser.snapshot", { sessionId: opened.sessionId });
    while (res.code !== "session_terminated" && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 100));
      res = await callOp(stack.conn, "browser.snapshot", { sessionId: opened.sessionId });
    }
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("session_terminated");
    // The termination best-effort-closes the navigator context (revoking
    // the ingress pool navigator-side).
    expect(stack.navigator.closeCalls).toContain(opened.sessionId);
  });

  test("idle sessions are closed after the TTL", async () => {
    const stack = await setupBrowserStack({ browserSessionIdleMs: 300 });
    const opened = await openSession(stack);
    const deadline = Date.now() + 5000;
    while (!stack.navigator.closeCalls.includes(opened.sessionId) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 50));
    }
    expect(stack.navigator.closeCalls).toContain(opened.sessionId);
  });

  test("an expired grant terminates the session on first touch (session_terminated)", async () => {
    const stack = await setupBrowserStack({ browserGrantTtlMs: 300 });
    const opened = await openSession(stack);
    // Let the grant expire; the idle TTL (600s) must not be the cause.
    await new Promise((r) => setTimeout(r, 450));
    const res = await callOp(stack.conn, "browser.snapshot", { sessionId: opened.sessionId });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("session_terminated");
    // The termination best-effort-closes the navigator context (revoking the
    // ingress pool navigator-side).
    const deadline = Date.now() + 5000;
    while (!stack.navigator.closeCalls.includes(opened.sessionId) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 50));
    }
    expect(stack.navigator.closeCalls).toContain(opened.sessionId);
  });

  test("startup revokes stale navigator sessions with the fresh hub boot id", async () => {
    const stack = await setupBrowserStack();
    const revoke = stack.navigator.requests.find((r) => r.path === "/admin/revoke-stale");
    expect(revoke).toBeDefined();
    expect(revoke?.method).toBe("POST");
    const body = revoke?.body as { hubBootId?: string };
    expect(body?.hubBootId).toBe(stack.ctx.instance.browserService?.bootId);
  });
});

describe("audit policy", () => {
  test("act and snapshot record one metadata-only row each; lifecycle ops record exactly one each", async () => {
    const stack = await setupBrowserStack();
    await createLoginSecret(stack, "poc-login");
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    await callOp(stack.conn, "browser.snapshot", { sessionId: opened.sessionId });
    await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
    });
    await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "poc-login",
    });
    await callOp(stack.conn, "browser.close", { sessionId: opened.sessionId });

    const rows = opsLogRows(stack, "browser.%");
    const counts = new Map<string, number>();
    for (const row of rows) counts.set(row.method, (counts.get(row.method) ?? 0) + 1);
    expect(counts.get("browser.open")).toBe(1);
    expect(counts.get("browser.navigate")).toBe(1);
    expect(counts.get("browser.fill_secret")).toBe(1);
    expect(counts.get("browser.close")).toBe(1);
    expect(counts.get("browser.snapshot")).toBe(1);
    expect(counts.get("browser.act")).toBe(1);
    // Metadata-only params: safe fields only, never content. The snapshot
    // body and the click's ref never reach the rows.
    const snapshotRow = rows.find((r) => r.method === "browser.snapshot");
    expect(snapshotRow?.status).toBe("ok");
    expect(JSON.parse(snapshotRow?.params ?? "{}")).toEqual({
      sessionId: opened.sessionId,
      snapshot: {
        attached: true,
        bytes: FAKE_SNAPSHOT_BYTES,
        modeEffective: "full",
        delivery: "standalone",
      },
    });
    const actRow = rows.find((r) => r.method === "browser.act");
    expect(actRow?.status).toBe("ok");
    expect(JSON.parse(actRow?.params ?? "{}")).toEqual({
      sessionId: opened.sessionId,
      action: "click",
      isBatched: false,
      batchLen: 1,
    });
    const serialized = JSON.stringify(rows);
    expect(serialized).not.toContain("heading");
    expect(serialized).not.toContain("textbox");
  });
});

describe("metadata-only act/snapshot audit rows (0.9.7)", () => {
  test("browser.act text, key, ref, coordinates and batch payloads never appear in ops_log rows", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const typedText = "typed-s3cret-value";
    const batchText = "batch-s3cret-value";
    const single = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "type",
      ref: "e7",
      text: typedText,
    });
    expect(single.type).toBe(MESSAGE_TYPE.RESULT);
    const press = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "press",
      ref: "e8",
      key: "Enter",
    });
    expect(press.type).toBe(MESSAGE_TYPE.RESULT);
    const batch = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      actions: [
        { action: "click", ref: "e1" },
        { action: "fill", ref: "e2", text: batchText },
        { action: "press", ref: "e3", key: "Tab" },
      ],
    });
    expect(batch.type).toBe(MESSAGE_TYPE.RESULT);
    const clickAt = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click_at",
      x: 350,
      y: 175,
    });
    expect(clickAt.type).toBe(MESSAGE_TYPE.RESULT);

    const rows = opsLogRows(stack, "browser.act");
    expect(rows).toHaveLength(4);
    const safeKeys = [
      "sessionId",
      "action",
      "actions",
      "actionCount",
      "includeSnapshot",
      "snapshotMode",
      "includeScreenshot",
      "isBatched",
      "batchLen",
      "snapshot",
      "screenshot",
    ];
    for (const row of rows) {
      expect(row.status).toBe("ok");
      expect(row.error_code).toBeNull();
      const params = JSON.parse(row.params) as Record<string, unknown>;
      // Only whitelisted metadata keys — never content-bearing fields.
      for (const key of Object.keys(params)) {
        expect(safeKeys).toContain(key);
      }
      expect(params.text).toBeUndefined();
      expect(params.key).toBeUndefined();
      expect(params.ref).toBeUndefined();
      expect(params.x).toBeUndefined();
      expect(params.y).toBeUndefined();
      expect(paramsContainNumber(params, [350, 175])).toBe(false);
    }
    // Single-action rows carry the action name only.
    expect(JSON.parse(rows[0]?.params ?? "{}")).toEqual({
      sessionId: opened.sessionId,
      action: "type",
      isBatched: false,
      batchLen: 1,
    });
    expect(JSON.parse(rows[1]?.params ?? "{}")).toEqual({
      sessionId: opened.sessionId,
      action: "press",
      isBatched: false,
      batchLen: 1,
    });
    // Batch mode carries action names + count, never item payloads.
    expect(JSON.parse(rows[2]?.params ?? "{}")).toEqual({
      sessionId: opened.sessionId,
      actions: ["click", "fill", "press"],
      actionCount: 3,
      isBatched: true,
      batchLen: 3,
    });
    expect(JSON.parse(rows[3]?.params ?? "{}")).toEqual({
      sessionId: opened.sessionId,
      action: "click_at",
      isBatched: false,
      batchLen: 1,
    });
    // No typed/keyed content anywhere in the serialized rows (these strings
    // cannot collide with the lowercase-hex session id).
    const serialized = JSON.stringify(rows);
    expect(serialized).not.toContain(typedText);
    expect(serialized).not.toContain(batchText);
    expect(serialized).not.toContain("Enter");
    expect(serialized).not.toContain("Tab");
  });

  test("browser.snapshot records mode/maxDepth metadata and never the snapshot content", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.snapshot", {
      sessionId: opened.sessionId,
      mode: "compact",
      maxDepth: 4,
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    // The op result carries the snapshot body...
    expect(typeof res.result.snapshot).toBe("string");

    const rows = opsLogRows(stack, "browser.snapshot");
    expect(rows).toHaveLength(1);
    expect(rows[0]?.status).toBe("ok");
    expect(rows[0]?.error_code).toBeNull();
    expect(JSON.parse(rows[0]?.params ?? "{}")).toEqual({
      sessionId: opened.sessionId,
      mode: "compact",
      maxDepth: 4,
      snapshot: {
        attached: true,
        bytes: FAKE_SNAPSHOT_BYTES,
        modeEffective: "compact",
        delivery: "standalone",
      },
    });
    // ...but the audit row never carries snapshot text/body/ARIA content.
    const serialized = JSON.stringify(rows);
    expect(serialized).not.toContain("heading");
    expect(serialized).not.toContain("textbox");

    // Invalid mode/maxDepth are rejected Hub-side and omitted from the row.
    const bad = await callOp(stack.conn, "browser.snapshot", {
      sessionId: opened.sessionId,
      mode: "huge",
      maxDepth: 99,
    });
    expect(bad.type).toBe(MESSAGE_TYPE.ERROR);
    expect(bad.code).toBe("bad_request");
    const allRows = opsLogRows(stack, "browser.snapshot");
    expect(allRows).toHaveLength(2);
    expect(allRows[1]?.status).toBe("err");
    expect(allRows[1]?.error_code).toBe("bad_request");
    // The invalid mode is omitted; the error row still carries the safe
    // standalone snapshot telemetry (no modeEffective is derivable).
    expect(JSON.parse(allRows[1]?.params ?? "{}")).toEqual({
      sessionId: opened.sessionId,
      snapshot: { attached: false, delivery: "standalone" },
    });
  });

  test("failed browser.act and browser.snapshot still record one row with error status/code", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    // bad_request: invalid act params carrying an arbitrary content key —
    // the row must exist but never echo the unknown key's content.
    const badAct = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      bogus: "arbitrary-s3cret-payload",
    });
    expect(badAct.type).toBe(MESSAGE_TYPE.ERROR);
    expect(badAct.code).toBe("bad_request");
    // session_not_found: a well-formed but unknown session id.
    const unknownId = "bs_00000000-0000-0000-0000-000000000000";
    const badSnapshot = await callOp(stack.conn, "browser.snapshot", {
      sessionId: unknownId,
      mode: "full",
    });
    expect(badSnapshot.type).toBe(MESSAGE_TYPE.ERROR);
    expect(badSnapshot.code).toBe("session_not_found");
    // navigator error: the act route answers a structured failure code.
    stack.navigator.failActCode = "act_timeout";
    const navAct = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
    });
    expect(navAct.type).toBe(MESSAGE_TYPE.ERROR);
    expect(navAct.code).toBe("act_timeout");

    const actRows = opsLogRows(stack, "browser.act");
    expect(actRows).toHaveLength(2);
    const badActRow = actRows[0];
    expect(badActRow?.status).toBe("err");
    expect(badActRow?.error_code).toBe("bad_request");
    // Sanitized from the raw (invalid) params: sessionId + valid action
    // name only — the arbitrary key and its content never appear.
    expect(JSON.parse(badActRow?.params ?? "{}")).toEqual({
      sessionId: opened.sessionId,
      action: "click",
      isBatched: false,
      batchLen: 1,
    });
    expect(JSON.stringify(actRows)).not.toContain("arbitrary-s3cret-payload");
    expect(JSON.stringify(actRows)).not.toContain("bogus");
    const navActRow = actRows[1];
    expect(navActRow?.status).toBe("err");
    expect(navActRow?.error_code).toBe("act_timeout");
    expect(JSON.parse(navActRow?.params ?? "{}")).toEqual({
      sessionId: opened.sessionId,
      action: "click",
      isBatched: false,
      batchLen: 1,
    });

    const snapshotRows = opsLogRows(stack, "browser.snapshot");
    expect(snapshotRows).toHaveLength(1);
    expect(snapshotRows[0]?.status).toBe("err");
    expect(snapshotRows[0]?.error_code).toBe("session_not_found");
    // The error row still carries the safe modeEffective from the raw params.
    expect(JSON.parse(snapshotRows[0]?.params ?? "{}")).toEqual({
      sessionId: unknownId,
      mode: "full",
      snapshot: { attached: false, modeEffective: "full", delivery: "standalone" },
    });
  });

  test("a rejected call with a malformed sessionId records one sanitized row that omits it", async () => {
    const stack = await setupBrowserStack();
    await openSession(stack);
    // Fails the session-id wire shape AND carries secret-bearing content:
    // the sanitized row must omit it entirely, never echo it into ops_log.
    const maliciousId = "not a valid id: secret-value";
    const badAct = await callOp(stack.conn, "browser.act", {
      sessionId: maliciousId,
      action: "click",
      ref: "e1",
    });
    expect(badAct.type).toBe(MESSAGE_TYPE.ERROR);
    expect(badAct.code).toBe("bad_request");
    const badSnapshot = await callOp(stack.conn, "browser.snapshot", {
      sessionId: maliciousId,
    });
    expect(badSnapshot.type).toBe(MESSAGE_TYPE.ERROR);
    expect(badSnapshot.code).toBe("bad_request");

    const actRows = opsLogRows(stack, "browser.act");
    expect(actRows).toHaveLength(1);
    expect(actRows[0]?.status).toBe("err");
    expect(actRows[0]?.error_code).toBe("bad_request");
    // Field-wise sanitization: the valid action name is kept, the malformed
    // sessionId is dropped.
    expect(JSON.parse(actRows[0]?.params ?? "{}")).toEqual({
      action: "click",
      isBatched: false,
      batchLen: 1,
    });
    const snapshotRows = opsLogRows(stack, "browser.snapshot");
    expect(snapshotRows).toHaveLength(1);
    expect(snapshotRows[0]?.status).toBe("err");
    expect(snapshotRows[0]?.error_code).toBe("bad_request");
    expect(JSON.parse(snapshotRows[0]?.params ?? "{}")).toEqual({
      snapshot: { attached: false, modeEffective: "full", delivery: "standalone" },
    });
    // The malformed id never appears in any audit row.
    expect(JSON.stringify(actRows)).not.toContain(maliciousId);
    expect(JSON.stringify(snapshotRows)).not.toContain(maliciousId);
    expect(JSON.stringify(actRows)).not.toContain("secret-value");
    expect(JSON.stringify(snapshotRows)).not.toContain("secret-value");
  });

  test("a rejected oversized batch caps the recorded action names at the protocol limit", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    // 100 items: over the protocol batch limit (rejected Hub-side) but well
    // within the ops frame budget, so the op settles through the normal path.
    const oversized = Array.from({ length: 100 }, () => ({ action: "click", ref: "e1" }));
    const res = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      actions: oversized,
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("bad_request");

    const rows = opsLogRows(stack, "browser.act");
    expect(rows).toHaveLength(1);
    expect(rows[0]?.status).toBe("err");
    expect(rows[0]?.error_code).toBe("bad_request");
    const params = JSON.parse(rows[0]?.params ?? "{}") as Record<string, unknown>;
    // actionCount keeps the raw item count; the name list is capped at the
    // protocol batch limit so a huge rejected array cannot bloat ops_log.
    expect(params.actionCount).toBe(100);
    expect(params.actions).toEqual(Array.from({ length: MAX_BATCH_ACTIONS }, () => "click"));
    expect(params.sessionId).toBe(opened.sessionId);
    // 0.9.13: the batch telemetry caps batchLen at the same protocol limit.
    expect(params.isBatched).toBe(true);
    expect(params.batchLen).toBe(MAX_BATCH_ACTIONS);
  });

  test("browser.act records valid option flags and omits invalid ones", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const ok = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
      includeSnapshot: true,
      snapshotMode: "compact",
      includeScreenshot: true,
    });
    expect(ok.type).toBe(MESSAGE_TYPE.RESULT);
    // Invalid flag values are rejected Hub-side and omitted from the row.
    const bad = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
      includeSnapshot: "yes",
      snapshotMode: "huge",
      includeScreenshot: 1,
    });
    expect(bad.type).toBe(MESSAGE_TYPE.ERROR);
    expect(bad.code).toBe("bad_request");

    const rows = opsLogRows(stack, "browser.act");
    expect(rows).toHaveLength(2);
    expect(rows[0]?.status).toBe("ok");
    // 0.9.13: the requested captures are recorded as metadata-only result
    // telemetry (the fake navigator returned no capture fields, so both
    // read attached=false with no omission reason).
    expect(JSON.parse(rows[0]?.params ?? "{}")).toEqual({
      sessionId: opened.sessionId,
      action: "click",
      includeSnapshot: true,
      snapshotMode: "compact",
      includeScreenshot: true,
      isBatched: false,
      batchLen: 1,
      snapshot: { attached: false, modeEffective: "compact", delivery: "inline" },
      screenshot: { screenshotAttached: false, delivery: "inline" },
    });
    expect(rows[1]?.status).toBe("err");
    expect(rows[1]?.error_code).toBe("bad_request");
    expect(JSON.parse(rows[1]?.params ?? "{}")).toEqual({
      sessionId: opened.sessionId,
      action: "click",
      isBatched: false,
      batchLen: 1,
    });
  });
});

describe("browser.screenshot", () => {
  test("returns the image within the ops frame budget", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.screenshot", { sessionId: opened.sessionId });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.mimeType).toBe("image/jpeg");
    expect(typeof res.result.imageBase64).toBe("string");
  });

  test("a client advertising browser_direct_media_v1 gets a descriptor, not base64", async () => {
    const stack = await setupBrowserStack(
      {},
      {
        helloCapabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY],
      },
    );
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.screenshot", { sessionId: opened.sessionId });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    // Descriptor only — no base64 in the op result.
    expect(res.result.imageBase64).toBeUndefined();
    const artifact = res.result.artifact as Record<string, unknown>;
    expect(artifact.artifactId).toMatch(/^[0-9a-f]{32}$/);
    expect(artifact.mimeType).toBe("image/jpeg");
    expect(typeof artifact.byteLength).toBe("number");
    expect(artifact.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(typeof artifact.expiresAt).toBe("number");
    // The Hub called the artifact route on the navigator.
    const paths = stack.navigator.requests.map((r) => r.path);
    expect(paths).toContain(`/sessions/${opened.sessionId}/screenshot-artifact`);
    expect(paths).not.toContain(`/sessions/${opened.sessionId}/screenshot`);
    // The audit row carries the descriptor metadata (never bytes/base64).
    const rows = opsLogRows(stack, "browser.screenshot");
    expect(rows).toHaveLength(1);
    const rowParams = JSON.parse(rows[0]?.params ?? "{}") as Record<string, unknown>;
    expect(rowParams.sessionId).toBe(opened.sessionId);
    const rowArtifact = rowParams.artifact as Record<string, unknown>;
    expect(rowArtifact.artifactId).toBe(artifact.artifactId);
    expect(rowArtifact.byteLength).toBe(artifact.byteLength);
    expect(rowParams.imageBase64).toBeUndefined();
  });

  test("a client without the capability keeps the inline base64 fallback", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.screenshot", { sessionId: opened.sessionId });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(typeof res.result.imageBase64).toBe("string");
    expect(res.result.mimeType).toBe("image/jpeg");
    expect(res.result.artifact).toBeUndefined();
    // The Hub used the legacy inline route on the navigator.
    const paths = stack.navigator.requests.map((r) => r.path);
    expect(paths).toContain(`/sessions/${opened.sessionId}/screenshot`);
    expect(paths).not.toContain(`/sessions/${opened.sessionId}/screenshot-artifact`);
  });

  test("screenshot_blocked_sensitive maps through on the descriptor path too", async () => {
    const stack = await setupBrowserStack(
      {},
      {
        helloCapabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY],
      },
    );
    const opened = await openSession(stack);
    stack.navigator.failScreenshotCode = "screenshot_blocked_sensitive";
    try {
      const res = await callOp(stack.conn, "browser.screenshot", { sessionId: opened.sessionId });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("screenshot_blocked_sensitive");
      expect(JSON.stringify(res)).not.toContain(SECRET_PASSWORD);
    } finally {
      stack.navigator.failScreenshotCode = null;
    }
  });

  test("artifact_too_large on the descriptor path maps to the structured op error", async () => {
    const stack = await setupBrowserStack(
      {},
      {
        helloCapabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY],
      },
    );
    const opened = await openSession(stack);
    stack.navigator.failScreenshotCode = "artifact_too_large";
    try {
      const res = await callOp(stack.conn, "browser.screenshot", { sessionId: opened.sessionId });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("artifact_too_large");
      expect(JSON.stringify(res)).not.toContain(SECRET_PASSWORD);
    } finally {
      stack.navigator.failScreenshotCode = null;
    }
  });

  test("a quota overflow on the descriptor path maps to the structured artifact_quota_exceeded error", async () => {
    const stack = await setupBrowserStack(
      {},
      {
        helloCapabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY],
      },
    );
    const opened = await openSession(stack);
    stack.navigator.failScreenshotCode = "artifact_quota_exceeded";
    try {
      const res = await callOp(stack.conn, "browser.screenshot", { sessionId: opened.sessionId });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      // Navigator file download support: artifact_quota_exceeded is a
      // client-visible structured code (the session artifact quota is
      // shared with downloads), not a masked navigator_error.
      expect(res.code).toBe("artifact_quota_exceeded");
      expect(JSON.stringify(res)).not.toContain(SECRET_PASSWORD);
    } finally {
      stack.navigator.failScreenshotCode = null;
    }
  });

  test("a malformed artifact descriptor maps to navigator_error (fail closed)", async () => {
    const stack = await setupBrowserStack(
      {},
      {
        helloCapabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY],
      },
    );
    const opened = await openSession(stack);
    stack.navigator.malformedArtifact = true;
    try {
      const res = await callOp(stack.conn, "browser.screenshot", { sessionId: opened.sessionId });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      // The navigator-client DTO rejects the descriptor (malformed_response)
      // and the op surfaces the generic structured failure, never bytes.
      expect(res.code).toBe("navigator_error");
      expect(JSON.stringify(res)).not.toContain("not-a-valid-id");
      expect(JSON.stringify(res)).not.toContain(SECRET_PASSWORD);
    } finally {
      stack.navigator.malformedArtifact = false;
    }
  });

  test("a navigator screenshot_blocked_sensitive answer maps to the structured op error", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.failScreenshotCode = "screenshot_blocked_sensitive";
    try {
      const res = await callOp(stack.conn, "browser.screenshot", { sessionId: opened.sessionId });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("screenshot_blocked_sensitive");
      // No secret material in the error frame.
      expect(JSON.stringify(res)).not.toContain(SECRET_PASSWORD);
      // The session survives the refusal (the op failed, the session did not).
      const after = await callOp(stack.conn, "browser.snapshot", { sessionId: opened.sessionId });
      expect(after.type).toBe(MESSAGE_TYPE.RESULT);
      // The ops audit log recorded the refused screenshot with the code.
      const rows = opsLogRows(stack, "browser.screenshot");
      expect(rows.some((r) => r.error_code === "screenshot_blocked_sensitive")).toBe(true);
    } finally {
      stack.navigator.failScreenshotCode = null;
    }
  });

  test("a navigator screenshot_unmaskable answer maps to the structured op error (inline path)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.failScreenshotCode = "screenshot_unmaskable";
    try {
      const res = await callOp(stack.conn, "browser.screenshot", { sessionId: opened.sessionId });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("screenshot_unmaskable");
      // No secret material, no navigator-internal message in the error frame.
      expect(JSON.stringify(res)).not.toContain(SECRET_PASSWORD);
      expect(JSON.stringify(res)).not.toContain("internal error");
      // The session survives the refusal (the op failed, the session did not).
      const after = await callOp(stack.conn, "browser.snapshot", { sessionId: opened.sessionId });
      expect(after.type).toBe(MESSAGE_TYPE.RESULT);
    } finally {
      stack.navigator.failScreenshotCode = null;
    }
  });

  test("screenshot_unmaskable maps through on the descriptor path too", async () => {
    const stack = await setupBrowserStack(
      {},
      {
        helloCapabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY],
      },
    );
    const opened = await openSession(stack);
    stack.navigator.failScreenshotCode = "screenshot_unmaskable";
    try {
      const res = await callOp(stack.conn, "browser.screenshot", { sessionId: opened.sessionId });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("screenshot_unmaskable");
      expect(JSON.stringify(res)).not.toContain(SECRET_PASSWORD);
    } finally {
      stack.navigator.failScreenshotCode = null;
    }
  });
});

// ---------------------------------------------------------------------------
// Navigator file download support
// ---------------------------------------------------------------------------

/** A well-formed download descriptor the fake navigator answers with. */
function makeDownloadDescriptor(
  overrides: Partial<DownloadArtifactDescriptor> = {},
): DownloadArtifactDescriptor {
  return {
    artifactId: "c".repeat(32),
    filename: "report.pdf",
    mimeType: "application/octet-stream",
    byteLength: 1024,
    sha256: "d".repeat(64),
    expiresAt: Date.now() + 300_000,
    ...overrides,
  };
}

describe("browser.downloads", () => {
  test("a direct-media client gets the session's download descriptors", async () => {
    const stack = await setupBrowserStack(
      {},
      { helloCapabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY] },
    );
    const opened = await openSession(stack);
    const first = makeDownloadDescriptor({ artifactId: "e".repeat(32), filename: "a.zip" });
    const second = makeDownloadDescriptor({ artifactId: "f".repeat(32), filename: "b.zip" });
    stack.navigator.downloadsList = [first, second];
    try {
      const res = await callOp(stack.conn, "browser.downloads", { sessionId: opened.sessionId });
      expect(res.type).toBe(MESSAGE_TYPE.RESULT);
      const downloads = res.result.downloads as Array<Record<string, unknown>>;
      expect(downloads).toHaveLength(2);
      // Chronological order, oldest first — passed through as answered.
      expect(downloads[0]?.artifactId).toBe(first.artifactId);
      expect(downloads[0]?.filename).toBe("a.zip");
      expect(downloads[0]?.mimeType).toBe("application/octet-stream");
      expect(downloads[1]?.artifactId).toBe(second.artifactId);
      // The Hub called the downloads route on the navigator.
      const paths = stack.navigator.requests.map((r) => r.path);
      expect(paths).toContain(`/sessions/${opened.sessionId}/downloads`);
    } finally {
      stack.navigator.downloadsList = [];
    }
  });

  test("a client without the direct-media capability gets download_unsupported", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.downloadsList = [makeDownloadDescriptor()];
    try {
      const res = await callOp(stack.conn, "browser.downloads", { sessionId: opened.sessionId });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("download_unsupported");
      // The gate fails before the navigator call — the Hub never asked.
      const paths = stack.navigator.requests.map((r) => r.path);
      expect(paths).not.toContain(`/sessions/${opened.sessionId}/downloads`);
    } finally {
      stack.navigator.downloadsList = [];
    }
  });

  test("a navigator download_failed answer maps to the structured op error", async () => {
    const stack = await setupBrowserStack(
      {},
      { helloCapabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY] },
    );
    const opened = await openSession(stack);
    stack.navigator.failDownloadsCode = "download_failed";
    try {
      const res = await callOp(stack.conn, "browser.downloads", { sessionId: opened.sessionId });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("download_failed");
      expect(JSON.stringify(res)).not.toContain(SECRET_PASSWORD);
    } finally {
      stack.navigator.failDownloadsCode = null;
    }
  });

  test("a malformed download descriptor fails closed (navigator_error)", async () => {
    const stack = await setupBrowserStack(
      {},
      { helloCapabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY] },
    );
    const opened = await openSession(stack);
    stack.navigator.downloadsList = [makeDownloadDescriptor({ artifactId: "not-a-valid-id" })];
    try {
      const res = await callOp(stack.conn, "browser.downloads", { sessionId: opened.sessionId });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      // The navigator-client DTO rejects the descriptor (malformed_response)
      // and the op surfaces the generic structured failure.
      expect(res.code).toBe("navigator_error");
      expect(JSON.stringify(res)).not.toContain("not-a-valid-id");
    } finally {
      stack.navigator.downloadsList = [];
    }
  });
});

describe("navigate/act download descriptor gating", () => {
  test("navigate passes the download descriptor through for a direct-media client", async () => {
    const stack = await setupBrowserStack(
      {},
      { helloCapabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY] },
    );
    const opened = await openSession(stack);
    const descriptor = makeDownloadDescriptor();
    stack.navigator.navigateAnswer = {
      ok: true,
      url: "https://example.com/report.pdf",
      title: "Fake Title",
      challenge: { detected: false, kind: null },
      download: descriptor,
    };
    try {
      const res = await callOp(stack.conn, "browser.navigate", {
        sessionId: opened.sessionId,
        url: "https://example.com/report.pdf",
      });
      expect(res.type).toBe(MESSAGE_TYPE.RESULT);
      const download = res.result.download as Record<string, unknown>;
      expect(download.artifactId).toBe(descriptor.artifactId);
      expect(download.filename).toBe("report.pdf");
      expect(download.mimeType).toBe("application/octet-stream");
      expect(download.sha256).toBe(descriptor.sha256);
    } finally {
      stack.navigator.navigateAnswer = null;
    }
  });

  test("navigate answers download_unsupported when a download rides the answer but the client lacks direct media", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.navigateAnswer = {
      ok: true,
      url: "https://example.com/report.pdf",
      title: "Fake Title",
      challenge: { detected: false, kind: null },
      download: makeDownloadDescriptor(),
    };
    try {
      const res = await callOp(stack.conn, "browser.navigate", {
        sessionId: opened.sessionId,
        url: "https://example.com/report.pdf",
      });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("download_unsupported");
    } finally {
      stack.navigator.navigateAnswer = null;
    }
  });

  test("act passes the download descriptor through for a direct-media client", async () => {
    const stack = await setupBrowserStack(
      {},
      { helloCapabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY] },
    );
    const opened = await openSession(stack);
    const descriptor = makeDownloadDescriptor();
    stack.navigator.actResult = { download: descriptor };
    try {
      const res = await callOp(stack.conn, "browser.act", {
        sessionId: opened.sessionId,
        action: "click",
        ref: "e1",
      });
      expect(res.type).toBe(MESSAGE_TYPE.RESULT);
      const download = res.result.download as Record<string, unknown>;
      expect(download.artifactId).toBe(descriptor.artifactId);
      expect(download.filename).toBe("report.pdf");
    } finally {
      stack.navigator.actResult = null;
    }
  });

  test("act answers download_unsupported when a download rides the answer but the client lacks direct media", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.actResult = { download: makeDownloadDescriptor() };
    try {
      const res = await callOp(stack.conn, "browser.act", {
        sessionId: opened.sessionId,
        action: "click",
        ref: "e1",
      });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("download_unsupported");
    } finally {
      stack.navigator.actResult = null;
    }
  });
});

// ---------------------------------------------------------------------------
// In-flight open teardown, open-timeout rollback, error-code mapping
// ---------------------------------------------------------------------------

async function waitForCondition(
  fn: () => boolean,
  timeoutMs: number,
  label: string,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (fn()) return;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
    await new Promise((r) => setTimeout(r, 25));
  }
}

describe("in-flight open lifecycle", () => {
  test("ending the Hub session mid-open cancels the open and closes the navigator session", async () => {
    const stack = await setupBrowserStack();
    // Hold the fake navigator's open response: the open stays in flight.
    let release!: () => void;
    stack.navigator.openGate = new Promise<void>((r) => {
      release = r;
    });
    try {
      const opId = opIdCounter++;
      sendOp(stack.conn, opId, "browser.open", {});
      await waitForCondition(() => stack.navigator.openBodies.length === 1, 5000, "open request");
      const sessionId = (stack.navigator.openBodies[0] as Record<string, unknown>)
        .sessionId as string;

      // End the Hub tunnel session while browser.open is still in flight.
      // The audit onTeardown must run teardownHubSession even though
      // listSessions() is empty (the open has not registered yet).
      stack.conn.close();
      await stack.conn.closed.catch(() => {});
      release();

      // The cancelled open best-effort closes the navigator session, so no
      // orphan browser context outlives the Hub session.
      await waitForCondition(
        () => stack.navigator.closeCalls.includes(sessionId),
        5000,
        "navigator close of the cancelled open",
      );
      expect(stack.ctx.instance.browserService?.listSessions() ?? []).toHaveLength(0);
    } finally {
      stack.navigator.openGate = null;
      release();
    }
  });

  test("a Hub-side open timeout best-effort closes the navigator session (no orphan)", async () => {
    // Hub open wait (300ms) shorter than the held navigator open: the Hub
    // times out, and the rollback must close the navigator session even
    // though the navigator may still complete the launch later.
    const stack = await setupBrowserStack({ browserOpenReadyTimeoutMs: 300 });
    let release!: () => void;
    stack.navigator.openGate = new Promise<void>((r) => {
      release = r;
    });
    try {
      const res = await callOp(stack.conn, "browser.open", {});
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      await waitForCondition(() => stack.navigator.openBodies.length === 1, 5000, "open request");
      const sessionId = (stack.navigator.openBodies[0] as Record<string, unknown>)
        .sessionId as string;
      await waitForCondition(
        () => stack.navigator.closeCalls.includes(sessionId),
        5000,
        "best-effort close after open timeout",
      );
      expect(stack.ctx.instance.browserService?.listSessions() ?? []).toHaveLength(0);
    } finally {
      stack.navigator.openGate = null;
      release();
    }
  });
});

describe("navigator error-code mapping", () => {
  test("a navigator not_allowed answer maps to the structured not_allowed op error", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.failNavigateCode = "not_allowed";
    try {
      const res = await callOp(stack.conn, "browser.navigate", {
        sessionId: opened.sessionId,
        url: "https://login.test/",
      });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("not_allowed");
    } finally {
      stack.navigator.failNavigateCode = null;
    }
  });

  test("a navigator snapshot_too_large answer keeps its structured code through the Hub", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.failSnapshotCode = "snapshot_too_large";
    try {
      const res = await callOp(stack.conn, "browser.snapshot", { sessionId: opened.sessionId });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("snapshot_too_large");
      expect(JSON.stringify(res)).not.toContain(SECRET_PASSWORD);
    } finally {
      stack.navigator.failSnapshotCode = null;
    }
  });

  test("a navigator click_at_out_of_viewport answer keeps its structured code through the Hub", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.failActCode = "click_at_out_of_viewport";
    try {
      const res = await callOp(stack.conn, "browser.act", {
        sessionId: opened.sessionId,
        action: "click_at",
        x: 100000,
        y: 100000,
      });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("click_at_out_of_viewport");
      expect(JSON.stringify(res)).not.toContain(SECRET_PASSWORD);
    } finally {
      stack.navigator.failActCode = null;
    }
  });

  test("round-3: a navigator snapshot_blocked_sensitive answer keeps its structured code through the Hub", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.failSnapshotCode = "snapshot_blocked_sensitive";
    try {
      const res = await callOp(stack.conn, "browser.snapshot", { sessionId: opened.sessionId });
      expect(res.type).toBe(MESSAGE_TYPE.ERROR);
      expect(res.code).toBe("snapshot_blocked_sensitive");
      expect(JSON.stringify(res)).not.toContain(SECRET_PASSWORD);
    } finally {
      stack.navigator.failSnapshotCode = null;
    }
  });

  test("round-3: navigator act_native_shortcut / act_native_control answers keep their structured codes through the Hub", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    try {
      stack.navigator.failActCode = "act_native_shortcut";
      const shortcut = await callOp(stack.conn, "browser.act", {
        sessionId: opened.sessionId,
        action: "press",
        ref: "e1",
        key: "Control+t",
      });
      expect(shortcut.type).toBe(MESSAGE_TYPE.ERROR);
      expect(shortcut.code).toBe("act_native_shortcut");
      expect(JSON.stringify(shortcut)).not.toContain(SECRET_PASSWORD);

      stack.navigator.failActCode = "act_native_control";
      const control = await callOp(stack.conn, "browser.act", {
        sessionId: opened.sessionId,
        action: "click",
        ref: "e1",
      });
      expect(control.type).toBe(MESSAGE_TYPE.ERROR);
      expect(control.code).toBe("act_native_control");
      expect(JSON.stringify(control)).not.toContain(SECRET_PASSWORD);
    } finally {
      stack.navigator.failActCode = null;
    }
  });

  test("0.9.19: navigator drag_* answers keep their structured codes through the Hub", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    try {
      for (const code of ["drag_out_of_viewport", "drag_timeout", "drag_failed"]) {
        stack.navigator.failActCode = code;
        const res = await callOp(stack.conn, "browser.act", {
          sessionId: opened.sessionId,
          action: "drag",
          from: { ref: "e1" },
          to: { ref: "e2" },
        });
        expect(res.type).toBe(MESSAGE_TYPE.ERROR);
        expect(res.code).toBe(code);
        expect(JSON.stringify(res)).not.toContain(SECRET_PASSWORD);
      }
    } finally {
      stack.navigator.failActCode = null;
    }
  });

  test("0.9.19: navigator reload_timeout / reload_failed answers keep their structured codes through the Hub", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    try {
      stack.navigator.failReloadCode = "reload_timeout";
      const timeout = await callOp(stack.conn, "browser.reload", {
        sessionId: opened.sessionId,
      });
      expect(timeout.type).toBe(MESSAGE_TYPE.ERROR);
      expect(timeout.code).toBe("reload_timeout");
      expect(JSON.stringify(timeout)).not.toContain(SECRET_PASSWORD);

      stack.navigator.failReloadCode = "reload_failed";
      const failed = await callOp(stack.conn, "browser.reload", {
        sessionId: opened.sessionId,
      });
      expect(failed.type).toBe(MESSAGE_TYPE.ERROR);
      expect(failed.code).toBe("reload_failed");
      expect(JSON.stringify(failed)).not.toContain(SECRET_PASSWORD);
    } finally {
      stack.navigator.failReloadCode = null;
    }
  });

  test("asBrowserServiceError maps structured codes and defaults to navigator_error", () => {
    const notAllowed = asBrowserServiceError(
      new NavigatorError("navigation blocked by egress policy", 500, "not_allowed"),
    );
    expect(notAllowed.code).toBe("not_allowed");
    const unknown = asBrowserServiceError(new NavigatorError("boom", 500, "some_code"));
    expect(unknown.code).toBe("navigator_error");
    const unknownSession = asBrowserServiceError(
      new NavigatorError("unknown session", 404, "unknown_session"),
    );
    expect(unknownSession.code).toBe("session_not_found");
    // Agent-actionable structured codes pass through with Hub-controlled text.
    const structuredCodes: BrowserServiceErrorCode[] = [
      "snapshot_too_large",
      "snapshot_timeout",
      "snapshot_unredactable",
      "snapshot_blocked_sensitive",
      "snapshot_not_settled",
      "snapshot_capture_failed",
      "screenshot_timeout",
      "click_at_out_of_viewport",
      "act_timeout",
      "act_fill_disabled",
      "act_fill_not_fillable",
      "act_dialog_auto_dismissed",
      "act_native_shortcut",
      "act_native_control",
      "act_target_unresolvable",
      // 0.9.19 drag / browser.reload structured codes.
      "drag_out_of_viewport",
      "drag_timeout",
      "drag_failed",
      "reload_timeout",
      "reload_failed",
      "fill_cross_origin_target",
      "fill_target_unresolvable",
      // Navigator file download support: structured download failure codes.
      "download_too_large",
      "download_timeout",
      "download_failed",
      "artifact_quota_exceeded",
    ];
    for (const code of structuredCodes) {
      const mapped = asBrowserServiceError(new NavigatorError("raw navigator text", 500, code));
      expect(mapped.code).toBe(code);
      // The navigator's raw message is never echoed to the agent.
      expect(mapped.message).not.toContain("raw navigator text");
    }
    // Capacity/internal codes stay on the generic navigator_error contract.
    for (const code of ["grant_expired", "ingress_not_configured"]) {
      expect(asBrowserServiceError(new NavigatorError("boom", 500, code)).code).toBe(
        "navigator_error",
      );
    }
  });
});

// ---------------------------------------------------------------------------
// Forced termination on browser-relevant policy/credential changes
// ---------------------------------------------------------------------------

/** browser.open on an arbitrary connection; returns just the sessionId. */
async function openSessionRaw(conn: TcpConnection): Promise<string> {
  const res = await callOp(conn, "browser.open", {});
  expect(res.type).toBe(MESSAGE_TYPE.RESULT);
  return res.result.sessionId as string;
}

/** Reads the id of a secret row straight from the test DB. */
function secretId(stack: BrowserStack, key: string): string {
  const row = stack.ctx.instance.db.query("SELECT id FROM secrets WHERE key = ?").get(key) as {
    id: string;
  };
  return row.id;
}

describe("forced termination on policy/credential changes", () => {
  test("a secret policy update via REST force-terminates all browser sessions (global scope)", async () => {
    const stack = await setupBrowserStack();
    await createLoginSecret(stack, "poc-login");
    const opened = await openSession(stack);

    const response = await stack.ctx.api(`/api/secrets/${secretId(stack, "poc-login")}`, {
      method: "PATCH",
      body: JSON.stringify({ allowedDomains: ["login.test"] }),
    });
    expect(response.status).toBe(200);

    // The route awaited the termination inside the request path and the
    // tunnel is still up — only the policy hook can have closed the session.
    expect(stack.navigator.closeCalls).toContain(opened.sessionId);
    expect(stack.ctx.instance.browserService?.listSessions() ?? []).toHaveLength(0);
    const after = await callOp(stack.conn, "browser.snapshot", { sessionId: opened.sessionId });
    expect(after.type).toBe(MESSAGE_TYPE.ERROR);
    expect(after.code).toBe("session_not_found");
  });

  test("a global policy change cancels an in-flight open (no orphan session)", async () => {
    const stack = await setupBrowserStack();
    await createLoginSecret(stack, "poc-login");
    let release!: () => void;
    stack.navigator.openGate = new Promise<void>((r) => {
      release = r;
    });
    try {
      const opId = opIdCounter++;
      sendOp(stack.conn, opId, "browser.open", {});
      await waitForCondition(() => stack.navigator.openBodies.length === 1, 5000, "open request");
      const sessionId = (stack.navigator.openBodies[0] as Record<string, unknown>)
        .sessionId as string;

      // Global policy change while the open is in flight; the tunnel stays up.
      const response = await stack.ctx.api(`/api/secrets/${secretId(stack, "poc-login")}`, {
        method: "PATCH",
        body: JSON.stringify({ allowedDomains: ["login.test"] }),
      });
      expect(response.status).toBe(200);
      release();

      // The cancelled open answers session_terminated and best-effort closes
      // the navigator session, so no orphan browser context outlives it.
      const frame = (await opResponse(stack.conn, opId, 8000)) as Record<string, unknown>;
      expect(frame.type).toBe(MESSAGE_TYPE.ERROR);
      expect(frame.code).toBe("session_terminated");
      await waitForCondition(
        () => stack.navigator.closeCalls.includes(sessionId),
        5000,
        "navigator close of the cancelled open",
      );
      expect(stack.ctx.instance.browserService?.listSessions() ?? []).toHaveLength(0);
    } finally {
      stack.navigator.openGate = null;
      release();
    }
  });

  test("termination is scoped per exclave; a global change closes the rest", async () => {
    const stack = await setupBrowserStack();
    const openedA = await openSession(stack);
    const built2 = await stack.ctx.buildMockExclave();
    const { connection: conn2 } = await openExclave(stack.ctx, built2.credentials);
    try {
      const sessionB = await openSessionRaw(conn2);
      const service = stack.ctx.instance.browserService;
      if (!service) throw new Error("browser service missing");

      // Exclave-scoped termination for B closes only B's session.
      const closed = await service.terminateForPolicyChange(
        { exclaveId: built2.credentials.exclaveId },
        "test scope",
      );
      expect(closed).toBe(1);
      expect(stack.navigator.closeCalls).toContain(sessionB);
      expect(stack.navigator.closeCalls).not.toContain(openedA.sessionId);
      expect(service.listSessions().map((s) => s.sessionId)).toEqual([openedA.sessionId]);

      // A's session still works.
      const snap = await callOp(stack.conn, "browser.snapshot", { sessionId: openedA.sessionId });
      expect(snap.type).toBe(MESSAGE_TYPE.RESULT);

      // Global scope closes the remaining session.
      const closedAll = await service.terminateForPolicyChange({}, "test global");
      expect(closedAll).toBe(1);
      expect(service.listSessions()).toHaveLength(0);
    } finally {
      conn2.close();
      await conn2.closed.catch(() => {});
    }
  });

  test("revoking an exclave via REST force-terminates its browser sessions", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);

    const response = await stack.ctx.api(`/api/exclaves/${stack.creds.exclaveId}/revoke`, {
      method: "POST",
    });
    expect(response.status).toBe(200);
    expect(stack.navigator.closeCalls).toContain(opened.sessionId);
    expect(stack.ctx.instance.browserService?.listSessions() ?? []).toHaveLength(0);
  });

  test("revoking a DIFFERENT exclave leaves this exclave's session running", async () => {
    const stack = await setupBrowserStack();
    const openedA = await openSession(stack);
    const built2 = await stack.ctx.buildMockExclave();
    const { connection: conn2 } = await openExclave(stack.ctx, built2.credentials);
    try {
      await openSessionRaw(conn2);
      const response = await stack.ctx.api(`/api/exclaves/${built2.credentials.exclaveId}/revoke`, {
        method: "POST",
      });
      expect(response.status).toBe(200);
      // The revoke is exclave-scoped: A's session survives and still works.
      expect(stack.navigator.closeCalls).not.toContain(openedA.sessionId);
      const snap = await callOp(stack.conn, "browser.snapshot", { sessionId: openedA.sessionId });
      expect(snap.type).toBe(MESSAGE_TYPE.RESULT);
    } finally {
      conn2.close();
      await conn2.closed.catch(() => {});
    }
  });

  test("termination is fail-closed when the navigator close fails", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.failClose = true;
    const service = stack.ctx.instance.browserService;
    if (!service) throw new Error("browser service missing");

    // Must not throw; the local registry entry is always torn down even
    // though the navigator close failed (no closeCall recorded).
    const closed = await service.terminateForPolicyChange({}, "test navigator down");
    expect(closed).toBe(1);
    expect(service.listSessions()).toHaveLength(0);
    expect(stack.navigator.closeCalls).not.toContain(opened.sessionId);
  });
});

describe("challenge state and post-action feedback pass-through", () => {
  test("navigate and snapshot pass the navigator's challenge state through", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.challengeState = { detected: true, kind: "cloudflare" };

    const nav = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    expect(nav.type).toBe(MESSAGE_TYPE.RESULT);
    expect(nav.result.challenge).toEqual({ detected: true, kind: "cloudflare" });

    const snap = await callOp(stack.conn, "browser.snapshot", { sessionId: opened.sessionId });
    expect(snap.type).toBe(MESSAGE_TYPE.RESULT);
    expect(snap.result.challenge).toEqual({ detected: true, kind: "cloudflare" });
  });

  test("a clean page answers the clean challenge state", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const nav = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    expect(nav.result.challenge).toEqual({ detected: false, kind: null });
  });

  test("act returns the post-action page state instead of a bare ok", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    stack.navigator.actResult = {
      url: "https://login.test/after",
      title: "After",
      urlChanged: true,
    };
    const res = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.ok).toBe(true);
    expect(res.result.url).toBe("https://login.test/after");
    expect(res.result.title).toBe("After");
    expect(res.result.urlChanged).toBe(true);
  });

  test("act accepts a frame-qualified ref (iframe challenge widget)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "f1e2",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    // The navigator received the frame-qualified ref verbatim.
    const actBody = stack.navigator.requests.find((r) => r.path.endsWith("/act"))?.body as {
      ref?: string;
    };
    expect(actBody.ref).toBe("f1e2");
    const bad = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "f1xe2",
    });
    expect(bad.type).toBe(MESSAGE_TYPE.ERROR);
    expect(bad.code).toBe("bad_request");
  });

  test("fill_secret passes the challenge status through (not a blind empty fill)", async () => {
    const stack = await setupBrowserStack();
    await createLoginSecret(stack, "poc-login");
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    stack.navigator.fillFilled = [];
    stack.navigator.fillOutcome = {
      status: "challenge",
      challenge: { detected: true, kind: "cloudflare" },
    };
    const res = await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "poc-login",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.filled).toEqual([]);
    expect(res.result.status).toBe("challenge");
    expect(res.result.challenge).toEqual({ detected: true, kind: "cloudflare" });
  });

  test("fill_secret with no form answers status no_form", async () => {
    const stack = await setupBrowserStack();
    await createLoginSecret(stack, "poc-login");
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    stack.navigator.fillFilled = [];
    const res = await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "poc-login",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.status).toBe("no_form");
    expect(res.result.challenge).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// 0.9.3 inline visual feedback (Hub contour): autoScreenshot/includeScreenshot
// forwarding, response pass-through, the act URL-change policy re-check and
// metadata-only audit rows (never imageBase64).
// ---------------------------------------------------------------------------

describe("0.9.3 inline visual feedback (Hub contour)", () => {
  const fakeShot = () => ({
    imageBase64: Buffer.from("fake-jpeg").toString("base64"),
    mimeType: "image/jpeg",
    bytes: 9,
  });

  test("browser.open forwards an explicit autoScreenshot and omits the default", async () => {
    const stack = await setupBrowserStack();
    // Default config ("off"): the open body carries NO autoScreenshot key —
    // version-skew safe against an older navigator's STRICT open DTO.
    const opened = await openSession(stack);
    const defaultBody = stack.navigator.openBodies.at(-1) as Record<string, unknown>;
    expect(defaultBody.autoScreenshot).toBeUndefined();
    await callOp(stack.conn, "browser.close", { sessionId: opened.sessionId });
    // An explicit browser_open value rides the open body.
    const res = await callOp(stack.conn, "browser.open", { autoScreenshot: "on_change" });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    const explicitBody = stack.navigator.openBodies.at(-1) as Record<string, unknown>;
    expect(explicitBody.autoScreenshot).toBe("on_change");
    // Invalid values are refused Hub-side by the shared DTO.
    const bad = await callOp(stack.conn, "browser.open", { autoScreenshot: "always" });
    expect(bad.type).toBe(MESSAGE_TYPE.ERROR);
    expect(bad.code).toBe("bad_request");
  });

  test("the Hub config default applies when browser.open omits autoScreenshot", async () => {
    const stack = await setupBrowserStack({ browserAutoScreenshot: "on_change" });
    await openSession(stack);
    const body = stack.navigator.openBodies.at(-1) as Record<string, unknown>;
    expect(body.autoScreenshot).toBe("on_change");
  });

  test("browser.navigate forwards includeScreenshot and passes the inline screenshot through", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.navigateAnswer = {
      ok: true,
      url: "https://login.test/",
      title: "Fake Title",
      challenge: { detected: false, kind: null },
      screenshot: fakeShot(),
    };
    const res = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
      includeScreenshot: true,
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.screenshot).toMatchObject({ mimeType: "image/jpeg", bytes: 9 });
    const body = stack.navigator.navigateBodies.at(-1) as Record<string, unknown>;
    expect(body.includeScreenshot).toBe(true);
    // The audit row carries METADATA ONLY — never imageBase64.
    const rows = opsLogRows(stack, "browser.navigate");
    const rowParams = JSON.parse(rows.at(-1)?.params ?? "{}") as Record<string, unknown>;
    const shot = rowParams.screenshot as Record<string, unknown>;
    expect(shot.screenshotAttached).toBe(true);
    expect(shot.screenshotBytes).toBe(9);
    expect(JSON.stringify(rowParams)).not.toContain(Buffer.from("fake-jpeg").toString("base64"));
    // A non-boolean includeScreenshot is refused Hub-side.
    const bad = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
      includeScreenshot: "yes",
    });
    expect(bad.type).toBe(MESSAGE_TYPE.ERROR);
    expect(bad.code).toBe("bad_request");
  });

  test("browser.navigate passes through screenshotOmitted and screenshotUnchanged", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.navigateAnswer = {
      ok: true,
      url: "https://login.test/",
      title: "Fake Title",
      challenge: { detected: false, kind: null },
      screenshotOmitted: "sensitive_page",
    };
    const omitted = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    expect(omitted.type).toBe(MESSAGE_TYPE.RESULT);
    expect(omitted.result.screenshotOmitted).toBe("sensitive_page");
    expect(omitted.result.screenshot).toBeUndefined();
    stack.navigator.navigateAnswer = {
      ok: true,
      url: "https://login.test/",
      title: "Fake Title",
      challenge: { detected: false, kind: null },
      screenshotUnchanged: true,
    };
    const unchanged = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    expect(unchanged.type).toBe(MESSAGE_TYPE.RESULT);
    expect(unchanged.result.screenshotUnchanged).toBe(true);
    expect(unchanged.result.screenshot).toBeUndefined();
  });

  test("browser.navigate passes an explicit screenshotUnchanged: false through the wire (CR19-01)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    // CR19-01 removed the === true normalization: an explicit false rides
    // the op result (runtime consumers check === true; the exclave client's
    // result DTO drops false via @OmitWhen, so the public result is
    // unchanged). Pinned so a future re-normalization is a deliberate edit.
    stack.navigator.navigateAnswer = {
      ok: true,
      url: "https://login.test/",
      title: "Fake Title",
      challenge: { detected: false, kind: null },
      screenshotUnchanged: false,
    };
    const res = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.screenshotUnchanged).toBe(false);
    expect(res.result.screenshot).toBeUndefined();
  });

  test("browser.act forwards includeScreenshot and records a click-initiated navigation host", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    // A click-initiated navigation to another HTTPS host: recorded like a
    // browser.navigate, screenshot passed through.
    stack.navigator.actResult = {
      urlChanged: true,
      url: "https://after.test/",
      screenshot: fakeShot(),
    };
    const res = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
      includeScreenshot: true,
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.screenshot).toMatchObject({ mimeType: "image/jpeg", bytes: 9 });
    const body = stack.navigator.actBodies.at(-1) as Record<string, unknown>;
    expect(body.includeScreenshot).toBe(true);
    const session = stack.ctx.instance.browserService
      ?.listSessions()
      .find((s) => s.sessionId === opened.sessionId);
    expect(session?.currentHost).toBe("after.test");
  });

  test("browser.act strips an attached screenshot when the post-action URL fails the host policy", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    stack.navigator.actResult = {
      urlChanged: true,
      url: "http://insecure.test/", // non-HTTPS final URL
      screenshot: fakeShot(),
    };
    const res = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
      includeScreenshot: true,
    });
    // The action itself succeeded — the op still answers ok (failing it
    // would invite a retry of an action that landed)...
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.ok).toBe(true);
    // ...but the pixels are stripped fail-closed and the cached host cleared.
    expect(res.result.screenshot).toBeUndefined();
    expect(res.result.screenshotOmitted).toBe("screenshot_failed");
    const session = stack.ctx.instance.browserService
      ?.listSessions()
      .find((s) => s.sessionId === opened.sessionId);
    expect(session?.currentHost).toBeNull();
  });

  test("browser.act re-checks the host policy even when urlChanged=false (review fix)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    // First act lands on a non-HTTPS URL: host cleared, screenshot stripped.
    stack.navigator.actResult = {
      urlChanged: true,
      url: "http://insecure.test/",
      screenshot: fakeShot(),
    };
    const first = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
      includeScreenshot: true,
    });
    expect(first.type).toBe(MESSAGE_TYPE.RESULT);
    expect(first.result.screenshot).toBeUndefined();
    expect(first.result.screenshotOmitted).toBe("screenshot_failed");
    // Second act on the SAME non-HTTPS page reports urlChanged=false — the
    // re-check must still strip the attached screenshot and keep the cached
    // host cleared fail-closed (an earlier act or a between-acts redirect
    // may have left the page there).
    stack.navigator.actResult = {
      urlChanged: false,
      url: "http://insecure.test/",
      screenshot: fakeShot(),
    };
    const second = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
      includeScreenshot: true,
    });
    expect(second.type).toBe(MESSAGE_TYPE.RESULT);
    expect(second.result.ok).toBe(true);
    expect(second.result.screenshot).toBeUndefined();
    expect(second.result.screenshotOmitted).toBe("screenshot_failed");
    const session = stack.ctx.instance.browserService
      ?.listSessions()
      .find((s) => s.sessionId === opened.sessionId);
    expect(session?.currentHost).toBeNull();
    // A no-change act on a well-formed HTTPS URL still passes the screenshot
    // through (the always-on re-check must not over-strip valid pages).
    stack.navigator.actResult = {
      urlChanged: false,
      url: "https://login.test/",
      screenshot: fakeShot(),
    };
    const third = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
      includeScreenshot: true,
    });
    expect(third.type).toBe(MESSAGE_TYPE.RESULT);
    expect(third.result.screenshot).toMatchObject({ mimeType: "image/jpeg", bytes: 9 });
    expect(third.result.screenshotOmitted).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// 0.9.13: safe browser result telemetry in the ops_log audit rows.
// ---------------------------------------------------------------------------

describe("0.9.13 browser result telemetry (ops_log audit rows)", () => {
  const fakeShot = () => ({
    imageBase64: Buffer.from("fake-jpeg").toString("base64"),
    mimeType: "image/jpeg",
    bytes: 9,
  });

  function lastParamsTruncated(stack: BrowserStack, method: string): number {
    const row = stack.ctx.instance.db
      .query("SELECT params_truncated FROM ops_log WHERE method = ? ORDER BY id DESC LIMIT 1")
      .get(method) as { params_truncated: number } | null;
    return row?.params_truncated ?? -1;
  }

  test("browser.navigate records inline snapshot telemetry and never the snapshot text", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const sentinelText = '- heading "S3cret-Sentinel"\n- textbox "user" [ref=e99]';
    stack.navigator.navigateAnswer = {
      ok: true,
      url: "https://login.test/",
      title: "Fake Title",
      challenge: { detected: false, kind: null },
      snapshot: sentinelText,
    };
    const res = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
      includeSnapshot: true,
      snapshotMode: "compact",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.snapshot).toBe(sentinelText);

    const rows = opsLogRows(stack, "browser.navigate");
    const params = JSON.parse(rows.at(-1)?.params ?? "{}") as Record<string, unknown>;
    expect(params.snapshot).toEqual({
      attached: true,
      bytes: Buffer.byteLength(sentinelText, "utf8"),
      modeEffective: "compact",
      delivery: "inline",
    });
    // Zero leakage: the snapshot text and its sentinels never reach the row.
    const serialized = JSON.stringify(params);
    expect(serialized).not.toContain("S3cret-Sentinel");
    expect(serialized).not.toContain("heading");
    expect(serialized).not.toContain("textbox");
    expect(serialized).not.toContain("e99");
    expect(lastParamsTruncated(stack, "browser.navigate")).toBe(0);
  });

  test("browser.navigate records the snapshot omission reason and the full default mode", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.navigateAnswer = {
      ok: true,
      url: "https://login.test/",
      title: "Fake Title",
      challenge: { detected: false, kind: null },
      snapshotOmitted: "snapshot_too_large",
    };
    const res = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
      includeSnapshot: true,
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.snapshotOmitted).toBe("snapshot_too_large");

    const rows = opsLogRows(stack, "browser.navigate");
    const params = JSON.parse(rows.at(-1)?.params ?? "{}") as Record<string, unknown>;
    expect(params.snapshot).toEqual({
      attached: false,
      omitted: "snapshot_too_large",
      modeEffective: "full",
      delivery: "inline",
    });
  });

  test("browser.navigate records inline screenshot telemetry with delivery, never base64", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.navigateAnswer = {
      ok: true,
      url: "https://login.test/",
      title: "Fake Title",
      challenge: { detected: false, kind: null },
      screenshot: fakeShot(),
    };
    const res = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
      includeSnapshot: true,
      includeScreenshot: true,
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);

    const rows = opsLogRows(stack, "browser.navigate");
    const params = JSON.parse(rows.at(-1)?.params ?? "{}") as Record<string, unknown>;
    // Both captures rode the result: the snapshot object (the fake answer
    // carries no snapshot fields, so attached=false) and the screenshot
    // object with the 0.9.3 key names plus the 0.9.13 delivery key.
    expect(params.snapshot).toEqual({
      attached: false,
      modeEffective: "full",
      delivery: "inline",
    });
    expect(params.screenshot).toEqual({
      screenshotAttached: true,
      screenshotBytes: 9,
      delivery: "inline",
    });
    expect(JSON.stringify(params)).not.toContain(fakeShot().imageBase64);
    expect(JSON.stringify(params)).not.toContain("imageBase64");
    expect(lastParamsTruncated(stack, "browser.navigate")).toBe(0);
  });

  test("browser.act records single vs batch telemetry with inline snapshot fields", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    const sentinelText = '- heading "S3cret-Sentinel"';
    stack.navigator.actResult = { snapshot: sentinelText };
    const single = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
      includeSnapshot: true,
    });
    expect(single.type).toBe(MESSAGE_TYPE.RESULT);
    const batch = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      actions: [
        { action: "click", ref: "e1" },
        { action: "press", ref: "e2", key: "Enter" },
      ],
      includeSnapshot: true,
      snapshotMode: "compact",
    });
    expect(batch.type).toBe(MESSAGE_TYPE.RESULT);

    const rows = opsLogRows(stack, "browser.act");
    expect(rows).toHaveLength(2);
    const singleParams = JSON.parse(rows[0]?.params ?? "{}") as Record<string, unknown>;
    expect(singleParams.isBatched).toBe(false);
    expect(singleParams.batchLen).toBe(1);
    expect(singleParams.snapshot).toEqual({
      attached: true,
      bytes: Buffer.byteLength(sentinelText, "utf8"),
      modeEffective: "full",
      delivery: "inline",
    });
    const batchParams = JSON.parse(rows[1]?.params ?? "{}") as Record<string, unknown>;
    expect(batchParams.isBatched).toBe(true);
    expect(batchParams.batchLen).toBe(2);
    expect(batchParams.snapshot).toEqual({
      attached: true,
      bytes: Buffer.byteLength(sentinelText, "utf8"),
      modeEffective: "compact",
      delivery: "inline",
    });
    // Zero leakage: snapshot text, refs and keys never reach the rows.
    const serialized = JSON.stringify(rows);
    expect(serialized).not.toContain("S3cret-Sentinel");
    expect(serialized).not.toContain("Enter");
    expect(lastParamsTruncated(stack, "browser.act")).toBe(0);
  });

  test("browser.act records inline screenshot telemetry for a batch, never base64", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    stack.navigator.actResult = { screenshot: fakeShot() };
    const res = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      actions: [
        { action: "click", ref: "e1" },
        { action: "click", ref: "e2" },
      ],
      includeScreenshot: true,
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.screenshot).toMatchObject({ mimeType: "image/jpeg", bytes: 9 });

    const rows = opsLogRows(stack, "browser.act");
    const params = JSON.parse(rows.at(-1)?.params ?? "{}") as Record<string, unknown>;
    expect(params.isBatched).toBe(true);
    expect(params.batchLen).toBe(2);
    expect(params.screenshot).toEqual({
      screenshotAttached: true,
      screenshotBytes: 9,
      delivery: "inline",
    });
    expect(JSON.stringify(params)).not.toContain(fakeShot().imageBase64);
    expect(lastParamsTruncated(stack, "browser.act")).toBe(0);
  });

  test("browser.act records the fail-closed screenshot strip as screenshot_failed", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    stack.navigator.actResult = {
      urlChanged: true,
      url: "http://insecure.test/",
      screenshot: fakeShot(),
    };
    const res = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
      includeScreenshot: true,
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.screenshot).toBeUndefined();
    expect(res.result.screenshotOmitted).toBe("screenshot_failed");

    const rows = opsLogRows(stack, "browser.act");
    const params = JSON.parse(rows.at(-1)?.params ?? "{}") as Record<string, unknown>;
    expect(params.screenshot).toEqual({
      screenshotAttached: false,
      screenshotOmitted: "screenshot_failed",
      delivery: "inline",
    });
    expect(JSON.stringify(params)).not.toContain(fakeShot().imageBase64);
  });

  test("browser.snapshot records standalone telemetry and never the snapshot text", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.snapshot", {
      sessionId: opened.sessionId,
      mode: "compact",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.snapshot).toBe(FAKE_SNAPSHOT_TEXT);

    const rows = opsLogRows(stack, "browser.snapshot");
    const params = JSON.parse(rows.at(-1)?.params ?? "{}") as Record<string, unknown>;
    expect(params.snapshot).toEqual({
      attached: true,
      bytes: FAKE_SNAPSHOT_BYTES,
      modeEffective: "compact",
      delivery: "standalone",
    });
    const serialized = JSON.stringify(params);
    expect(serialized).not.toContain("heading");
    expect(serialized).not.toContain("textbox");
    expect(lastParamsTruncated(stack, "browser.snapshot")).toBe(0);
  });

  test("browser.snapshot error rows keep a safe modeEffective", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.failSnapshotCode = "snapshot_too_large";
    const res = await callOp(stack.conn, "browser.snapshot", {
      sessionId: opened.sessionId,
      mode: "compact",
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("snapshot_too_large");

    const rows = opsLogRows(stack, "browser.snapshot");
    expect(rows.at(-1)?.status).toBe("err");
    expect(rows.at(-1)?.error_code).toBe("snapshot_too_large");
    const params = JSON.parse(rows.at(-1)?.params ?? "{}") as Record<string, unknown>;
    expect(params.snapshot).toEqual({
      attached: false,
      modeEffective: "compact",
      delivery: "standalone",
    });
  });
});

// ---------------------------------------------------------------------------
// 0.9.21: the audit row records the navigator-reported EFFECTIVE snapshot
// mode (diff emitted / compact fallback), not merely the requested one.
// ---------------------------------------------------------------------------

describe("0.9.21 effective snapshot mode telemetry (ops_log audit rows)", () => {
  const navigateAnswer = (extra: Record<string, unknown>) => ({
    ok: true,
    url: "https://login.test/",
    title: "Fake Title",
    challenge: { detected: false, kind: null },
    ...extra,
  });

  function lastParamsTruncated(stack: BrowserStack, method: string): number {
    const row = stack.ctx.instance.db
      .query("SELECT params_truncated FROM ops_log WHERE method = ? ORDER BY id DESC LIMIT 1")
      .get(method) as { params_truncated: number } | null;
    return row?.params_truncated ?? -1;
  }

  test("browser.navigate records modeEffective diff when the navigator emitted a diff", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const diffText = '- heading "Fake" (diff from baseline)';
    stack.navigator.navigateAnswer = navigateAnswer({
      snapshot: diffText,
      snapshotModeEffective: "diff",
    });
    const res = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
      includeSnapshot: true,
      snapshotMode: "diff",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.snapshot).toBe(diffText);
    // The effective mode is audit-only: the wire result to the exclave
    // stays unchanged (no snapshotModeEffective key).
    expect(res.result.snapshotModeEffective).toBeUndefined();

    const rows = opsLogRows(stack, "browser.navigate");
    const params = JSON.parse(rows.at(-1)?.params ?? "{}") as Record<string, unknown>;
    expect(params.snapshot).toEqual({
      attached: true,
      bytes: Buffer.byteLength(diffText, "utf8"),
      modeEffective: "diff",
      delivery: "inline",
    });
    expect(lastParamsTruncated(stack, "browser.navigate")).toBe(0);
  });

  test("browser.navigate records the compact fallback when a requested diff fell back", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    stack.navigator.navigateAnswer = navigateAnswer({
      snapshot: FAKE_SNAPSHOT_TEXT,
      snapshotModeEffective: "compact",
    });
    const res = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
      includeSnapshot: true,
      snapshotMode: "diff",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);

    const rows = opsLogRows(stack, "browser.navigate");
    const params = JSON.parse(rows.at(-1)?.params ?? "{}") as Record<string, unknown>;
    // The EFFECTIVE mode wins over the requested "diff".
    expect(params.snapshot).toEqual({
      attached: true,
      bytes: FAKE_SNAPSHOT_BYTES,
      modeEffective: "compact",
      delivery: "inline",
    });
  });

  test("browser.navigate records the requested mode when the answer carries no effective field (version skew)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    // An older navigator answer: no snapshotModeEffective key at all.
    stack.navigator.navigateAnswer = navigateAnswer({ snapshot: FAKE_SNAPSHOT_TEXT });
    const res = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
      includeSnapshot: true,
      snapshotMode: "diff",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);

    const rows = opsLogRows(stack, "browser.navigate");
    const params = JSON.parse(rows.at(-1)?.params ?? "{}") as Record<string, unknown>;
    expect(params.snapshot).toEqual({
      attached: true,
      bytes: FAKE_SNAPSHOT_BYTES,
      modeEffective: "diff",
      delivery: "inline",
    });
  });

  test("browser.reload records the effective mode from the navigator answer", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    stack.navigator.reloadAnswer = navigateAnswer({
      snapshot: FAKE_SNAPSHOT_TEXT,
      snapshotModeEffective: "compact",
    });
    const res = await callOp(stack.conn, "browser.reload", {
      sessionId: opened.sessionId,
      includeSnapshot: true,
      snapshotMode: "diff",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.snapshotModeEffective).toBeUndefined();

    const rows = opsLogRows(stack, "browser.reload");
    const params = JSON.parse(rows.at(-1)?.params ?? "{}") as Record<string, unknown>;
    expect(params.snapshot).toEqual({
      attached: true,
      bytes: FAKE_SNAPSHOT_BYTES,
      modeEffective: "compact",
      delivery: "inline",
    });
  });

  test("browser.act records the effective mode from the navigator answer", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    // A diff was emitted for the first act...
    stack.navigator.actResult = {
      snapshot: FAKE_SNAPSHOT_TEXT,
      snapshotModeEffective: "diff",
    };
    const diff = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
      includeSnapshot: true,
      snapshotMode: "diff",
    });
    expect(diff.type).toBe(MESSAGE_TYPE.RESULT);
    expect(diff.result.snapshotModeEffective).toBeUndefined();
    // ...and a requested diff fell back to compact for the second.
    stack.navigator.actResult = {
      snapshot: FAKE_SNAPSHOT_TEXT,
      snapshotModeEffective: "compact",
    };
    const fallback = await callOp(stack.conn, "browser.act", {
      sessionId: opened.sessionId,
      action: "click",
      ref: "e1",
      includeSnapshot: true,
      snapshotMode: "diff",
    });
    expect(fallback.type).toBe(MESSAGE_TYPE.RESULT);

    const rows = opsLogRows(stack, "browser.act");
    expect(rows).toHaveLength(2);
    const firstParams = JSON.parse(rows[0]?.params ?? "{}") as Record<string, unknown>;
    expect(firstParams.snapshot).toEqual({
      attached: true,
      bytes: FAKE_SNAPSHOT_BYTES,
      modeEffective: "diff",
      delivery: "inline",
    });
    const secondParams = JSON.parse(rows[1]?.params ?? "{}") as Record<string, unknown>;
    expect(secondParams.snapshot).toEqual({
      attached: true,
      bytes: FAKE_SNAPSHOT_BYTES,
      modeEffective: "compact",
      delivery: "inline",
    });
  });

  test("browser.snapshot records the navigator-reported modeEffective (diff and compact fallback)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const snapshotAnswer = (modeEffective: string) => ({
      ok: true,
      snapshot: FAKE_SNAPSHOT_TEXT,
      challenge: { detected: false, kind: null },
      modeEffective,
    });
    // A diff was emitted...
    stack.navigator.snapshotAnswer = snapshotAnswer("diff");
    const diff = await callOp(stack.conn, "browser.snapshot", {
      sessionId: opened.sessionId,
      mode: "diff",
    });
    expect(diff.type).toBe(MESSAGE_TYPE.RESULT);
    // ...and a requested diff fell back to compact.
    stack.navigator.snapshotAnswer = snapshotAnswer("compact");
    const fallback = await callOp(stack.conn, "browser.snapshot", {
      sessionId: opened.sessionId,
      mode: "diff",
    });
    expect(fallback.type).toBe(MESSAGE_TYPE.RESULT);

    const rows = opsLogRows(stack, "browser.snapshot");
    expect(rows).toHaveLength(2);
    const firstParams = JSON.parse(rows[0]?.params ?? "{}") as Record<string, unknown>;
    expect(firstParams.snapshot).toEqual({
      attached: true,
      bytes: FAKE_SNAPSHOT_BYTES,
      modeEffective: "diff",
      delivery: "standalone",
    });
    const secondParams = JSON.parse(rows[1]?.params ?? "{}") as Record<string, unknown>;
    expect(secondParams.snapshot).toEqual({
      attached: true,
      bytes: FAKE_SNAPSHOT_BYTES,
      modeEffective: "compact",
      delivery: "standalone",
    });
    // Zero leakage: the snapshot text never reaches the rows.
    const serialized = JSON.stringify(rows);
    expect(serialized).not.toContain("heading");
    expect(serialized).not.toContain("textbox");
  });

  test("browser.snapshot records the requested mode when the answer carries no modeEffective (version skew)", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    // An older navigator answer: no modeEffective key at all.
    stack.navigator.snapshotAnswer = {
      ok: true,
      snapshot: FAKE_SNAPSHOT_TEXT,
      challenge: { detected: false, kind: null },
    };
    const res = await callOp(stack.conn, "browser.snapshot", {
      sessionId: opened.sessionId,
      mode: "diff",
    });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);

    const rows = opsLogRows(stack, "browser.snapshot");
    const params = JSON.parse(rows.at(-1)?.params ?? "{}") as Record<string, unknown>;
    expect(params.snapshot).toEqual({
      attached: true,
      bytes: FAKE_SNAPSHOT_BYTES,
      modeEffective: "diff",
      delivery: "standalone",
    });
  });
});
