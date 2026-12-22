/**
 * POC browser ops tests: full in-process stack (real Hub server with
 * the browser feature enabled, real egress gateway, test connector, fake
 * navigator control API) driven through the real exclave mTLS ops wire path.
 */
import { afterEach, describe, expect, spyOn, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { MESSAGE_TYPE } from "@muzzle/wire";
import type { ServerConfig } from "../src/core/config";
import { insertBindingRow } from "../src/features/external/repository";
import { insertSecretRow } from "../src/features/secrets/repository";
import { validateSecretCreate } from "../src/features/secrets/validation";
import { insertSourceRow } from "../src/features/sources/repository";
import { validateSourceCreate } from "../src/features/sources/validation";
import {
  type FakeNavigator,
  genBrowserCerts,
  genConnectorCert,
  startFakeNavigator,
  TestConnector,
} from "./browser-helpers";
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
const ALLOWLIST = ["login.test", "example.com"];
const OPT_IN = ["poc-login"];
const SECRET_PASSWORD = "s3cret-poc-password";

interface BrowserStack {
  ctx: TestContext;
  navigator: FakeNavigator;
  dir: string;
  certsDir: string;
  leaseDir: string;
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

/** A settled op frame; error frames carry code/message, result frames carry result. */
interface OpReply {
  type: number;
  opId: number | null;
  result: Record<string, unknown>;
  code?: string;
  message?: string;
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

async function setupBrowserStack(overrides: Partial<ServerConfig> = {}): Promise<BrowserStack> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "muzzle-browser-ops-"));
  const certsDir = path.join(dir, "certs");
  const leaseDir = path.join(dir, "leases");
  genBrowserCerts(certsDir, []);
  const navigator = await startFakeNavigator(NAVIGATOR_TOKEN);
  const ctx = await makeTestServer({
    browserEnabled: true,
    navigatorUrl: navigator.url,
    navigatorToken: NAVIGATOR_TOKEN,
    // P1-20: the fake navigator serves plain HTTP — explicit dev opt-in.
    browserAllowInsecureNavigator: true,
    browserAllowlist: ALLOWLIST,
    browserOptInSecrets: OPT_IN,
    browserChannelCertsDir: certsDir,
    browserChannelBind: "127.0.0.1",
    browserChannelPort: 0,
    browserProxyBind: "127.0.0.1",
    browserProxyAdvertiseHost: "127.0.0.1",
    browserLeaseDir: leaseDir,
    browserSessionIdleMs: 600_000,
    browserHealthMs: 60_000,
    ...overrides,
  });
  await ctx.login();
  const built = await ctx.buildMockExclave();
  const creds = built.credentials;
  genConnectorCert(certsDir, creds.exclaveId);
  const { connection, welcome } = await openExclave(ctx, creds);
  const stack: BrowserStack = {
    ctx,
    navigator,
    dir,
    certsDir,
    leaseDir,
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
  const response = await stack.ctx.api("/api/secrets", {
    method: "POST",
    body: JSON.stringify({
      key,
      type: "login",
      data: { type: "login", username: "alice", password: SECRET_PASSWORD, ...extra },
    }),
  });
  expect(response.status).toBe(201);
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
  const row = insertSecretRow(
    db,
    validateSecretCreate({
      key,
      type: "login",
      data: { type: "login", username: "alice", password: SECRET_PASSWORD },
    }),
  );
  // A pure external secret carries no local value payload.
  db.query("DELETE FROM secret_values WHERE secret_id = ?").run(row.id);
  if (opts.allowedDomains && opts.allowedDomains.length > 0) {
    db.query("UPDATE secrets SET allowed_domains = ? WHERE id = ?").run(
      JSON.stringify(opts.allowedDomains),
      row.id,
    );
  }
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
  token: string;
  proxyPort: number;
  connector: TestConnector;
}

/** browser.open + lease file + test connector channel up. */
async function openSession(stack: BrowserStack): Promise<OpenedSession> {
  const res = await callOp(stack.conn, "browser.open", {});
  expect(res.type).toBe(MESSAGE_TYPE.RESULT);
  const sessionId = res.result.sessionId as string;
  const leaseFile = path.join(stack.leaseDir, `${stack.creds.exclaveId}.json`);
  const lease = JSON.parse(fs.readFileSync(leaseFile, "utf8")) as {
    exclaveId: string;
    sessions: Array<{
      sessionId: string;
      token: string;
      allowlist: string[];
      allowedPorts: number[];
    }>;
  };
  expect(lease.exclaveId).toBe(stack.creds.exclaveId);
  const entry = lease.sessions.find((s) => s.sessionId === sessionId);
  expect(entry).toBeDefined();
  expect(entry?.allowedPorts).toEqual([443]);
  const gatewaySession = stack.ctx.instance.browserGateway?.getSession(sessionId);
  const proxyPort = gatewaySession?.proxyPort ?? 0;
  expect(proxyPort).toBeGreaterThan(0);
  const connector = new TestConnector({
    exclaveId: stack.creds.exclaveId,
    sessionId,
    token: entry?.token ?? "",
    allowlist: ALLOWLIST,
    allowedPorts: [443],
    certsDir: stack.certsDir,
    gwHost: "127.0.0.1",
    gwPort: stack.ctx.instance.browserGateway?.channelPort ?? 0,
  });
  await connector.connect();
  return { sessionId, token: entry?.token ?? "", proxyPort, connector };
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

describe("fail-closed defaults", () => {
  test("a default server advertises no browser.* capability and answers unknown_op", async () => {
    const ctx = await makeTestServer();
    stacks.push({
      ctx,
      navigator: null as unknown as FakeNavigator,
      dir: "",
      certsDir: "",
      leaseDir: "",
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

  test("enabled with an empty allowlist stays not-ready (deny all)", async () => {
    const stack = await setupBrowserStack({ browserAllowlist: [] });
    const ready = stack.ctx.instance.browserService?.ready();
    expect(ready).toEqual({ ok: false, reason: "allowlist_empty" });
    expect(stack.welcome.capabilities.some((c) => c.startsWith("browser."))).toBe(false);
  });

  test("enabled without navigator config fails startup loudly", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "muzzle-browser-misconf-"));
    const certsDir = path.join(dir, "certs");
    genBrowserCerts(certsDir, []);
    await expect(
      makeTestServer({
        browserEnabled: true,
        browserChannelCertsDir: certsDir,
        browserAllowlist: ALLOWLIST,
      }),
    ).rejects.toThrow(/MUZZLE_NAVIGATOR_URL/);
    fs.rmSync(dir, { recursive: true, force: true });
  });
});

describe("browser.open", () => {
  test("binds the session to exclave + hub session, writes the lease, opens the navigator context", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    // Navigator received exactly one open with the per-session proxy URL.
    expect(stack.navigator.openBodies.length).toBe(1);
    const openBody = stack.navigator.openBodies[0] as Record<string, unknown>;
    expect(openBody.sessionId).toBe(opened.sessionId);
    // P1-20: the proxy URL embeds per-session Basic auth credentials.
    const proxyUrl = String(openBody.proxyUrl);
    expect(proxyUrl).toMatch(/^http:\/\/u_[0-9a-f]+:[0-9a-f]+@127\.0\.0\.1:\d+$/);
    expect(proxyUrl).toContain(`:${opened.proxyPort}`);
    // The service registry carries the binding.
    const service = stack.ctx.instance.browserService;
    const bound = service?.listSessions().find((s) => s.sessionId === opened.sessionId);
    expect(bound?.status).toBe("active");
    expect(bound?.exclaveId).toBe(stack.creds.exclaveId);
    expect(typeof bound?.hubSessionId).toBe("string");
    expect(
      service?.getForCaller(opened.sessionId, stack.creds.exclaveId, bound?.hubSessionId ?? ""),
    ).not.toBeNull();
    opened.connector.destroy();
  });

  test("session caps: global and per-exclave limits fail closed with rate_limited", async () => {
    // Global cap of 1: the second open must be refused.
    const stack = await setupBrowserStack({ browserMaxSessions: 1 });
    const first = await openSession(stack);
    const second = await callOp(stack.conn, "browser.open", {});
    expect(second.type).toBe(MESSAGE_TYPE.ERROR);
    expect(second.code).toBe("rate_limited");
    first.connector.destroy();
  });

  test("session caps: per-exclave limit fails closed with rate_limited", async () => {
    const stack = await setupBrowserStack({
      browserMaxSessions: 10,
      browserMaxSessionsPerExclave: 1,
    });
    const first = await openSession(stack);
    const second = await callOp(stack.conn, "browser.open", {});
    expect(second.type).toBe(MESSAGE_TYPE.ERROR);
    expect(second.code).toBe("rate_limited");
    first.connector.destroy();
  });
});

describe("browser.navigate policy", () => {
  test("https/443 + allowlist are enforced Hub-side before the navigator is called", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const before = stack.navigator.requests.length;

    const evil = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://evil.test/",
    });
    expect(evil.type).toBe(MESSAGE_TYPE.ERROR);
    expect(evil.code).toBe("not_allowed");

    const plainHttp = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "http://login.test/",
    });
    expect(plainHttp.type).toBe(MESSAGE_TYPE.ERROR);
    expect(plainHttp.code).toBe("bad_request");

    const wrongPort = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test:8443/",
    });
    expect(wrongPort.type).toBe(MESSAGE_TYPE.ERROR);
    expect(wrongPort.code).toBe("not_allowed");

    // No navigate request reached the navigator for any refused URL.
    expect(stack.navigator.requests.length).toBe(before);

    const ok = await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    expect(ok.type).toBe(MESSAGE_TYPE.RESULT);
    expect(ok.result.title).toBe("Fake Title");
    opened.connector.destroy();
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
    opened.connector.destroy();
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
    opened.connector.destroy();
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
    opened.connector.destroy();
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
    opened.connector.destroy();
  });

  test("refuses a secret that is not opted in", async () => {
    const stack = await setupBrowserStack();
    await createLoginSecret(stack, "other-login");
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    const res = await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "other-login",
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("secret_not_opted_in");
    expect(stack.navigator.fillBodies.length).toBe(0);
    opened.connector.destroy();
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
    opened.connector.destroy();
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
    opened.connector.destroy();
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
    opened.connector.destroy();
  });

  test("TOCTOU: fill_secret uses the LIVE page URL, not the cached host", async () => {
    const stack = await setupBrowserStack();
    await createLoginSecret(stack, "poc-login");
    const opened = await openSession(stack);
    // Navigate to an allowlisted host.
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    // Simulate a client-side redirect to a NON-allowlisted host: the fake
    // navigator's live URL changes without a Hub-mediated navigate.
    stack.navigator.sessionUrls.set(opened.sessionId, "https://evil.test/phish");
    const res = await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "poc-login",
    });
    // The Hub fetched the live URL, saw the non-allowlisted host, and denied
    // BEFORE resolving any secret material or calling the navigator fill.
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("not_allowed");
    expect(stack.navigator.fillBodies.length).toBe(0);
    opened.connector.destroy();
  });

  test("TOCTOU: fill_secret denies when the live URL is non-HTTPS", async () => {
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
    opened.connector.destroy();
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
    opened.connector.destroy();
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
    opened.connector.destroy();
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
    opened.connector.destroy();
  });

  test("external secret that is not opted in → secret_not_opted_in", async () => {
    const stack = await setupBrowserStack();
    insertExternalLoginSecret(stack, "ext-login");
    const opened = await openSession(stack);
    await callOp(stack.conn, "browser.navigate", {
      sessionId: opened.sessionId,
      url: "https://login.test/",
    });
    const res = await callOp(stack.conn, "browser.fill_secret", {
      sessionId: opened.sessionId,
      secretKey: "ext-login",
    });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("secret_not_opted_in");
    expect(stack.navigator.fillBodies.length).toBe(0);
    opened.connector.destroy();
  });
});

describe("browser.close and lifecycle", () => {
  test("close destroys the navigator context, the gateway session and the lease", async () => {
    const stack = await setupBrowserStack();
    const opened = await openSession(stack);
    const res = await callOp(stack.conn, "browser.close", { sessionId: opened.sessionId });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(stack.navigator.closeCalls).toContain(opened.sessionId);
    expect(stack.ctx.instance.browserGateway?.getSession(opened.sessionId)).toBeUndefined();
    const leaseFile = path.join(stack.leaseDir, `${stack.creds.exclaveId}.json`);
    expect(fs.existsSync(leaseFile)).toBe(false);
    const after = await callOp(stack.conn, "browser.snapshot", { sessionId: opened.sessionId });
    expect(after.type).toBe(MESSAGE_TYPE.ERROR);
    expect(after.code).toBe("session_not_found");
    opened.connector.destroy();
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
    opened.connector.destroy();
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
    expect(stack.ctx.instance.browserGateway?.getSession(opened.sessionId)).toBeUndefined();
    opened.connector.destroy();
  });

  test("idle sessions are closed after the TTL", async () => {
    const stack = await setupBrowserStack({ browserSessionIdleMs: 300 });
    const opened = await openSession(stack);
    const deadline = Date.now() + 5000;
    while (!stack.navigator.closeCalls.includes(opened.sessionId) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 50));
    }
    expect(stack.navigator.closeCalls).toContain(opened.sessionId);
    opened.connector.destroy();
  });
});

describe("audit policy", () => {
  test("act and snapshot record no rows; lifecycle ops record exactly one each", async () => {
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
    expect(counts.get("browser.snapshot") ?? 0).toBe(0);
    expect(counts.get("browser.act") ?? 0).toBe(0);
    opened.connector.destroy();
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
    opened.connector.destroy();
  });
});
