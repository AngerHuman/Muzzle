import { afterEach, describe, expect, test } from "bun:test";
import type { AdminEvent } from "@muzzle/protocol";
import { createHubCore, type HubCore } from "../../../test/hub-test-support";
import { type Auth, SESSION_COOKIE } from "../auth";
import type { AdminChannel, AdminNotifications } from "./ports";
import { AdminWsTransport } from "./transport-ws-admin";
import type { SocketData } from "./types";

/**
 * The admin WS transport's strict CSWSH guard (0.10.0 PR 2, final review C2 /
 * PR 2 review B2), driven directly against `AdminWsTransport.upgrade` with a
 * fake Bun server: ANY upgrade carrying a cookie header must prove a
 * non-empty same-origin Origin BEFORE the socket is hijacked — credentials
 * are read cookie-first, so a cookie rides the ambient browser identity even
 * when an Authorization header is also present. Cookie-less Bearer/Basic tool
 * upgrades skip the check.
 */

const noopNotifications: AdminNotifications = {
  subscribe: (_channel: AdminChannel) => {},
  unsubscribe: (_channel: AdminChannel) => {},
  heartbeat: (_channel: AdminChannel) => {},
  request: (_channel: AdminChannel, _payload: Record<string, unknown>) => {},
  broadcast: (_payload: AdminEvent) => {},
  shutdown: () => {},
};

interface Harness {
  transport: AdminWsTransport;
  token: string;
  upgraded: boolean;
  server: Bun.Server<SocketData>;
}

let activeCore: HubCore | undefined;

afterEach(() => {
  // These transport rigs never closed their db locally; the shared core's
  // idempotent cleanup closes it (no Hub is built here, so no heartbeat).
  activeCore?.cleanup();
  activeCore = undefined;
});

async function makeHarness(corsOrigins: readonly string[] = []): Promise<Harness> {
  const core = createHubCore({ overrides: { dbPath: ":memory:" }, hub: false });
  activeCore = core;
  const auth = core.auth;
  if (auth === undefined) throw new Error("makeHarness requires the core's Auth");
  const { token } = await auth.createSession();
  const harness = { upgraded: false } as Harness;
  const server = {
    requestIP: () => ({ address: "127.0.0.1", family: "IPv4", port: 4321 }),
    upgrade: () => {
      harness.upgraded = true;
      return true;
    },
  } as unknown as Bun.Server<SocketData>;
  harness.server = server;
  harness.token = token;
  harness.transport = new AdminWsTransport({
    auth,
    notifications: noopNotifications,
    corsOrigins,
    trustProxy: [],
  });
  return harness;
}

function upgradeRequest(headers: Record<string, string>): Request {
  return new Request("http://muzzle.test/ws/admin", { method: "GET", headers });
}

function cookieAuth(token: string): Record<string, string> {
  return { cookie: `${SESSION_COOKIE}=${token}` };
}

describe("admin WS transport: CSWSH guard", () => {
  test("a cookie-auth upgrade without an Origin is refused 403 before the hijack", async () => {
    const harness = await makeHarness();
    const response = await harness.transport.upgrade(
      upgradeRequest(cookieAuth(harness.token)),
      harness.server,
    );
    expect(response?.status).toBe(403);
    expect(await response?.json()).toEqual({ error: "Cross-site request blocked." });
    expect(harness.upgraded).toBe(false);
  });

  test("a cookie-auth upgrade with an empty Origin is refused 403", async () => {
    const harness = await makeHarness();
    const response = await harness.transport.upgrade(
      upgradeRequest({ ...cookieAuth(harness.token), origin: "   " }),
      harness.server,
    );
    expect(response?.status).toBe(403);
    expect(harness.upgraded).toBe(false);
  });

  test("a cookie-auth upgrade with a cross Origin is refused 403", async () => {
    const harness = await makeHarness();
    const response = await harness.transport.upgrade(
      upgradeRequest({ ...cookieAuth(harness.token), origin: "https://evil.example" }),
      harness.server,
    );
    expect(response?.status).toBe(403);
    expect(harness.upgraded).toBe(false);
  });

  test("a cookie-auth upgrade with a same-origin Origin upgrades", async () => {
    const harness = await makeHarness();
    const response = await harness.transport.upgrade(
      upgradeRequest({ ...cookieAuth(harness.token), origin: "http://muzzle.test" }),
      harness.server,
    );
    expect(response).toBeUndefined();
    expect(harness.upgraded).toBe(true);
  });

  test("a cookie-auth upgrade with an allowlisted cross Origin upgrades", async () => {
    const harness = await makeHarness(["https://console.example"]);
    const response = await harness.transport.upgrade(
      upgradeRequest({ ...cookieAuth(harness.token), origin: "https://console.example" }),
      harness.server,
    );
    expect(response).toBeUndefined();
    expect(harness.upgraded).toBe(true);
  });

  test("a Bearer upgrade carries no cookie and skips the Origin check", async () => {
    const harness = await makeHarness();
    const response = await harness.transport.upgrade(
      upgradeRequest({ authorization: `Bearer ${harness.token}` }),
      harness.server,
    );
    expect(response).toBeUndefined();
    expect(harness.upgraded).toBe(true);
  });

  test("a cookie plus a dummy Authorization header without an Origin is refused 403 (review B2)", async () => {
    // Credentials are read cookie-first: the request authenticates via the
    // ambient cookie, so the Origin guard must fire even though an
    // Authorization header is present.
    const harness = await makeHarness();
    const response = await harness.transport.upgrade(
      upgradeRequest({
        ...cookieAuth(harness.token),
        authorization: "Bearer dummy-tool-token",
      }),
      harness.server,
    );
    expect(response?.status).toBe(403);
    expect(await response?.json()).toEqual({ error: "Cross-site request blocked." });
    expect(harness.upgraded).toBe(false);
  });

  test("a cookie plus a dummy Authorization header with a cross Origin is refused 403 (review B2)", async () => {
    const harness = await makeHarness();
    const response = await harness.transport.upgrade(
      upgradeRequest({
        ...cookieAuth(harness.token),
        authorization: "Bearer dummy-tool-token",
        origin: "https://evil.example",
      }),
      harness.server,
    );
    expect(response?.status).toBe(403);
    expect(harness.upgraded).toBe(false);
  });

  test("a cookie plus a dummy Authorization header with a same-origin Origin upgrades (review B2)", async () => {
    const harness = await makeHarness();
    const response = await harness.transport.upgrade(
      upgradeRequest({
        ...cookieAuth(harness.token),
        authorization: "Bearer dummy-tool-token",
        origin: "http://muzzle.test",
      }),
      harness.server,
    );
    expect(response).toBeUndefined();
    expect(harness.upgraded).toBe(true);
  });

  test("a cookie-less Bearer upgrade with a cross Origin still upgrades (tools unaffected)", async () => {
    const harness = await makeHarness();
    const response = await harness.transport.upgrade(
      upgradeRequest({
        authorization: `Bearer ${harness.token}`,
        origin: "https://evil.example",
      }),
      harness.server,
    );
    expect(response).toBeUndefined();
    expect(harness.upgraded).toBe(true);
  });

  test("an unauthenticated upgrade is still 401 (the guard never masks auth)", async () => {
    const harness = await makeHarness();
    const response = await harness.transport.upgrade(upgradeRequest({}), harness.server);
    expect(response?.status).toBe(401);
    expect(harness.upgraded).toBe(false);
  });

  test("a non-GET upgrade is 405", async () => {
    const harness = await makeHarness();
    const response = await harness.transport.upgrade(
      new Request("http://muzzle.test/ws/admin", {
        method: "POST",
        headers: cookieAuth(harness.token),
      }),
      harness.server,
    );
    expect(response?.status).toBe(405);
    expect(harness.upgraded).toBe(false);
  });
});

/**
 * Session lifecycle (0.10.5 RC-1): a cookie/Bearer upgrade binds the channel
 * to the authenticating session (token HASH + expiry in the socket data);
 * logout revocation closes the channel at once, the sweep closes expired
 * channels, and the message path re-checks expiry before forwarding.
 */
describe("admin WS transport: session lifecycle", () => {
  class FakeSocket {
    readonly sent: string[] = [];
    closed: { code: number; reason: string } | null = null;
    pinged = 0;

    constructor(readonly data: SocketData) {}

    send(text: string): number {
      this.sent.push(text);
      return Buffer.byteLength(text, "utf8");
    }

    close(code: number, reason: string): void {
      this.closed = { code, reason };
    }

    ping(): void {
      this.pinged += 1;
    }
  }

  interface LifecycleHarness {
    transport: AdminWsTransport;
    auth: Auth;
    token: string;
    upgradeData: SocketData | undefined;
    server: Bun.Server<SocketData>;
    subscribed: AdminChannel[];
    unsubscribed: AdminChannel[];
    requested: number;
  }

  async function makeLifecycleHarness(): Promise<LifecycleHarness> {
    const core = createHubCore({
      overrides: { dbPath: ":memory:", password: "secret" },
      hub: false,
    });
    activeCore = core;
    const auth = core.auth;
    if (auth === undefined) throw new Error("makeLifecycleHarness requires the core's Auth");
    const { token } = await auth.createSession();
    const harness: LifecycleHarness = {
      transport: undefined as unknown as AdminWsTransport,
      auth,
      token,
      upgradeData: undefined,
      server: undefined as unknown as Bun.Server<SocketData>,
      subscribed: [],
      unsubscribed: [],
      requested: 0,
    };
    const notifications: AdminNotifications = {
      subscribe: (channel) => harness.subscribed.push(channel),
      unsubscribe: (channel) => harness.unsubscribed.push(channel),
      heartbeat: () => {},
      request: () => {
        harness.requested += 1;
      },
      broadcast: () => {},
      shutdown: () => {},
    };
    harness.server = {
      requestIP: () => ({ address: "127.0.0.1", family: "IPv4", port: 4321 }),
      upgrade: (_req: Request, options: { data: SocketData }) => {
        harness.upgradeData = options.data;
        return true;
      },
    } as unknown as Bun.Server<SocketData>;
    harness.transport = new AdminWsTransport({
      auth,
      notifications,
      corsOrigins: [],
      trustProxy: [],
    });
    return harness;
  }

  function asSocket(fake: FakeSocket): Bun.ServerWebSocket<SocketData> {
    return fake as unknown as Bun.ServerWebSocket<SocketData>;
  }

  test("a cookie upgrade binds the socket data to the session hash and expiry", async () => {
    const harness = await makeLifecycleHarness();
    const response = await harness.transport.upgrade(
      upgradeRequest({ ...cookieAuth(harness.token), origin: "http://muzzle.test" }),
      harness.server,
    );
    expect(response).toBeUndefined();
    expect(harness.upgradeData?.sessionTokenHash).toBeTruthy();
    expect(harness.upgradeData?.sessionTokenHash).not.toBe(harness.token);
    expect(harness.upgradeData?.sessionExpiresAt).toBeTruthy();
  });

  test("logout revocation closes the bound channel with 4401 and unsubscribes it", async () => {
    const harness = await makeLifecycleHarness();
    await harness.transport.upgrade(
      upgradeRequest({ ...cookieAuth(harness.token), origin: "http://muzzle.test" }),
      harness.server,
    );
    const fake = new FakeSocket(harness.upgradeData as SocketData);
    harness.transport.open(asSocket(fake));
    expect(harness.subscribed.length).toBe(1);

    await harness.auth.deleteSession(harness.token);

    expect(fake.closed).toEqual({ code: 4401, reason: "session_revoked" });
    expect(harness.unsubscribed.length).toBe(1);
  });

  test("revoking a different token leaves the channel open", async () => {
    const harness = await makeLifecycleHarness();
    await harness.transport.upgrade(
      upgradeRequest({ ...cookieAuth(harness.token), origin: "http://muzzle.test" }),
      harness.server,
    );
    const fake = new FakeSocket(harness.upgradeData as SocketData);
    harness.transport.open(asSocket(fake));

    const other = await harness.auth.createSession();
    await harness.auth.deleteSession(other.token);

    expect(fake.closed).toBeNull();
    expect(harness.unsubscribed.length).toBe(0);
  });

  test("the sweep closes channels whose session expired", async () => {
    const harness = await makeLifecycleHarness();
    await harness.transport.upgrade(
      upgradeRequest({ ...cookieAuth(harness.token), origin: "http://muzzle.test" }),
      harness.server,
    );
    const data = { ...(harness.upgradeData as SocketData) };
    const fake = new FakeSocket(data);
    harness.transport.open(asSocket(fake));

    // Not yet expired: the sweep closes nothing.
    expect(harness.transport.sweepExpiredSessions(Date.now())).toBe(0);
    expect(fake.closed).toBeNull();

    // Past the session expiry: the sweep closes the channel.
    const expiryMs = Date.parse(data.sessionExpiresAt as string);
    expect(harness.transport.sweepExpiredSessions(expiryMs + 1)).toBe(1);
    expect(fake.closed).toEqual({ code: 4401, reason: "session_expired" });
    expect(harness.unsubscribed.length).toBe(1);
  });

  test("the message path re-checks expiry before forwarding a frame", async () => {
    const harness = await makeLifecycleHarness();
    await harness.transport.upgrade(
      upgradeRequest({ ...cookieAuth(harness.token), origin: "http://muzzle.test" }),
      harness.server,
    );
    const data = { ...(harness.upgradeData as SocketData) };
    // An already-expired session (the sweep interval has not fired yet).
    data.sessionExpiresAt = new Date(Date.now() - 1_000).toISOString();
    const fake = new FakeSocket(data);
    harness.transport.open(asSocket(fake));

    harness.transport.message(asSocket(fake), JSON.stringify({ type: "resync" }));
    expect(fake.closed).toEqual({ code: 4401, reason: "session_expired" });
    expect(harness.requested).toBe(0);
  });

  test("a Basic upgrade carries no session binding and is never sweep-closed", async () => {
    const harness = await makeLifecycleHarness();
    const basic = Buffer.from("operator:secret").toString("base64");
    const response = await harness.transport.upgrade(
      upgradeRequest({ authorization: `Basic ${basic}` }),
      harness.server,
    );
    expect(response).toBeUndefined();
    expect(harness.upgradeData?.sessionTokenHash).toBeUndefined();
    expect(harness.upgradeData?.sessionExpiresAt).toBeUndefined();

    const fake = new FakeSocket(harness.upgradeData as SocketData);
    harness.transport.open(asSocket(fake));
    // Revoking any session and sweeping far into the future leave a
    // Basic-authenticated channel alone: it presents no session lifecycle.
    await harness.auth.deleteSession(harness.token);
    expect(harness.transport.sweepExpiredSessions(Date.now() + 365 * 86_400_000)).toBe(0);
    expect(fake.closed).toBeNull();
  });
});
