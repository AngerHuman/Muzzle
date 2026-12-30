import { describe, expect, test } from "bun:test";
import type { AdminEvent } from "@muzzle/protocol";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { Auth, SESSION_COOKIE } from "../auth";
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

async function makeHarness(corsOrigins: readonly string[] = []): Promise<Harness> {
  const db = openDatabase(":memory:");
  const config = loadConfig({ dbPath: ":memory:" }, {});
  const auth = new Auth(db, config);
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
