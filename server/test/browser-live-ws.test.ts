/**
 * HITP Phase 1 PR 4: the BrowserLiveWsTransport unit tests — the upgrade
 * gate (401 unauth, strict CSWSH 403 on cookie upgrades without a same-origin
 * Origin, 403 on the authorizeSessionAccess deny, 404 unknown/inactive
 * session, 405 non-GET, Bearer tool path), the first-frame ticket auth
 * (bad/replayed/wrong-session/wrong-operator tickets and the auth timeout
 * close 4001, no ticket in the URL), the control-frame dispatch to the relay,
 * and the session-bound lifecycle (revoke/expiry close 4401 on frames, pongs
 * and the heartbeat sweep) — driven directly against the transport with a
 * fake Bun server and fake sockets, mirroring the admin transport suite.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { SESSION_COOKIE } from "../src/features/auth";
import type { BrowserLiveRelay } from "../src/features/browser/live-relay";
import {
  LIVE_WS_CLOSE_AUTH_FAILED,
  LIVE_WS_CLOSE_SESSION_LIFECYCLE,
} from "../src/features/browser/live-relay";
import {
  BrowserLiveWsTransport,
  LIVE_WS_AUTH_TIMEOUT_MS,
} from "../src/features/browser/live-transport";
import type { BrowserService } from "../src/features/browser/service";
import { LiveTicketStore } from "../src/features/browser/takeover-auth";
import type { SocketData } from "../src/features/hub";
import { createHubCore, type HubCore } from "./hub-test-support";

const SESSION_ID = "bs_live0000000000000000000000000000";
/** Matches the loadConfig default MUZZLE_WEB_USERNAME the core's Auth mints. */
const OPERATOR = "operator";

interface RelayCalls {
  subscribe: Array<{ sessionId: string; subscriberId: string; operator: string; leaseId?: string }>;
  unsubscribe: Array<{ sessionId: string; subscriberId: string }>;
  ack: Array<{ sessionId: string; subscriberId: string; seq: number }>;
  setHidden: Array<{ sessionId: string; subscriberId: string; hidden: boolean }>;
  input: Array<{ sessionId: string; subscriberId: string; leaseId: string; event: unknown }>;
}

interface Harness {
  transport: BrowserLiveWsTransport;
  tickets: LiveTicketStore;
  auth: HubCore["auth"];
  token: string;
  viewerToken: string;
  relayCalls: RelayCalls;
  upgradedData: SocketData | null;
  server: Bun.Server<SocketData>;
  core: HubCore;
}

let activeCore: HubCore | undefined;

afterEach(() => {
  activeCore?.cleanup();
  activeCore = undefined;
});

async function makeHarness(options: { authTimeoutMs?: number } = {}): Promise<Harness> {
  const core = createHubCore({ overrides: { dbPath: ":memory:" }, hub: false });
  activeCore = core;
  const auth = core.auth;
  if (auth === undefined) throw new Error("makeHarness requires the core's Auth");
  const { token } = await auth.createSession();
  // A session whose user carries a non-administrator role (the
  // authorizeSessionAccess deny path): inserted straight into the registry
  // with a known token hash.
  const viewerToken = "viewer-session-token";
  const viewerHash = await auth.hashToken(viewerToken);
  core.db
    .query(
      "INSERT INTO admin_sessions (token_hash, user_name, role, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
    )
    .run(
      viewerHash,
      "viewer",
      "Viewer",
      new Date().toISOString(),
      new Date(Date.now() + 60_000).toISOString(),
    );

  const relayCalls: RelayCalls = {
    subscribe: [],
    unsubscribe: [],
    ack: [],
    setHidden: [],
    input: [],
  };
  const relay = {
    subscribe: (
      sessionId: string,
      subscriber: { id: string; operator: string },
      opts: { leaseId?: string },
    ) => {
      relayCalls.subscribe.push({
        sessionId,
        subscriberId: subscriber.id,
        operator: subscriber.operator,
        ...(opts.leaseId !== undefined ? { leaseId: opts.leaseId } : {}),
      });
      return { ok: true as const, role: "viewer" as const, takeover: null, viewport: null };
    },
    unsubscribe: (sessionId: string, subscriberId: string) => {
      relayCalls.unsubscribe.push({ sessionId, subscriberId });
    },
    ack: (sessionId: string, subscriberId: string, seq: number) => {
      relayCalls.ack.push({ sessionId, subscriberId, seq });
    },
    setHidden: (sessionId: string, subscriberId: string, hidden: boolean) => {
      relayCalls.setHidden.push({ sessionId, subscriberId, hidden });
    },
    input: (sessionId: string, subscriberId: string, leaseId: string, event: unknown) => {
      relayCalls.input.push({ sessionId, subscriberId, leaseId, event });
    },
    viewerCount: () => 0,
  } as unknown as BrowserLiveRelay;
  const service = {
    isSessionActive: (sessionId: string) => sessionId === SESSION_ID,
  } as unknown as BrowserService;
  const tickets = new LiveTicketStore();
  const harness = {
    upgradedData: null,
    relayCalls,
    tickets,
  } as Harness;
  const server = {
    requestIP: () => ({ address: "127.0.0.1", family: "IPv4", port: 4321 }),
    upgrade: (_req: Request, opts: { data: SocketData }) => {
      harness.upgradedData = opts.data;
      return true;
    },
  } as unknown as Bun.Server<SocketData>;
  harness.server = server;
  harness.core = core;
  harness.auth = auth;
  harness.token = token;
  harness.viewerToken = viewerToken;
  harness.transport = new BrowserLiveWsTransport({
    auth,
    service,
    relay,
    tickets,
    corsOrigins: [],
    trustProxy: [],
    ...(options.authTimeoutMs !== undefined ? { authTimeoutMs: options.authTimeoutMs } : {}),
  });
  return harness;
}

function upgradeRequest(
  sessionId: string,
  headers: Record<string, string>,
  method = "GET",
): Request {
  return new Request(`http://muzzle.test/ws/browser/sessions/${sessionId}/live`, {
    method,
    headers,
  });
}

function cookieAuth(token: string): Record<string, string> {
  return { cookie: `${SESSION_COOKIE}=${token}` };
}

interface FakeSocket {
  ws: Bun.ServerWebSocket<SocketData>;
  sent: Array<string | Uint8Array>;
  closed: { code: number; reason: string } | null;
}

function fakeSocket(data: SocketData): FakeSocket {
  const sent: Array<string | Uint8Array> = [];
  const socket: FakeSocket = {
    ws: null as unknown as Bun.ServerWebSocket<SocketData>,
    sent,
    closed: null,
  };
  socket.ws = {
    data,
    send: (message: string | Uint8Array) => {
      sent.push(message);
      return true;
    },
    close: (code: number, reason: string) => {
      socket.closed = { code, reason };
    },
    ping: () => {},
  } as unknown as Bun.ServerWebSocket<SocketData>;
  return socket;
}

function liveSocketData(overrides: Partial<SocketData> = {}): SocketData {
  return {
    role: "browser_live",
    ctx: { kind: "ws", requestId: "req-1" },
    user: { name: OPERATOR, role: "Administrator" },
    browserSessionId: SESSION_ID,
    operator: OPERATOR,
    ...overrides,
  } as SocketData;
}

describe("browser live WS transport: upgrade gate", () => {
  test("an unauthenticated upgrade is 401", async () => {
    const h = await makeHarness();
    const response = await h.transport.upgrade(
      upgradeRequest(SESSION_ID, {}),
      h.server,
      SESSION_ID,
    );
    expect(response?.status).toBe(401);
    expect(h.upgradedData).toBeNull();
  });

  test("a non-GET upgrade is 405", async () => {
    const h = await makeHarness();
    const response = await h.transport.upgrade(
      upgradeRequest(SESSION_ID, cookieAuth(h.token), "POST"),
      h.server,
      SESSION_ID,
    );
    expect(response?.status).toBe(405);
  });

  test("a cookie upgrade without an Origin is refused 403 before the hijack", async () => {
    const h = await makeHarness();
    const response = await h.transport.upgrade(
      upgradeRequest(SESSION_ID, cookieAuth(h.token)),
      h.server,
      SESSION_ID,
    );
    expect(response?.status).toBe(403);
    expect(h.upgradedData).toBeNull();
  });

  test("a cookie upgrade with a cross Origin is refused 403", async () => {
    const h = await makeHarness();
    const response = await h.transport.upgrade(
      upgradeRequest(SESSION_ID, { ...cookieAuth(h.token), origin: "https://evil.example" }),
      h.server,
      SESSION_ID,
    );
    expect(response?.status).toBe(403);
    expect(h.upgradedData).toBeNull();
  });

  test("a cookie upgrade with a same-origin Origin upgrades with the browser_live data", async () => {
    const h = await makeHarness();
    const response = await h.transport.upgrade(
      upgradeRequest(SESSION_ID, { ...cookieAuth(h.token), origin: "http://muzzle.test" }),
      h.server,
      SESSION_ID,
    );
    expect(response).toBeUndefined();
    expect(h.upgradedData?.role).toBe("browser_live");
    if (h.upgradedData?.role === "browser_live") {
      expect(h.upgradedData.browserSessionId).toBe(SESSION_ID);
      expect(h.upgradedData.operator).toBe(OPERATOR);
      expect(h.upgradedData.sessionTokenHash).toBeDefined();
      expect(h.upgradedData.sessionExpiresAt).toBeDefined();
    }
  });

  test("a cookie-less Bearer upgrade skips the Origin check (tools path)", async () => {
    const h = await makeHarness();
    const response = await h.transport.upgrade(
      upgradeRequest(SESSION_ID, { authorization: `Bearer ${h.token}` }),
      h.server,
      SESSION_ID,
    );
    expect(response).toBeUndefined();
    expect(h.upgradedData?.role).toBe("browser_live");
  });

  test("a non-administrator session is denied 403 by authorizeSessionAccess", async () => {
    const h = await makeHarness();
    const response = await h.transport.upgrade(
      upgradeRequest(SESSION_ID, {
        ...cookieAuth(h.viewerToken),
        origin: "http://muzzle.test",
      }),
      h.server,
      SESSION_ID,
    );
    expect(response?.status).toBe(403);
    expect(h.upgradedData).toBeNull();
  });

  test("an unknown or inactive browser session is 404", async () => {
    const h = await makeHarness();
    const response = await h.transport.upgrade(
      upgradeRequest("bs_unknown", {
        ...cookieAuth(h.token),
        origin: "http://muzzle.test",
      }),
      h.server,
      "bs_unknown",
    );
    expect(response?.status).toBe(404);
    expect(h.upgradedData).toBeNull();
  });

  test("a malformed session id is 404 (never a dial)", async () => {
    const h = await makeHarness();
    const response = await h.transport.upgrade(
      upgradeRequest("..", { ...cookieAuth(h.token), origin: "http://muzzle.test" }),
      h.server,
      "..",
    );
    expect(response?.status).toBe(404);
  });
});

describe("browser live WS transport: first-frame ticket auth", () => {
  test("a bad ticket closes 4001", async () => {
    const h = await makeHarness();
    const socket = fakeSocket(liveSocketData());
    h.transport.open(socket.ws);
    h.transport.message(socket.ws, JSON.stringify({ type: "auth", ticket: "0".repeat(64) }));
    expect(socket.closed).toEqual({ code: LIVE_WS_CLOSE_AUTH_FAILED, reason: "auth_failed" });
  });

  test("a malformed auth frame closes 4001", async () => {
    const h = await makeHarness();
    const socket = fakeSocket(liveSocketData());
    h.transport.open(socket.ws);
    h.transport.message(socket.ws, JSON.stringify({ type: "auth", ticket: "not-hex" }));
    expect(socket.closed?.code).toBe(LIVE_WS_CLOSE_AUTH_FAILED);
  });

  test("no auth frame within the timeout closes 4001 auth_timeout", async () => {
    const h = await makeHarness({ authTimeoutMs: 30 });
    const socket = fakeSocket(liveSocketData());
    h.transport.open(socket.ws);
    await Bun.sleep(80);
    expect(socket.closed).toEqual({ code: LIVE_WS_CLOSE_AUTH_FAILED, reason: "auth_timeout" });
  });

  test("a valid ticket authenticates, subscribes the relay and answers auth_ok", async () => {
    const h = await makeHarness();
    const { ticket } = h.tickets.mint(SESSION_ID, OPERATOR);
    const socket = fakeSocket(liveSocketData());
    h.transport.open(socket.ws);
    h.transport.message(socket.ws, JSON.stringify({ type: "auth", ticket }));
    expect(socket.closed).toBeNull();
    expect(h.relayCalls.subscribe).toHaveLength(1);
    expect(h.relayCalls.subscribe[0]?.sessionId).toBe(SESSION_ID);
    expect(h.relayCalls.subscribe[0]?.operator).toBe(OPERATOR);
    const authOk = JSON.parse(socket.sent[0] as string) as Record<string, unknown>;
    expect(authOk.type).toBe("auth_ok");
    expect(authOk.role).toBe("viewer");
  });

  test("a replayed ticket closes 4001 (single-use)", async () => {
    const h = await makeHarness();
    const { ticket } = h.tickets.mint(SESSION_ID, OPERATOR);
    const first = fakeSocket(liveSocketData());
    h.transport.open(first.ws);
    h.transport.message(first.ws, JSON.stringify({ type: "auth", ticket }));
    expect(first.closed).toBeNull();
    const second = fakeSocket(liveSocketData());
    h.transport.open(second.ws);
    h.transport.message(second.ws, JSON.stringify({ type: "auth", ticket }));
    expect(second.closed?.code).toBe(LIVE_WS_CLOSE_AUTH_FAILED);
  });

  test("a ticket minted for another session closes 4001", async () => {
    const h = await makeHarness();
    const { ticket } = h.tickets.mint("bs_other", OPERATOR);
    const socket = fakeSocket(liveSocketData());
    h.transport.open(socket.ws);
    h.transport.message(socket.ws, JSON.stringify({ type: "auth", ticket }));
    expect(socket.closed?.code).toBe(LIVE_WS_CLOSE_AUTH_FAILED);
  });

  test("a ticket minted for another operator closes 4001", async () => {
    const h = await makeHarness();
    const { ticket } = h.tickets.mint(SESSION_ID, "someone-else");
    const socket = fakeSocket(liveSocketData());
    h.transport.open(socket.ws);
    h.transport.message(socket.ws, JSON.stringify({ type: "auth", ticket }));
    expect(socket.closed?.code).toBe(LIVE_WS_CLOSE_AUTH_FAILED);
  });

  test("the leaseId rides the auth frame through to the relay", async () => {
    const h = await makeHarness();
    const { ticket } = h.tickets.mint(SESSION_ID, OPERATOR);
    const leaseId = "lse_0123456789abcdef0123456789abcdef";
    const socket = fakeSocket(liveSocketData());
    h.transport.open(socket.ws);
    h.transport.message(socket.ws, JSON.stringify({ type: "auth", ticket, leaseId }));
    expect(socket.closed).toBeNull();
    expect(h.relayCalls.subscribe[0]?.leaseId).toBe(leaseId);
  });

  test("the ticket never rides the URL: a query-carried ticket is ignored", async () => {
    const h = await makeHarness({ authTimeoutMs: 30 });
    const { ticket } = h.tickets.mint(SESSION_ID, OPERATOR);
    // The upgrade path never reads the query string; the socket still
    // requires the first-frame auth.
    const req = new Request(
      `http://muzzle.test/ws/browser/sessions/${SESSION_ID}/live?ticket=${ticket}`,
      { headers: { ...cookieAuth(h.token), origin: "http://muzzle.test" } },
    );
    const response = await h.transport.upgrade(req, h.server, SESSION_ID);
    expect(response).toBeUndefined();
    const socket = fakeSocket(liveSocketData());
    h.transport.open(socket.ws);
    // No frame sent: the auth timeout closes the socket even though the
    // ticket sat in the URL.
    await Bun.sleep(80);
    expect(socket.closed?.code).toBe(LIVE_WS_CLOSE_AUTH_FAILED);
    // And the URL ticket was never consumed.
    expect(h.tickets.consume(ticket, SESSION_ID, OPERATOR)).toBe(true);
  });
});

describe("browser live WS transport: control-frame dispatch", () => {
  async function authedSocket(h: Harness): Promise<FakeSocket> {
    const { ticket } = h.tickets.mint(SESSION_ID, OPERATOR);
    const socket = fakeSocket(liveSocketData());
    h.transport.open(socket.ws);
    h.transport.message(socket.ws, JSON.stringify({ type: "auth", ticket }));
    return socket;
  }

  test("frame_ack, visibility and input reach the relay", async () => {
    const h = await makeHarness();
    const socket = await authedSocket(h);
    const subscriberId = h.relayCalls.subscribe[0]?.subscriberId ?? "";
    h.transport.message(socket.ws, JSON.stringify({ type: "frame_ack", seq: 7 }));
    h.transport.message(socket.ws, JSON.stringify({ type: "visibility", hidden: true }));
    h.transport.message(
      socket.ws,
      JSON.stringify({
        type: "input",
        leaseId: "lse_0123456789abcdef0123456789abcdef",
        event: { action: "click", x: 5, y: 6 },
      }),
    );
    expect(h.relayCalls.ack).toEqual([{ sessionId: SESSION_ID, subscriberId, seq: 7 }]);
    expect(h.relayCalls.setHidden).toEqual([{ sessionId: SESSION_ID, subscriberId, hidden: true }]);
    expect(h.relayCalls.input).toHaveLength(1);
    expect(h.relayCalls.input[0]?.leaseId).toBe("lse_0123456789abcdef0123456789abcdef");
    expect(h.relayCalls.input[0]?.event).toMatchObject({ action: "click", x: 5, y: 6 });
  });

  test("a malformed input event answers a bad_request error frame and never reaches the relay", async () => {
    const h = await makeHarness();
    const socket = await authedSocket(h);
    h.transport.message(
      socket.ws,
      JSON.stringify({
        type: "input",
        leaseId: "lse_0123456789abcdef0123456789abcdef",
        event: { action: "drop_table" },
      }),
    );
    expect(h.relayCalls.input).toHaveLength(0);
    const error = JSON.parse(socket.sent[socket.sent.length - 1] as string) as Record<
      string,
      unknown
    >;
    expect(error.type).toBe("error");
    expect(error.code).toBe("bad_request");
  });

  test("client binary frames are ignored (pixels flow Hub to client only)", async () => {
    const h = await makeHarness();
    const socket = await authedSocket(h);
    const before = socket.sent.length;
    h.transport.message(socket.ws, new Uint8Array([1, 2, 3]) as unknown as Buffer);
    expect(socket.sent.length).toBe(before);
    expect(socket.closed).toBeNull();
  });

  test("socket close unsubscribes the relay subscriber", async () => {
    const h = await makeHarness();
    const socket = await authedSocket(h);
    const subscriberId = h.relayCalls.subscribe[0]?.subscriberId ?? "";
    h.transport.close(socket.ws);
    expect(h.relayCalls.unsubscribe).toEqual([{ sessionId: SESSION_ID, subscriberId }]);
  });
});

describe("browser live WS transport: session-bound lifecycle", () => {
  test("logout revocation closes the bound channel 4401 session_revoked", async () => {
    const h = await makeHarness();
    if (h.auth === undefined) throw new Error("auth required");
    const { ticket } = h.tickets.mint(SESSION_ID, OPERATOR);
    const socket = fakeSocket(
      liveSocketData({
        sessionTokenHash: await h.auth.hashToken(h.token),
        sessionExpiresAt: new Date(Date.now() + 60_000).toISOString(),
      }),
    );
    h.transport.open(socket.ws);
    h.transport.message(socket.ws, JSON.stringify({ type: "auth", ticket }));
    expect(socket.closed).toBeNull();
    await h.auth.deleteSession(h.token);
    expect(socket.closed).toEqual({
      code: LIVE_WS_CLOSE_SESSION_LIFECYCLE,
      reason: "session_revoked",
    });
  });

  test("the sweep closes channels whose session expired", async () => {
    const h = await makeHarness();
    const socket = fakeSocket(
      liveSocketData({
        sessionTokenHash: "hash",
        sessionExpiresAt: new Date(Date.now() - 1_000).toISOString(),
      }),
    );
    h.transport.open(socket.ws);
    const closed = h.transport.sweepExpiredSessions();
    expect(closed).toBe(1);
    expect(socket.closed).toEqual({
      code: LIVE_WS_CLOSE_SESSION_LIFECYCLE,
      reason: "session_expired",
    });
  });

  test("the message path re-checks expiry before serving a frame", async () => {
    const h = await makeHarness();
    const { ticket } = h.tickets.mint(SESSION_ID, OPERATOR);
    const socket = fakeSocket(
      liveSocketData({
        sessionTokenHash: "hash",
        sessionExpiresAt: new Date(Date.now() - 1_000).toISOString(),
      }),
    );
    h.transport.open(socket.ws);
    h.transport.message(socket.ws, JSON.stringify({ type: "auth", ticket }));
    expect(socket.closed).toEqual({
      code: LIVE_WS_CLOSE_SESSION_LIFECYCLE,
      reason: "session_expired",
    });
    expect(h.relayCalls.subscribe).toHaveLength(0);
  });

  test("a Basic upgrade carries no session binding and is never sweep-closed", async () => {
    const h = await makeHarness();
    const socket = fakeSocket(liveSocketData());
    h.transport.open(socket.ws);
    expect(h.transport.sweepExpiredSessions()).toBe(0);
    expect(socket.closed).toBeNull();
  });

  test("the default auth timeout is the documented 5 s", () => {
    expect(LIVE_WS_AUTH_TIMEOUT_MS).toBe(5_000);
  });
});
