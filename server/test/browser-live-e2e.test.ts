/**
 * HITP Phase 1 PR 4: full-server e2e for the operator live-view surfaces
 * through the real app.ts wiring — the admin REST routes (sessions list,
 * live-ticket, claim, release) with real session-cookie auth, real Origin
 * headers and the strict CSRF guards; the /ws/browser/sessions/:id/live
 * channel end to end (upgrade guards, first-frame ticket auth, auth_ok,
 * binary frame receipt, controller input dispatch, takeover_state pushes,
 * session-close teardown); and the /ws/admin takeover events
 * (browser.takeover.updated broadcast + the snapshot activeTakeovers count).
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { decodeLiveFrame } from "@muzzle/protocol/browser-dto";
import { cookieName } from "../src/core/cookies";
import { SESSION_COOKIE } from "../src/features/auth";
import type { BrowserSession } from "../src/features/browser";
import { type FakeNavigator, startFakeNavigator } from "./browser-helpers";
import { TEST_INGRESS_HOST, TEST_INGRESS_PORT, TEST_INGRESS_SPKI_PINS } from "./browser-stack";
import { adminWsUrl, connectWs, makeTestServer, type TestContext, waitFor } from "./helpers";

const NAVIGATOR_TOKEN = "live-e2e-navigator-token";

let navigator: FakeNavigator;
let ctx: TestContext;
let session: BrowserSession;

beforeAll(async () => {
  navigator = await startFakeNavigator(NAVIGATOR_TOKEN);
  ctx = await makeTestServer({
    navigatorUrl: navigator.url,
    navigatorToken: NAVIGATOR_TOKEN,
    browserAllowInsecureNavigator: true,
    browserEgressIngressHost: TEST_INGRESS_HOST,
    browserEgressIngressPort: TEST_INGRESS_PORT,
    browserEgressIngressSpkiPins: TEST_INGRESS_SPKI_PINS,
    browserSessionIdleMs: 600_000,
    browserHealthMs: 60_000,
  });
  await ctx.login();
});

afterAll(async () => {
  await ctx.cleanup();
  await navigator.stop();
});

/** Opens one browser session straight through the exposed service. */
async function openSession(): Promise<BrowserSession> {
  const service = ctx.instance.browserService;
  if (service === null) throw new Error("browser feature not enabled");
  const opened = await service.open("ex_live_e2e", `hub-sess-${crypto.randomUUID()}`);
  return opened.session;
}

/** A cookie-auth API call carrying the browser's same-origin Origin. */
function cookieApi(path: string, init: RequestInit = {}, origin: string | null = ctx.baseUrl) {
  const headers = new Headers(init.headers);
  headers.set("cookie", ctx.cookie);
  if (origin !== null) headers.set("origin", origin);
  if (init.body && !headers.has("content-type")) {
    headers.set("content-type", "application/json");
  }
  return fetch(`${ctx.baseUrl}${path}`, { ...init, headers });
}

/** A raw upgrade-shaped fetch: refusals answer their HTTP status directly. */
function rawUpgrade(path: string, headers: Record<string, string>): Promise<Response> {
  return fetch(`${ctx.baseUrl}${path}`, {
    headers: {
      ...headers,
      connection: "Upgrade",
      upgrade: "websocket",
      "sec-websocket-version": "13",
      "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==",
    },
  });
}

interface LiveWsClient {
  ws: WebSocket;
  json: unknown[];
  binary: Uint8Array[];
  opened: Promise<void>;
  closed: Promise<{ code: number; reason: string }>;
  send(payload: unknown): void;
  waitForJson(predicate: (message: unknown) => boolean, timeoutMs?: number): Promise<unknown>;
  waitForBinary(timeoutMs?: number): Promise<Uint8Array>;
  close(): void;
}

/** A live-channel WS client that keeps binary frames as raw bytes. */
function connectLiveWs(path: string, headers: Record<string, string>): LiveWsClient {
  const ws = new WebSocket(`${ctx.wsUrl}${path}`, { headers });
  ws.binaryType = "arraybuffer";
  const json: unknown[] = [];
  const binary: Uint8Array[] = [];
  let resolveOpened: () => void = () => {};
  let rejectOpened: (error: Error) => void = () => {};
  let resolveClosed: (value: { code: number; reason: string }) => void = () => {};
  const opened = new Promise<void>((resolve, reject) => {
    resolveOpened = resolve;
    rejectOpened = reject;
  });
  const closed = new Promise<{ code: number; reason: string }>((resolve) => {
    resolveClosed = resolve;
  });
  ws.addEventListener("open", () => resolveOpened());
  ws.addEventListener("error", () => rejectOpened(new Error("live WS error")));
  ws.addEventListener("message", (event) => {
    if (typeof event.data === "string") {
      try {
        json.push(JSON.parse(event.data));
      } catch {
        json.push(event.data);
      }
    } else {
      binary.push(new Uint8Array(event.data as ArrayBuffer));
    }
  });
  ws.addEventListener("close", (event) =>
    resolveClosed({ code: event.code, reason: event.reason }),
  );
  const client: LiveWsClient = {
    ws,
    json,
    binary,
    opened,
    closed,
    send: (payload) => ws.send(JSON.stringify(payload)),
    waitForJson: async (predicate, timeoutMs = 5_000) => {
      const started = Date.now();
      while (Date.now() - started < timeoutMs) {
        const found = json.find(predicate);
        if (found !== undefined) return found;
        await Bun.sleep(5);
      }
      throw new Error(`timed out waiting for live WS json: ${JSON.stringify(json)}`);
    },
    waitForBinary: async (timeoutMs = 5_000) => {
      const started = Date.now();
      while (Date.now() - started < timeoutMs) {
        const found = binary[0];
        if (found !== undefined) return found;
        await Bun.sleep(5);
      }
      throw new Error("timed out waiting for a binary live frame");
    },
    close: () => ws.close(1000, "done"),
  };
  return client;
}

function liveCookieHeaders(): Record<string, string> {
  return { cookie: ctx.cookie, origin: ctx.baseUrl };
}

async function mintTicket(sessionId: string): Promise<{ ticket: string; expiresAt: string }> {
  const response = await cookieApi(`/api/browser/sessions/${sessionId}/live-ticket`, {
    method: "POST",
    body: "{}",
  });
  expect(response.status).toBe(200);
  return (await response.json()) as { ticket: string; expiresAt: string };
}

describe("browser live REST: sessions list", () => {
  test("GET /api/browser/sessions answers the safe projection only", async () => {
    session = await openSession();
    const response = await cookieApi("/api/browser/sessions");
    expect(response.status).toBe(200);
    const body = (await response.json()) as { sessions: Array<Record<string, unknown>> };
    const entry = body.sessions.find((s) => s.sessionId === session.sessionId);
    expect(entry).toBeDefined();
    if (entry === undefined) return;
    // Safe metadata only: no grant material, no hub binding, no lease ids.
    expect(Object.keys(entry).sort()).toEqual(
      [
        "createdAt",
        "exclaveId",
        "grantExpiresAt",
        "sessionId",
        "status",
        "takeover",
        "urlHost",
      ].sort(),
    );
    expect(entry.status).toBe("active");
    expect(entry.exclaveId).toBe("ex_live_e2e");
    expect(entry.urlHost).toBeNull();
    const takeover = entry.takeover as Record<string, unknown>;
    expect(Object.keys(takeover).sort()).toEqual(
      ["claimedBy", "expiresAt", "operationId", "reason", "status", "viewerCount"].sort(),
    );
    expect(takeover.status).toBe("none");
    expect(takeover.viewerCount).toBe(0);
    // The exact-keys assertions above are the leak guarantee: no grant
    // material, hub binding, lease id or token field rides the projection.
  });

  test("the list requires admin auth", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/browser/sessions`);
    expect(response.status).toBe(401);
  });

  test("the viewerCount tracks live subscribers through the relay accessor", async () => {
    const { ticket } = await mintTicket(session.sessionId);
    const client = connectLiveWs(
      `/ws/browser/sessions/${session.sessionId}/live`,
      liveCookieHeaders(),
    );
    await client.opened;
    client.send({ type: "auth", ticket });
    await client.waitForJson((m) => (m as { type?: string }).type === "auth_ok");
    await waitFor(async () => {
      const response = await cookieApi("/api/browser/sessions");
      const body = (await response.json()) as {
        sessions: Array<{ sessionId: string; takeover: { viewerCount: number } }>;
      };
      const entry = body.sessions.find((s) => s.sessionId === session.sessionId);
      return entry?.takeover.viewerCount === 1;
    }, 3_000);
    client.close();
    await client.closed;
  });
});

describe("browser live REST: live-ticket", () => {
  test("mints a 256-bit single-use ticket with an ISO expiry", async () => {
    const minted = await mintTicket(session.sessionId);
    expect(minted.ticket).toMatch(/^[0-9a-f]{64}$/);
    expect(Date.parse(minted.expiresAt)).toBeGreaterThan(Date.now());
  });

  test("an unknown session is 404", async () => {
    const response = await cookieApi("/api/browser/sessions/bs_unknown/live-ticket", {
      method: "POST",
      body: "{}",
    });
    expect(response.status).toBe(404);
  });

  test("a cookie mutation without an Origin is refused 403 (strict CSRF)", async () => {
    const response = await cookieApi(
      `/api/browser/sessions/${session.sessionId}/live-ticket`,
      { method: "POST", body: "{}" },
      null,
    );
    expect(response.status).toBe(403);
  });

  test("a cookie mutation with a cross Origin is refused 403", async () => {
    const response = await cookieApi(
      `/api/browser/sessions/${session.sessionId}/live-ticket`,
      { method: "POST", body: "{}" },
      "https://evil.example",
    );
    expect(response.status).toBe(403);
  });

  test("a cookie mutation with a text/plain body is refused 403 (form CSRF shape)", async () => {
    const response = await fetch(
      `${ctx.baseUrl}/api/browser/sessions/${session.sessionId}/live-ticket`,
      {
        method: "POST",
        headers: {
          cookie: ctx.cookie,
          origin: ctx.baseUrl,
          "content-type": "text/plain",
        },
        body: "{}",
      },
    );
    expect(response.status).toBe(403);
  });

  test("a Bearer mutation without a cookie skips the Origin check (tools path)", async () => {
    const response = await fetch(
      `${ctx.baseUrl}/api/browser/sessions/${session.sessionId}/live-ticket`,
      {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.token}`, "content-type": "application/json" },
        body: "{}",
      },
    );
    expect(response.status).toBe(200);
  });

  test("a non-administrator session is denied 403 by authorizeSessionAccess", async () => {
    const auth = ctx.instance.auth;
    const viewerToken = "viewer-e2e-token";
    const viewerHash = await auth.hashToken(viewerToken);
    ctx.instance.db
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
    const viewerCookie = `${cookieName(new Request(ctx.baseUrl), SESSION_COOKIE)}=${viewerToken}`;
    const response = await fetch(
      `${ctx.baseUrl}/api/browser/sessions/${session.sessionId}/live-ticket`,
      {
        method: "POST",
        headers: {
          cookie: viewerCookie,
          origin: ctx.baseUrl,
          "content-type": "application/json",
        },
        body: "{}",
      },
    );
    expect(response.status).toBe(403);
  });

  test("a body with smuggled fields is refused 422 (strict DTO)", async () => {
    const response = await cookieApi(`/api/browser/sessions/${session.sessionId}/live-ticket`, {
      method: "POST",
      body: JSON.stringify({ role: "admin" }),
    });
    expect(response.status).toBe(422);
  });
});

describe("browser live REST: claim and release", () => {
  test("claim answers the lease and projection; a second claim conflicts 409", async () => {
    const claimResponse = await cookieApi(
      `/api/browser/sessions/${session.sessionId}/takeover/claim`,
      { method: "POST", body: "{}" },
    );
    expect(claimResponse.status).toBe(200);
    const claim = (await claimResponse.json()) as Record<string, unknown>;
    expect(claim.status).toBe("active");
    expect(claim.leaseId).toMatch(/^lse_[0-9a-f]{32}$/);
    expect(claim.operationId).toBeNull();
    expect(typeof claim.expiresAt).toBe("string");
    expect(claim.claimedBy).toBe("operator");
    const takeover = claim.takeover as Record<string, unknown>;
    expect(takeover.status).toBe("active");

    const second = await cookieApi(`/api/browser/sessions/${session.sessionId}/takeover/claim`, {
      method: "POST",
      body: "{}",
    });
    expect(second.status).toBe(409);
    const conflict = (await second.json()) as Record<string, unknown>;
    expect(conflict.error).toBe("takeover_already_claimed");

    // Release answers ok + projection; a replay conflicts 409 structured.
    const releaseResponse = await cookieApi(
      `/api/browser/sessions/${session.sessionId}/takeover/release`,
      { method: "POST", body: JSON.stringify({ leaseId: claim.leaseId }) },
    );
    expect(releaseResponse.status).toBe(200);
    const released = (await releaseResponse.json()) as Record<string, unknown>;
    expect(released.ok).toBe(true);
    expect(released.released).toBe(true);
    expect((released.takeover as Record<string, unknown>).status).toBe("none");

    const replay = await cookieApi(`/api/browser/sessions/${session.sessionId}/takeover/release`, {
      method: "POST",
      body: JSON.stringify({ leaseId: claim.leaseId }),
    });
    expect(replay.status).toBe(409);
    expect(((await replay.json()) as Record<string, unknown>).error).toBe("takeover_not_active");
  });

  test("claim on an unknown session is 404", async () => {
    const response = await cookieApi("/api/browser/sessions/bs_unknown/takeover/claim", {
      method: "POST",
      body: "{}",
    });
    expect(response.status).toBe(404);
  });

  test("release with a malformed leaseId is 422 (DTO validation)", async () => {
    const response = await cookieApi(
      `/api/browser/sessions/${session.sessionId}/takeover/release`,
      { method: "POST", body: JSON.stringify({ leaseId: "not-a-lease" }) },
    );
    expect(response.status).toBe(422);
  });

  test("release naming another session's lease is a structured 409, never a cross-session release", async () => {
    const other = await openSession();
    const claimResponse = await cookieApi(
      `/api/browser/sessions/${other.sessionId}/takeover/claim`,
      {
        method: "POST",
        body: "{}",
      },
    );
    const claim = (await claimResponse.json()) as { leaseId: string };
    const response = await cookieApi(
      `/api/browser/sessions/${session.sessionId}/takeover/release`,
      { method: "POST", body: JSON.stringify({ leaseId: claim.leaseId }) },
    );
    expect(response.status).toBe(409);
    expect(((await response.json()) as Record<string, unknown>).error).toBe("takeover_not_active");
    // The other session's lease is untouched.
    const stillActive = ctx.instance.browserService?.getTakeover(other.sessionId);
    expect(stillActive?.status).toBe("active");
    await cookieApi(`/api/browser/sessions/${other.sessionId}/takeover/release`, {
      method: "POST",
      body: JSON.stringify({ leaseId: claim.leaseId }),
    });
  });
});

describe("browser live WS: end to end through the app wiring", () => {
  test("the upgrade gate: 401 unauth, 403 cookie without Origin, 404 unknown session", async () => {
    const path = `/ws/browser/sessions/${session.sessionId}/live`;
    const unauth = await rawUpgrade(path, {});
    expect(unauth.status).toBe(401);
    const noOrigin = await rawUpgrade(path, { cookie: ctx.cookie });
    expect(noOrigin.status).toBe(403);
    const crossOrigin = await rawUpgrade(path, {
      cookie: ctx.cookie,
      origin: "https://evil.example",
    });
    expect(crossOrigin.status).toBe(403);
    const unknown = await rawUpgrade("/ws/browser/sessions/bs_unknown/live", {
      cookie: ctx.cookie,
      origin: ctx.baseUrl,
    });
    expect(unknown.status).toBe(404);
  });

  test("a viewer authenticates with the first-frame ticket and receives binary frames", async () => {
    const { ticket } = await mintTicket(session.sessionId);
    const client = connectLiveWs(
      `/ws/browser/sessions/${session.sessionId}/live`,
      liveCookieHeaders(),
    );
    await client.opened;
    client.send({ type: "auth", ticket });
    const authOk = (await client.waitForJson(
      (m) => (m as { type?: string }).type === "auth_ok",
    )) as Record<string, unknown>;
    expect(authOk.role).toBe("viewer");
    expect(authOk.takeover).toBeDefined();

    // The relay capture loop delivers a binary frame: 12-byte header + JPEG.
    const frame = decodeLiveFrame(await client.waitForBinary(8_000));
    expect(frame.header.seq).toBeGreaterThanOrEqual(1);
    expect(frame.header.width).toBe(800);
    expect(frame.header.height).toBe(600);
    expect(frame.jpeg.length).toBeGreaterThan(0);
    expect(new TextDecoder().decode(frame.jpeg)).toBe("fake-jpeg-frame");
    client.close();
    await client.closed;
  });

  test("a bad ticket closes 4001; a replayed ticket closes 4001", async () => {
    const bad = connectLiveWs(
      `/ws/browser/sessions/${session.sessionId}/live`,
      liveCookieHeaders(),
    );
    await bad.opened;
    bad.send({ type: "auth", ticket: "0".repeat(64) });
    const badClosed = await bad.closed;
    expect(badClosed.code).toBe(4001);

    const { ticket } = await mintTicket(session.sessionId);
    const first = connectLiveWs(
      `/ws/browser/sessions/${session.sessionId}/live`,
      liveCookieHeaders(),
    );
    await first.opened;
    first.send({ type: "auth", ticket });
    await first.waitForJson((m) => (m as { type?: string }).type === "auth_ok");
    const second = connectLiveWs(
      `/ws/browser/sessions/${session.sessionId}/live`,
      liveCookieHeaders(),
    );
    await second.opened;
    second.send({ type: "auth", ticket });
    const replayClosed = await second.closed;
    expect(replayClosed.code).toBe(4001);
    first.close();
    await first.closed;
  });

  test("the controller claims the lease, dispatches input and receives takeover_state on release", async () => {
    // Claim through REST, then reconnect the live channel as the controller.
    const claimResponse = await cookieApi(
      `/api/browser/sessions/${session.sessionId}/takeover/claim`,
      { method: "POST", body: "{}" },
    );
    expect(claimResponse.status).toBe(200);
    const claim = (await claimResponse.json()) as { leaseId: string };
    const { ticket } = await mintTicket(session.sessionId);
    const client = connectLiveWs(
      `/ws/browser/sessions/${session.sessionId}/live`,
      liveCookieHeaders(),
    );
    await client.opened;
    client.send({ type: "auth", ticket, leaseId: claim.leaseId });
    const authOk = (await client.waitForJson(
      (m) => (m as { type?: string }).type === "auth_ok",
    )) as Record<string, unknown>;
    expect(authOk.role).toBe("controller");

    // Operator input flows through the relay to the navigator.
    client.send({
      type: "input",
      leaseId: claim.leaseId,
      event: { action: "click", x: 12, y: 34 },
    });
    await waitFor(() => navigator.operatorInputBodies.length >= 1, 5_000);
    expect(navigator.operatorInputBodies[0]?.event.action).toBe("click");

    // Releasing through REST pushes takeover_state to the live subscribers.
    const releaseResponse = await cookieApi(
      `/api/browser/sessions/${session.sessionId}/takeover/release`,
      { method: "POST", body: JSON.stringify({ leaseId: claim.leaseId }) },
    );
    expect(releaseResponse.status).toBe(200);
    const state = (await client.waitForJson(
      (m) => (m as { type?: string }).type === "takeover_state",
    )) as Record<string, unknown>;
    expect((state.takeover as Record<string, unknown>).status).toBe("none");
    client.close();
    await client.closed;
  });

  test("a viewer input is refused with a structured error frame", async () => {
    const { ticket } = await mintTicket(session.sessionId);
    const client = connectLiveWs(
      `/ws/browser/sessions/${session.sessionId}/live`,
      liveCookieHeaders(),
    );
    await client.opened;
    client.send({ type: "auth", ticket });
    await client.waitForJson((m) => (m as { type?: string }).type === "auth_ok");
    client.send({
      type: "input",
      leaseId: "lse_0123456789abcdef0123456789abcdef",
      event: { action: "click", x: 1, y: 1 },
    });
    const error = (await client.waitForJson(
      (m) => (m as { type?: string }).type === "error",
    )) as Record<string, unknown>;
    expect(error.code).toBe("not_controller");
    client.close();
    await client.closed;
  });

  test("closing the browser session closes the live socket 4004", async () => {
    const { ticket } = await mintTicket(session.sessionId);
    const client = connectLiveWs(
      `/ws/browser/sessions/${session.sessionId}/live`,
      liveCookieHeaders(),
    );
    await client.opened;
    client.send({ type: "auth", ticket });
    await client.waitForJson((m) => (m as { type?: string }).type === "auth_ok");
    const service = ctx.instance.browserService;
    if (service === null) throw new Error("browser feature not enabled");
    await service.close(session.sessionId, "e2e test close");
    const closed = await client.closed;
    expect(closed.code).toBe(4004);
    expect(closed.reason).toBe("session_closed");
    // The closed session left the sessions list.
    const list = await cookieApi("/api/browser/sessions");
    const body = (await list.json()) as { sessions: Array<{ sessionId: string }> };
    expect(body.sessions.find((s) => s.sessionId === session.sessionId)).toBeUndefined();
  });
});

describe("browser live admin events: browser.takeover.updated + snapshot count", () => {
  test("takeover transitions broadcast compact payloads and the snapshot carries activeTakeovers", async () => {
    const fresh = await openSession();
    const admin = connectWs(adminWsUrl(ctx), {
      headers: { cookie: ctx.cookie, origin: ctx.baseUrl },
    });
    await admin.opened;
    const snapshot = (await admin.waitFor(
      (m) => (m as { type?: string }).type === "snapshot",
    )) as Record<string, unknown>;
    expect(snapshot.activeTakeovers).toBe(0);

    // Claim through REST: the admin channel receives browser.takeover.updated.
    const claimResponse = await cookieApi(
      `/api/browser/sessions/${fresh.sessionId}/takeover/claim`,
      { method: "POST", body: "{}" },
    );
    expect(claimResponse.status).toBe(200);
    const claim = (await claimResponse.json()) as { leaseId: string };
    const event = (await admin.waitFor(
      (m) => (m as { type?: string }).type === "browser.takeover.updated",
      5_000,
    )) as Record<string, unknown>;
    const takeover = event.takeover as Record<string, unknown>;
    expect(takeover.sessionId).toBe(fresh.sessionId);
    expect(takeover.status).toBe("active");
    expect(takeover.operationId).toBeNull();
    expect(takeover.claimedBy).toBe("operator");
    expect(typeof takeover.expiresAt).toBe("string");
    // Compact and lease-free: no leaseId key, far below the 64 KiB cap.
    expect(Object.keys(takeover).sort()).toEqual(
      ["claimedBy", "expiresAt", "operationId", "reason", "sessionId", "status"].sort(),
    );
    expect(JSON.stringify(event).length).toBeLessThan(65_536);

    // A fresh admin channel's snapshot carries the active count.
    const admin2 = connectWs(adminWsUrl(ctx), {
      headers: { cookie: ctx.cookie, origin: ctx.baseUrl },
    });
    await admin2.opened;
    const snapshot2 = (await admin2.waitFor(
      (m) => (m as { type?: string }).type === "snapshot",
    )) as Record<string, unknown>;
    expect(snapshot2.activeTakeovers).toBe(1);
    admin2.close();
    await admin2.closed;

    // Release: the event broadcast returns to status none and the count to 0.
    await cookieApi(`/api/browser/sessions/${fresh.sessionId}/takeover/release`, {
      method: "POST",
      body: JSON.stringify({ leaseId: claim.leaseId }),
    });
    const released = (await admin.waitFor(
      (m) =>
        (m as { type?: string }).type === "browser.takeover.updated" &&
        (m as { takeover?: { status?: string } }).takeover?.status === "none",
      5_000,
    )) as Record<string, unknown>;
    expect((released.takeover as Record<string, unknown>).status).toBe("none");
    const admin3 = connectWs(adminWsUrl(ctx), {
      headers: { cookie: ctx.cookie, origin: ctx.baseUrl },
    });
    await admin3.opened;
    const snapshot3 = (await admin3.waitFor(
      (m) => (m as { type?: string }).type === "snapshot",
    )) as Record<string, unknown>;
    expect(snapshot3.activeTakeovers).toBe(0);
    admin3.close();
    await admin3.closed;
    admin.close();
    await admin.closed;
  });
});
