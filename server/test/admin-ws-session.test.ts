import { describe, expect, test } from "bun:test";
import { SESSION_COOKIE } from "../src/features/auth";
import { adminWsUrl, connectWs, cookieHeaders, useTestServer } from "./helpers";

/**
 * Admin WS session lifecycle over a real socket (0.10.5 RC-1): the channel is
 * bound to the authenticating session, so logout closes it immediately
 * (4401 session_revoked) and a reconnect with the revoked cookie is refused.
 */
const ctx = useTestServer({ corsOrigins: ["http://localhost:5173"] });

describe("admin WS session lifecycle", () => {
  test("logout closes the bound admin channel and the reconnect is refused", async () => {
    const port = new URL(ctx.baseUrl).port;
    const admin = connectWs(adminWsUrl(ctx), {
      headers: { ...cookieHeaders(ctx), origin: ctx.baseUrl },
    });
    await admin.opened;
    // The subscription answers with a snapshot.
    await admin.waitFor((message) => (message as { type?: string }).type === "snapshot");

    // Logout over HTTP with the same session cookie (browser shape: Origin,
    // no body).
    const logout = await fetch(`${ctx.baseUrl}/api/auth/logout`, {
      method: "POST",
      headers: { cookie: ctx.cookie, origin: ctx.baseUrl },
    });
    expect(logout.status).toBe(200);

    // The server closes the channel bound to the revoked session.
    const closed = await admin.closed;
    expect(closed.code).toBe(4401);
    expect(closed.reason).toBe("session_revoked");

    // The revoked cookie no longer authenticates anything.
    const session = await fetch(`${ctx.baseUrl}/api/auth/session`, {
      headers: { cookie: ctx.cookie },
    });
    expect(session.status).toBe(401);

    // A reconnect with the revoked cookie is refused at the upgrade.
    const reconnect = connectWs(adminWsUrl(ctx), {
      headers: { cookie: `${SESSION_COOKIE}_${port}=${ctx.token}`, origin: ctx.baseUrl },
    });
    await expect(reconnect.opened).rejects.toThrow();

    // Re-login for the shared beforeEach flow.
    await ctx.login();
  });

  test("a Bearer-bound channel is closed when its token is revoked via logout", async () => {
    const admin = connectWs(adminWsUrl(ctx), {
      headers: { authorization: `Bearer ${ctx.token}` },
    });
    await admin.opened;
    await admin.waitFor((message) => (message as { type?: string }).type === "snapshot");

    // Revoke the bearer token through the logout route (Bearer presentation).
    const logout = await fetch(`${ctx.baseUrl}/api/auth/logout`, {
      method: "POST",
      headers: { authorization: `Bearer ${ctx.token}` },
    });
    expect(logout.status).toBe(200);

    const closed = await admin.closed;
    expect(closed.code).toBe(4401);
    expect(closed.reason).toBe("session_revoked");

    await ctx.login();
  });
});
