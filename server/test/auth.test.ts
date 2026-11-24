import { describe, expect, test } from "bun:test";
import { basicAuth, makeTestServer, useTestServer } from "./helpers";

const ctx = useTestServer();

describe("health and authentication", () => {
  test("GET /api/health is public", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/health`);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true, mock: true });
    expect(response.headers.get("cache-control")).toBe("no-store");
  });

  test("wrong password returns 401 with a JSON error", async () => {
    const response = await ctx.loginAttempt("wrong-password");
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "Incorrect password." });
  });

  test("login returns a session token and no cookie", async () => {
    const response = await ctx.loginAttempt(ctx.password);
    expect(response.status).toBe(200);

    const body = (await response.json()) as {
      token: string;
      user: { name: string; role: string };
      expiresAt: string;
    };
    expect(body.token.length).toBeGreaterThan(20);
    expect(body.user).toEqual({ name: "operator", role: "Administrator" });
    expect(Number.isNaN(Date.parse(body.expiresAt))).toBe(false);

    // The transport is the caller's: the server never sets a browser cookie.
    expect(response.headers.has("set-cookie")).toBe(false);
  });

  test("the session token authenticates as a Bearer", async () => {
    const login = await ctx.loginAttempt(ctx.password);
    const { token } = (await login.json()) as { token: string };

    const response = await fetch(`${ctx.baseUrl}/api/auth/session`, {
      headers: { authorization: `Bearer ${token}` },
    });
    expect(response.status).toBe(200);
    const body = (await response.json()) as { authenticated: boolean; user: { name: string } };
    expect(body.authenticated).toBe(true);
    expect(body.user.name).toBe("operator");
  });

  test("a cookie alone is not a credential", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/session`, {
      headers: { cookie: ctx.cookie },
    });
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "Not authenticated." });
  });

  test("session endpoint returns the authenticated user", async () => {
    const response = await ctx.api("/api/auth/session");
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      authenticated: boolean;
      user: { name: string; role: string };
      expiresAt: string;
    };
    expect(body.authenticated).toBe(true);
    expect(body.user.name).toBe("operator");
    expect(Number.isNaN(Date.parse(body.expiresAt))).toBe(false);
  });

  test("session endpoint rejects anonymous requests", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/session`);
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "Not authenticated." });
  });

  test("HTTP Basic is accepted on API routes", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/session`, {
      headers: { authorization: basicAuth() },
    });
    expect(response.status).toBe(200);
    const body = (await response.json()) as { authenticated: boolean };
    expect(body.authenticated).toBe(true);
  });

  test("logout revokes the Bearer session", async () => {
    const login = await ctx.loginAttempt(ctx.password);
    const { token } = (await login.json()) as { token: string };

    const response = await fetch(`${ctx.baseUrl}/api/auth/logout`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true });
    expect(response.headers.has("set-cookie")).toBe(false);

    const after = await fetch(`${ctx.baseUrl}/api/auth/session`, {
      headers: { authorization: `Bearer ${token}` },
    });
    expect(after.status).toBe(401);
  });

  test("missing password returns 400", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "Password is required." });
  });

  test("malformed JSON returns 400", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{not-json",
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "Expected a JSON request body." });
  });

  test("admin API routes reject anonymous requests", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/enclaves`);
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "Not authenticated." });
  });

  test("the server works with an in-memory database", async () => {
    const memory = await makeTestServer({ dbPath: ":memory:" });
    try {
      await memory.login();
      const response = await memory.api("/api/enclaves");
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual([]);
    } finally {
      await memory.cleanup();
    }
  });
});

describe("login rate limiting", () => {
  test("nine failed attempts in a minute return 429 with Retry-After", async () => {
    const limited = await makeTestServer();

    try {
      for (let attempt = 0; attempt < 8; attempt += 1) {
        const response = await limited.loginAttempt("wrong");
        expect(response.status).toBe(401);
      }

      const blocked = await limited.loginAttempt("wrong");
      expect(blocked.status).toBe(429);
      expect(Number(blocked.headers.get("retry-after"))).toBeGreaterThan(0);
      expect(await blocked.json()).toEqual({
        error: "Too many sign-in attempts. Try again in a minute.",
      });

      const evenCorrect = await limited.loginAttempt(limited.password);
      expect(evenCorrect.status).toBe(429);
    } finally {
      await limited.cleanup();
    }
  });
});

describe("admin route rate limiting", () => {
  // Own server instance: a shared one would poison every later admin request
  // from 127.0.0.1 for the rest of the 60 s window.
  test("failed Basic attempts on an admin route are rate limited (429)", async () => {
    const limited = await makeTestServer();

    try {
      // Adaptive: other checks on this instance may have already recorded
      // failures, so loop until the budget trips instead of a fixed count.
      let blocked: Response | null = null;
      for (let attempt = 0; attempt < 12; attempt += 1) {
        const response = await fetch(`${limited.baseUrl}/api/secrets`, {
          headers: { authorization: basicAuth("definitely-wrong") },
        });
        if (response.status === 429) {
          blocked = response;
          break;
        }
        expect(response.status).toBe(401);
      }

      expect(blocked).not.toBeNull();
      expect(blocked?.headers.has("retry-after")).toBe(true);
      expect(Number(blocked?.headers.get("retry-after"))).toBeGreaterThan(0);
      expect(await blocked?.json()).toEqual({
        error: "Too many failed attempts. Try again in a minute.",
      });
    } finally {
      await limited.cleanup();
    }
  });
});
