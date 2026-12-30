import { describe, expect, test } from "bun:test";
import { PRODUCT_VERSION } from "../src/core/version";
import { basicAuth, makeTestServer, useTestServer } from "./helpers";

const ctx = useTestServer({ corsOrigins: ["http://localhost:5173"] });

describe("health and authentication", () => {
  test("GET /api/health is public and reports the product version", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/health`);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      mock: true,
      // The console shows this value verbatim: it must be the version.txt the
      // Hub was started from, never a constant compiled into the server.
      version: PRODUCT_VERSION,
      commit: "dev",
    });
    expect(response.headers.get("cache-control")).toBe("no-store");
  });

  test("GET /api/health reports MUZZLE_COMMIT as the image commit", async () => {
    const previous = process.env.MUZZLE_COMMIT;
    process.env.MUZZLE_COMMIT = "  abc1234  ";
    try {
      const response = await fetch(`${ctx.baseUrl}/api/health`);
      expect(await response.json()).toMatchObject({ commit: "abc1234" });
    } finally {
      if (previous === undefined) delete process.env.MUZZLE_COMMIT;
      else process.env.MUZZLE_COMMIT = previous;
    }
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

  test("a cookie alone authenticates (the pairing-code path)", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/session`, {
      headers: { cookie: ctx.cookie },
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      authenticated: true,
      user: expect.anything(),
      expiresAt: expect.any(String),
    });
  });

  test("a cross-site mutation with a cookie is blocked before the route", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/secrets`, {
      method: "POST",
      headers: { cookie: ctx.cookie, origin: "https://evil.example" },
      body: JSON.stringify({ name: "x", secret: "y" }),
    });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "Cross-site request blocked." });
  });

  test("a malformed or null Origin header is blocked as cross-site instead of 500", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/secrets`, {
      method: "POST",
      headers: { cookie: ctx.cookie, origin: "null" },
      body: JSON.stringify({ name: "x", secret: "y" }),
    });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "Cross-site request blocked." });
  });

  test("an origin allowlisted in MUZZLE_CORS_ORIGIN passes the CSRF guard", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/logout`, {
      method: "POST",
      headers: { cookie: ctx.cookie, origin: "http://localhost:5173" },
    });
    expect(response.status).toBe(200);

    // The guard is not a blanket pass: a cookie post from any other origin
    // stays blocked (re-login because the logout above revoked the session).
    await ctx.login();
    const blocked = await fetch(`${ctx.baseUrl}/api/auth/logout`, {
      method: "POST",
      headers: { cookie: ctx.cookie, origin: "http://localhost:3000" },
    });
    expect(blocked.status).toBe(403);
    expect(await blocked.json()).toEqual({ error: "Cross-site request blocked." });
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

  test("logout revokes the session and clears the cookie", async () => {
    const login = await ctx.loginAttempt(ctx.password);
    const { token } = (await login.json()) as { token: string };

    const response = await fetch(`${ctx.baseUrl}/api/auth/logout`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true });
    expect(response.headers.get("set-cookie") ?? "").toContain("Max-Age=0");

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

  test("a non-string or empty password returns 400, never 401", async () => {
    for (const password of ["", 0, null, true, ["test"], { value: "test" }]) {
      const response = await fetch(`${ctx.baseUrl}/api/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ password }),
      });
      expect(response.status).toBe(400);
      expect(await response.json()).toEqual({ error: "Password is required." });
    }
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
    const response = await fetch(`${ctx.baseUrl}/api/exclaves`);
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "Not authenticated." });
  });

  test("the server works with an in-memory database", async () => {
    const memory = await makeTestServer({ dbPath: ":memory:" });
    try {
      await memory.login();
      const response = await memory.api("/api/exclaves");
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual([]);
    } finally {
      await memory.cleanup();
    }
  });
});

describe("pairing codes", () => {
  test("issuing a code is an admin action", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/pair`, { method: "POST" });
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "Not authenticated." });
  });

  async function issueCode(): Promise<string> {
    const issue = await fetch(`${ctx.baseUrl}/api/auth/pair`, {
      method: "POST",
      headers: { authorization: basicAuth() },
    });
    expect(issue.status).toBe(200);
    expect(issue.headers.has("set-cookie")).toBe(false);

    const { code, expires_in } = (await issue.json()) as {
      code: string;
      expires_in: number;
    };
    expect(code).toMatch(/^\d{6}$/);
    expect(expires_in).toBe(300);
    return code;
  }

  test("redeem sets an HttpOnly cookie that authenticates the browser", async () => {
    const code = await issueCode();

    // A real browser always sends Origin on a POST; the strict redeem guard
    // (0.10.5 RC-1) requires the non-empty same-origin one.
    const redeem = await fetch(`${ctx.baseUrl}/api/auth/pair/redeem`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: ctx.baseUrl },
      body: JSON.stringify({ code: `${code.slice(0, 3)} ${code.slice(3)}` }),
    });
    expect(redeem.status).toBe(200);

    const setCookie = redeem.headers.get("set-cookie") ?? "";
    expect(setCookie).toContain("HttpOnly");
    expect(setCookie).toContain("SameSite=Lax");
    const browserCookie = setCookie.split(";")[0] ?? "";

    const session = await fetch(`${ctx.baseUrl}/api/auth/session`, {
      headers: { cookie: browserCookie },
    });
    expect(session.status).toBe(200);
    const body = (await session.json()) as { authenticated: boolean; user: { name: string } };
    expect(body.authenticated).toBe(true);
    expect(body.user.name).toBe("operator");

    // Single use: the same code is gone.
    const again = await fetch(`${ctx.baseUrl}/api/auth/pair/redeem`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: ctx.baseUrl },
      body: JSON.stringify({ code }),
    });
    expect(again.status).toBe(401);
    expect(await again.json()).toEqual({ error: "Pairing code is invalid or expired." });
  });

  test("consume returns a session token and no cookie for non-browser clients", async () => {
    const code = await issueCode();

    const redeem = await fetch(`${ctx.baseUrl}/api/auth/pair/consume`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code }),
    });
    expect(redeem.status).toBe(200);
    expect(redeem.headers.has("set-cookie")).toBe(false);

    const body = (await redeem.json()) as { token: string; user: { name: string } };
    expect(body.user.name).toBe("operator");

    const session = await fetch(`${ctx.baseUrl}/api/auth/session`, {
      headers: { authorization: `Bearer ${body.token}` },
    });
    expect(session.status).toBe(200);
  });

  test("unknown codes are rejected without touching the admin budget", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/pair/consume`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code: "000000" }),
    });
    expect(response.status).toBe(401);

    const stillAdmin = await fetch(`${ctx.baseUrl}/api/auth/pair`, {
      method: "POST",
      headers: { authorization: basicAuth() },
    });
    expect(stillAdmin.status).toBe(200);
  });

  test("a missing code returns 400", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/pair/consume`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "Pairing code is required." });
  });

  test("a non-string or empty pairing code returns 400, never 401", async () => {
    for (const code of ["", 0, null, true, ["000000"], { code: "000000" }]) {
      const response = await fetch(`${ctx.baseUrl}/api/auth/pair/consume`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ code }),
      });
      expect(response.status).toBe(400);
      expect(await response.json()).toEqual({ error: "Pairing code is required." });
    }
  });

  test("a cross-origin redeem is blocked (login CSRF)", async () => {
    const code = await issueCode();

    const response = await fetch(`${ctx.baseUrl}/api/auth/pair/redeem`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: "https://evil.example" },
      body: JSON.stringify({ code }),
    });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "Cross-site request blocked." });

    // The code was not spent by the blocked attempt.
    const redeem = await fetch(`${ctx.baseUrl}/api/auth/pair/consume`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code }),
    });
    expect(redeem.status).toBe(200);
  });
});

describe("pairing code rate limiting", () => {
  // Own server instance: failures are budgeted per 127.0.0.1 and would poison
  // the shared server for the rest of the minute.
  test("the sixth bad guess from one IP within a minute gets 429", async () => {
    const limited = await makeTestServer();

    try {
      for (let attempt = 0; attempt < 5; attempt += 1) {
        const response = await fetch(`${limited.baseUrl}/api/auth/pair/consume`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ code: "000000" }),
        });
        expect(response.status).toBe(401);
      }

      const blocked = await fetch(`${limited.baseUrl}/api/auth/pair/consume`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ code: "000000" }),
      });
      expect(blocked.status).toBe(429);
      expect(Number(blocked.headers.get("retry-after"))).toBeGreaterThan(0);
      expect(await blocked.json()).toEqual({
        error: "Too many pairing attempts. Try again in a minute.",
      });
    } finally {
      await limited.cleanup();
    }
  });

  test("a valid code gets 429 while the per-IP budget is tripped (and is not spent)", async () => {
    const limited = await makeTestServer();

    try {
      for (let attempt = 0; attempt < 5; attempt += 1) {
        await fetch(`${limited.baseUrl}/api/auth/pair/consume`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ code: "000000" }),
        });
      }

      const issue = await fetch(`${limited.baseUrl}/api/auth/pair`, {
        method: "POST",
        headers: { authorization: basicAuth() },
      });
      const { code } = (await issue.json()) as { code: string };

      // Per-IP budget is tripped: even the right code waits. The route checks
      // the budget before consume(), so the code stays unspent — the unit test
      // in pairing.test.ts pins that invariant directly on PairingCodes.
      const blocked = await fetch(`${limited.baseUrl}/api/auth/pair/consume`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ code }),
      });
      expect(blocked.status).toBe(429);
      expect(Number(blocked.headers.get("retry-after"))).toBeGreaterThan(0);
    } finally {
      await limited.cleanup();
    }
  });

  test("a rate-limited client gets 429 even with a malformed body (budget checked before parsing)", async () => {
    const limited = await makeTestServer();

    try {
      for (let attempt = 0; attempt < 5; attempt += 1) {
        await fetch(`${limited.baseUrl}/api/auth/pair/consume`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ code: "000000" }),
        });
      }

      const blocked = await fetch(`${limited.baseUrl}/api/auth/pair/consume`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{not-json",
      });
      expect(blocked.status).toBe(429);
      expect(await blocked.json()).toEqual({
        error: "Too many pairing attempts. Try again in a minute.",
      });
    } finally {
      await limited.cleanup();
    }
  });
});

describe("pairing code origin allowlist", () => {
  test("a redeem from a MUZZLE_CORS_ORIGIN origin passes (Vite dev server)", async () => {
    const code = await (async () => {
      const issue = await fetch(`${ctx.baseUrl}/api/auth/pair`, {
        method: "POST",
        headers: { authorization: basicAuth() },
      });
      return ((await issue.json()) as { code: string }).code;
    })();

    // ctx is configured with corsOrigins: ["http://localhost:5173"].
    const response = await fetch(`${ctx.baseUrl}/api/auth/pair/redeem`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: "http://localhost:5173" },
      body: JSON.stringify({ code }),
    });
    expect(response.status).toBe(200);
    expect((response.headers.get("set-cookie") ?? "").includes("HttpOnly")).toBe(true);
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
