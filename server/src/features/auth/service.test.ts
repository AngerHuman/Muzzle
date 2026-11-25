import { describe, expect, test } from "bun:test";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { Auth, credentialFromRequest, requireAdmin } from "./service";

function bearer(token: string): Request {
  return new Request("http://localhost/", {
    headers: { authorization: `Bearer ${token}` },
  });
}

function basicRequest(): Request {
  const basic = Buffer.from("operator:secret").toString("base64");
  return new Request("http://localhost/", { headers: { authorization: `Basic ${basic}` } });
}

describe("credential parsing", () => {
  test("parses cookie credentials before Bearer and Basic", () => {
    expect(
      credentialFromRequest(
        new Request("http://localhost/", { headers: { cookie: "muzzle_session=abc" } }),
      ),
    ).toEqual({ kind: "cookie", token: "abc", value: "abc" });
    expect(credentialFromRequest(bearer("abc"))).toEqual({ kind: "bearer", token: "abc" });
    expect(credentialFromRequest(basicRequest())).toEqual({
      kind: "basic",
      username: "operator",
      password: "secret",
    });
  });

  test("ignores malformed headers and other schemes", () => {
    expect(
      credentialFromRequest(
        new Request("http://localhost/", { headers: { authorization: "Bearer   " } }),
      ),
    ).toBeUndefined();
    expect(
      credentialFromRequest(
        new Request("http://localhost/", { headers: { authorization: "Digest abc" } }),
      ),
    ).toBeUndefined();
  });
});

describe("Auth service", () => {
  test("verifies the password in constant time and rate limits per IP", async () => {
    const db = openDatabase(":memory:");
    try {
      const auth = new Auth(db, loadConfig({ password: "secret", dbPath: ":memory:" }, {}));

      expect(await auth.verifyPassword("secret")).toBe(true);
      expect(await auth.verifyPassword("wrong")).toBe(false);

      for (let attempt = 0; attempt < 8; attempt += 1) auth.recordFailure("10.0.0.1");
      expect(auth.rateLimit("10.0.0.1")).toBeGreaterThan(0);
      expect(auth.rateLimit("10.0.0.2")).toBeUndefined();

      auth.clearFailures("10.0.0.1");
      expect(auth.rateLimit("10.0.0.1")).toBeUndefined();
    } finally {
      db.close();
    }
  });

  test("persists sessions and accepts Bearer and Basic credentials", async () => {
    const db = openDatabase(":memory:");
    try {
      const auth = new Auth(db, loadConfig({ password: "secret", dbPath: ":memory:" }, {}));
      const { token, identity } = await auth.createSession();
      expect(identity.user).toEqual({ name: "operator", role: "Administrator" });

      expect((await auth.sessionFromToken(token))?.user.name).toBe("operator");
      expect((await auth.identityFromRequest(bearer(token)))?.user.role).toBe("Administrator");
      expect(auth.sessionTokenFromRequest(bearer(token))).toBe(token);

      expect((await auth.identityFromRequest(basicRequest()))?.user.role).toBe("Administrator");
      // Basic is not a session token and cannot be revoked.
      expect(auth.sessionTokenFromRequest(basicRequest())).toBeUndefined();

      await auth.deleteSession(token);
      expect(await auth.sessionFromToken(token)).toBeUndefined();
      expect(await auth.identityFromRequest(bearer(token))).toBeUndefined();
    } finally {
      db.close();
    }
  });

  test("expired sessions are rejected and pruned", async () => {
    const db = openDatabase(":memory:");
    try {
      const auth = new Auth(db, loadConfig({ password: "secret", dbPath: ":memory:" }, {}));
      const { token } = await auth.createSession();

      db.query("UPDATE admin_sessions SET expires_at = ?").run(
        new Date(Date.now() - 1_000).toISOString(),
      );

      expect(await auth.sessionFromToken(token)).toBeUndefined();
      const rows = db.query("SELECT COUNT(*) AS count FROM admin_sessions").get() as {
        count: number;
      };
      expect(rows.count).toBe(0);
    } finally {
      db.close();
    }
  });

  test("requireAdmin accepts Bearer, rejects cookies, and records failures", async () => {
    const db = openDatabase(":memory:");
    try {
      const auth = new Auth(db, loadConfig({ password: "secret", dbPath: ":memory:" }, {}));

      const cookieOnly = new Request("http://localhost/", {
        headers: { cookie: "muzzle_session=whatever" },
      });
      await expect(requireAdmin(cookieOnly, auth, "10.0.0.9")).rejects.toThrow(
        "Not authenticated.",
      );
      expect(auth.rateLimit("10.0.0.9")).toBeUndefined();

      const { token } = await auth.createSession();
      const identity = await requireAdmin(bearer(token), auth, "10.0.0.10");
      expect(identity.user.name).toBe("operator");
    } finally {
      db.close();
    }
  });

  test("reads the cookie matching the request port and falls back from stale cookies to Bearer", async () => {
    const db = openDatabase(":memory:");
    try {
      const auth = new Auth(db, loadConfig({ password: "secret", dbPath: ":memory:" }, {}));
      const { token } = await auth.createSession();

      const multiPort = new Request("http://localhost:8082/api/auth/session", {
        headers: {
          host: "localhost:8082",
          cookie: `muzzle_session_8081=other-instance; muzzle_session_8082=${token}`,
        },
      });
      const fromPort = await auth.identityFromRequest(multiPort);
      expect(fromPort?.user.name).toBe("operator");

      const staleCookieWithBearer = new Request("http://localhost:8082/api/auth/session", {
        headers: {
          host: "localhost:8082",
          cookie: "muzzle_session_8082=expired-or-bogus",
          authorization: `Bearer ${token}`,
        },
      });
      const fallback = await auth.identityFromRequest(staleCookieWithBearer);
      expect(fallback?.user.name).toBe("operator");
    } finally {
      db.close();
    }
  });
});
