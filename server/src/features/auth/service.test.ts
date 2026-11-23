import { describe, expect, test } from "bun:test";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { Auth, parseCookie, SESSION_COOKIE, sessionCookie } from "./service";

describe("auth cookies", () => {
  test("parses a named cookie and ignores the rest", () => {
    const req = new Request("http://localhost/", {
      headers: { cookie: `theme=dark; ${SESSION_COOKIE}=abc%20123; other=1` },
    });
    expect(parseCookie(req, SESSION_COOKIE)).toBe("abc 123");
    expect(parseCookie(req, "missing")).toBeUndefined();
    expect(parseCookie(new Request("http://localhost/"), SESSION_COOKIE)).toBeUndefined();
  });

  test("sets the documented attributes and Secure only behind HTTPS", () => {
    const plain = sessionCookie(new Request("http://localhost/"), "token", 43_200);
    expect(plain).toContain("muzzle_session=token");
    expect(plain).toContain("Path=/");
    expect(plain).toContain("HttpOnly");
    expect(plain).toContain("SameSite=Strict");
    expect(plain).toContain("Max-Age=43200");
    expect(plain).not.toContain("Secure");

    const secure = sessionCookie(new Request("https://localhost/"), "token", 43_200);
    expect(secure).toContain("Secure");

    const cleared = sessionCookie(new Request("http://localhost/"), "", 0);
    expect(cleared).toContain("Max-Age=0");
    expect(cleared).toContain("Expires=Thu, 01 Jan 1970 00:00:00 GMT");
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

  test("persists sessions and accepts Basic credentials", async () => {
    const db = openDatabase(":memory:");
    try {
      const auth = new Auth(db, loadConfig({ password: "secret", dbPath: ":memory:" }, {}));
      const { token, identity } = await auth.createSession();
      expect(identity.user).toEqual({ name: "operator", role: "Administrator" });

      const stored = await auth.sessionFromToken(token);
      expect(stored?.user.name).toBe("operator");

      const basic = Buffer.from("operator:secret").toString("base64");
      const req = new Request("http://localhost/", {
        headers: { authorization: `Basic ${basic}` },
      });
      expect((await auth.sessionFromRequest(req))?.user.role).toBe("Administrator");

      await auth.deleteSession(token);
      expect(await auth.sessionFromToken(token)).toBeUndefined();
    } finally {
      db.close();
    }
  });
});
