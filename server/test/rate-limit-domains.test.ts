import { describe, expect, test } from "bun:test";
import { SESSION_COOKIE } from "../src/features/auth";
import { basicAuth, closeCodeForExclave, makeTestServer, openExclave } from "./helpers";

/**
 * Rate-limit domain separation (0.10.5 RC-1): auth_login, admin_api_auth,
 * auth_pairing, exclave_mtls_auth and execd_download own independent bounded
 * buckets — a burst in one domain must never lock out another domain from
 * the same client IP.
 */

describe("rate-limit domain separation", () => {
  test("HTTP login failures never block a valid mTLS exclave from the same IP", async () => {
    const ctx = await makeTestServer();
    try {
      await ctx.login();
      // Build the exclave while the admin budget is still clean.
      const built = await ctx.buildMockExclave();

      // Burn the auth_login budget of 127.0.0.1 (every test request shares it).
      for (let attempt = 0; attempt < 8; attempt += 1) {
        const response = await ctx.loginAttempt("wrong-password");
        expect(response.status).toBe(401);
      }
      const ninth = await ctx.loginAttempt("wrong-password");
      expect(ninth.status).toBe(429);

      // The login domain is burned, but the mTLS domain is untouched: a valid
      // exclave certificate from the same IP is still admitted.
      const { connection, welcome } = await openExclave(ctx, built.credentials);
      expect(welcome.type).toBeDefined();
      connection.close();

      // …and so are the admin API and pairing domains.
      const session = await ctx.api("/api/auth/session");
      expect(session.status).toBe(200);
      const pair = await fetch(`${ctx.baseUrl}/api/auth/pair`, {
        method: "POST",
        headers: { authorization: basicAuth(ctx.password) },
      });
      expect(pair.status).toBe(200);
    } finally {
      await ctx.cleanup();
    }
  });

  test("stale-cookie admin probe failures never block mTLS or login", async () => {
    const ctx = await makeTestServer();
    try {
      await ctx.login();
      const built = await ctx.buildMockExclave();

      // Eight stale-cookie probes burn the admin_api_auth domain.
      for (let attempt = 0; attempt < 8; attempt += 1) {
        const response = await fetch(`${ctx.baseUrl}/api/auth/session`, {
          headers: { cookie: `${SESSION_COOKIE}=stale-token-${attempt}` },
        });
        expect(response.status).toBe(401);
      }
      // The admin domain is now burned: even a valid Bearer is 429 for a minute.
      const adminBlocked = await fetch(`${ctx.baseUrl}/api/auth/session`, {
        headers: { authorization: `Bearer ${ctx.token}` },
      });
      expect(adminBlocked.status).toBe(429);

      // …but the mTLS domain still admits the valid exclave from the same IP.
      const { connection, welcome } = await openExclave(ctx, built.credentials);
      expect(welcome.type).toBeDefined();
      connection.close();

      // …and the login domain still answers (401 for a wrong password, not 429).
      const login = await ctx.loginAttempt("wrong-password");
      expect(login.status).toBe(401);
    } finally {
      await ctx.cleanup();
    }
  });

  test("mTLS certificate failures never burn the HTTP admin or login budgets", async () => {
    const ctx = await makeTestServer();
    try {
      await ctx.login();
      const built = await ctx.buildMockExclave();
      // Eight mTLS handshakes without a client certificate burn only the
      // exclave_mtls_auth domain of 127.0.0.1 (invalid_certificate 4401).
      for (let attempt = 0; attempt < 8; attempt += 1) {
        const closed = await closeCodeForExclave(ctx, built.credentials, { noClientCert: true });
        expect(closed.code).toBe(4401);
      }

      // HTTP admin and login are untouched.
      const session = await ctx.api("/api/auth/session");
      expect(session.status).toBe(200);
      const login = await ctx.loginAttempt("wrong-password");
      expect(login.status).toBe(401);
    } finally {
      await ctx.cleanup();
    }
  });

  test("execd download attempts budget their own domain", async () => {
    const ctx = await makeTestServer();
    try {
      await ctx.login();
      for (let attempt = 0; attempt < 8; attempt += 1) {
        const response = await fetch(`${ctx.baseUrl}/api/execd/download`, {
          headers: { authorization: "Bearer not-a-real-token" },
        });
        expect(response.status).toBe(401);
      }
      const ninth = await fetch(`${ctx.baseUrl}/api/execd/download`, {
        headers: { authorization: "Bearer not-a-real-token" },
      });
      expect(ninth.status).toBe(429);

      // The admin API and login domains are untouched.
      const session = await ctx.api("/api/auth/session");
      expect(session.status).toBe(200);
      const login = await ctx.loginAttempt("wrong-password");
      expect(login.status).toBe(401);
    } finally {
      await ctx.cleanup();
    }
  });

  test("the signing-keys fallback budgets invalid download tokens without burning admin", async () => {
    const ctx = await makeTestServer();
    try {
      await ctx.login();
      // Invalid download token, no admin credential: execd_download domain.
      for (let attempt = 0; attempt < 8; attempt += 1) {
        const response = await fetch(`${ctx.baseUrl}/api/sudo/signing-keys`, {
          headers: { authorization: "Bearer expired-download-token" },
        });
        expect(response.status).toBe(401);
      }
      const ninth = await fetch(`${ctx.baseUrl}/api/sudo/signing-keys`, {
        headers: { authorization: "Bearer expired-download-token" },
      });
      expect(ninth.status).toBe(429);

      // The same route with a valid admin Bearer still answers: an admin
      // credential presented here is not a download-token guess, and the
      // burned execd domain does not block valid admin credentials.
      const admin = await fetch(`${ctx.baseUrl}/api/sudo/signing-keys`, {
        headers: { authorization: `Bearer ${ctx.token}` },
      });
      expect(admin.status).toBe(200);

      // And the admin API domain itself was never burned by the token attempts.
      const session = await ctx.api("/api/auth/session");
      expect(session.status).toBe(200);
    } finally {
      await ctx.cleanup();
    }
  });

  test("pairing guess failures never burn the login or admin domains", async () => {
    const ctx = await makeTestServer();
    try {
      await ctx.login();
      for (let attempt = 0; attempt < 5; attempt += 1) {
        const response = await fetch(`${ctx.baseUrl}/api/auth/pair/consume`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ code: "000000" }),
        });
        expect(response.status).toBe(401);
      }
      const sixth = await fetch(`${ctx.baseUrl}/api/auth/pair/consume`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ code: "000000" }),
      });
      expect(sixth.status).toBe(429);

      // Login and admin domains are untouched.
      const login = await ctx.loginAttempt("wrong-password");
      expect(login.status).toBe(401);
      const session = await ctx.api("/api/auth/session");
      expect(session.status).toBe(200);
    } finally {
      await ctx.cleanup();
    }
  });
});
