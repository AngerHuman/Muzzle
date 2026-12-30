import { describe, expect, test } from "bun:test";
import { loadConfig } from "../src/core/config";
import { cookieName, readCookie } from "../src/core/cookies";
import {
  ipInCidr,
  isLoopbackHost,
  isValidIpOrCidr,
  resolveEdgeContext,
} from "../src/core/http/edge";
import { SESSION_COOKIE } from "../src/features/auth";
import { basicAuth, makeTestServer, useTestServer } from "./helpers";

describe("edge context: CIDR matching (documented IP-math domain)", () => {
  test("IPv4 prefixes match and miss correctly", () => {
    expect(ipInCidr("10.1.2.3", "10.0.0.0/8")).toBe(true);
    expect(ipInCidr("11.1.2.3", "10.0.0.0/8")).toBe(false);
    expect(ipInCidr("192.168.1.5", "192.168.1.0/24")).toBe(true);
    expect(ipInCidr("192.168.2.5", "192.168.1.0/24")).toBe(false);
    expect(ipInCidr("10.0.0.5", "10.0.0.5")).toBe(true);
    expect(ipInCidr("10.0.0.6", "10.0.0.5")).toBe(false);
  });

  test("IPv6 prefixes and IPv4-mapped peers match correctly", () => {
    expect(ipInCidr("::1", "::1/128")).toBe(true);
    expect(ipInCidr("2001:db8::1", "2001:db8::/32")).toBe(true);
    expect(ipInCidr("2001:db9::1", "2001:db8::/32")).toBe(false);
    expect(ipInCidr("::ffff:10.1.2.3", "10.0.0.0/8")).toBe(true);
    expect(ipInCidr("10.1.2.3", "::/0")).toBe(false);
  });

  test("malformed input never matches (fail-closed)", () => {
    expect(ipInCidr("not-an-ip", "10.0.0.0/8")).toBe(false);
    expect(ipInCidr("10.1.2.3", "10.0.0.0/33")).toBe(false);
    expect(ipInCidr("10.1.2.3", "garbage")).toBe(false);
    expect(ipInCidr("10.1.2.3", "10.0.0.0/abc")).toBe(false);
  });

  test("isValidIpOrCidr accepts bare IPs and in-family prefixes only", () => {
    expect(isValidIpOrCidr("10.0.0.1")).toBe(true);
    expect(isValidIpOrCidr("10.0.0.0/8")).toBe(true);
    expect(isValidIpOrCidr("::1")).toBe(true);
    expect(isValidIpOrCidr("2001:db8::/32")).toBe(true);
    expect(isValidIpOrCidr("10.0.0.0/33")).toBe(false);
    expect(isValidIpOrCidr("2001:db8::/129")).toBe(false);
    expect(isValidIpOrCidr("example.com")).toBe(false);
    expect(isValidIpOrCidr("")).toBe(false);
  });

  test("isLoopbackHost recognizes the loopback bind hosts", () => {
    expect(isLoopbackHost("127.0.0.1")).toBe(true);
    expect(isLoopbackHost("127.1.2.3")).toBe(true);
    expect(isLoopbackHost("::1")).toBe(true);
    expect(isLoopbackHost("localhost")).toBe(true);
    expect(isLoopbackHost("0.0.0.0")).toBe(false);
    expect(isLoopbackHost("192.168.1.1")).toBe(false);
  });
});

describe("edge context: forwarded headers are honored only from trusted proxies", () => {
  const req = (headers: Record<string, string>) =>
    new Request("http://internal:8081/api/auth/session", { headers });

  test("an untrusted peer's X-Forwarded-For is ignored (split-brain fix)", () => {
    const edge = resolveEdgeContext(
      req({ "x-forwarded-for": "1.2.3.4", host: "internal:8081" }),
      "203.0.113.9",
      [],
    );
    expect(edge.trusted).toBe(false);
    expect(edge.clientIp).toBe("203.0.113.9");
    expect(edge.peerIp).toBe("203.0.113.9");
  });

  test("a trusted peer's forwarded client IP, proto and host are honored", () => {
    const edge = resolveEdgeContext(
      req({
        "x-forwarded-for": "1.2.3.4, 10.0.0.1",
        "x-forwarded-proto": "https",
        "x-forwarded-host": "public.example",
        host: "internal:8081",
      }),
      "10.0.0.1",
      ["10.0.0.0/8"],
    );
    expect(edge.trusted).toBe(true);
    expect(edge.clientIp).toBe("1.2.3.4");
    expect(edge.secure).toBe(true);
    expect(edge.publicHost).toBe("public.example");
  });

  test("a trusted peer without forwarded headers falls back to the direct values", () => {
    const edge = resolveEdgeContext(req({ host: "internal:8081" }), "10.0.0.1", ["10.0.0.0/8"]);
    expect(edge.trusted).toBe(true);
    expect(edge.clientIp).toBe("10.0.0.1");
    expect(edge.secure).toBe(false);
    expect(edge.publicHost).toBe("internal:8081");
  });

  test("an untrusted peer cannot claim an https hop via X-Forwarded-Proto", () => {
    const edge = resolveEdgeContext(
      req({ "x-forwarded-proto": "https", host: "internal:8081" }),
      "203.0.113.9",
      [],
    );
    expect(edge.secure).toBe(false);
  });

  test("a malformed forwarded entry is not attributed", () => {
    const edge = resolveEdgeContext(
      req({ "x-forwarded-for": "not-an-ip", host: "internal:8081" }),
      "10.0.0.1",
      ["10.0.0.0/8"],
    );
    expect(edge.clientIp).toBe("10.0.0.1");
  });
});

describe("MUZZLE_TRUST_PROXY / MUZZLE_HTTP_HOST config", () => {
  test("absent, off and blank read as trust-nothing", () => {
    expect(loadConfig({}, {}).trustProxy).toEqual([]);
    expect(loadConfig({}, { MUZZLE_TRUST_PROXY: "" }).trustProxy).toEqual([]);
    expect(loadConfig({}, { MUZZLE_TRUST_PROXY: "off" }).trustProxy).toEqual([]);
    expect(loadConfig({}, { MUZZLE_TRUST_PROXY: "false" }).trustProxy).toEqual([]);
    expect(loadConfig({}, { MUZZLE_TRUST_PROXY: "0" }).trustProxy).toEqual([]);
  });

  test("true/1/* trust every peer (explicit opt-in)", () => {
    for (const value of ["true", "1", "*"]) {
      expect(loadConfig({}, { MUZZLE_TRUST_PROXY: value }).trustProxy).toEqual([
        "0.0.0.0/0",
        "::/0",
      ]);
    }
  });

  test("a CSV of IPs/CIDRs is accepted and a malformed entry fails startup", () => {
    expect(
      loadConfig({}, { MUZZLE_TRUST_PROXY: "10.0.0.0/8, 192.168.1.1 ,::1" }).trustProxy,
    ).toEqual(["10.0.0.0/8", "192.168.1.1", "::1"]);
    expect(() => loadConfig({}, { MUZZLE_TRUST_PROXY: "10.0.0.0/33" })).toThrow(
      /MUZZLE_TRUST_PROXY/,
    );
    expect(() => loadConfig({}, { MUZZLE_TRUST_PROXY: "example.com" })).toThrow(
      /MUZZLE_TRUST_PROXY/,
    );
  });

  test("the HTTP bind host defaults to loopback and honors the env override", () => {
    expect(loadConfig({}, {}).host).toBe("127.0.0.1");
    expect(loadConfig({}, { MUZZLE_HTTP_HOST: "0.0.0.0" }).host).toBe("0.0.0.0");
    expect(loadConfig({ host: "::1" }, {}).host).toBe("::1");
  });
});

describe("cookie port rule", () => {
  test("a host with a port never falls back to the unsuffixed cookie", () => {
    const req = new Request("http://localhost:8082/api/auth/session", {
      headers: { host: "localhost:8082", cookie: `${SESSION_COOKIE}=foreign-instance` },
    });
    expect(readCookie(req, SESSION_COOKIE)).toBeUndefined();
  });

  test("a portless host reads the unsuffixed cookie", () => {
    const req = new Request("http://localhost/api/auth/session", {
      headers: { host: "localhost", cookie: `${SESSION_COOKIE}=portless` },
    });
    expect(readCookie(req, SESSION_COOKIE)).toBe("portless");
  });

  test("the port-suffixed name wins over any other instance's cookie", () => {
    const req = new Request("http://localhost:8082/api/auth/session", {
      headers: {
        host: "localhost:8082",
        cookie: `${SESSION_COOKIE}_8081=other; ${SESSION_COOKIE}_8082=mine`,
      },
    });
    expect(cookieName(req, SESSION_COOKIE)).toBe(`${SESSION_COOKIE}_8082`);
    expect(readCookie(req, SESSION_COOKIE)).toBe("mine");
  });
});

describe("edge pipeline over HTTP", () => {
  const ctx = useTestServer({ corsOrigins: ["http://localhost:5173"] });

  test("API JSON responses carry the finalizer security headers and request id", async () => {
    const response = await ctx.api("/api/auth/session");
    expect(response.status).toBe(200);
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
    expect(response.headers.get("x-frame-options")).toBe("DENY");
    expect(response.headers.get("content-security-policy")).toBe("frame-ancestors 'none'");
    expect(response.headers.get("referrer-policy")).toBe("no-referrer");
    expect(response.headers.get("x-request-id")).toBeTruthy();
  });

  test("raw static responses carry the same finalizer headers and the request id", async () => {
    const response = await fetch(`${ctx.baseUrl}/`);
    expect(response.status).toBe(200);
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
    expect(response.headers.get("x-frame-options")).toBe("DENY");
    expect(response.headers.get("content-security-policy")).toBe("frame-ancestors 'none'");
    expect(response.headers.get("referrer-policy")).toBe("no-referrer");
    // Review follow-up on 0ce5a71f: the finalizer runs outside the request
    // ALS store, so the id must be passed explicitly — raw paths included.
    expect(response.headers.get("x-request-id")).toBeTruthy();
  });

  test("a raw new Response from an API route (artifact download) carries x-request-id", async () => {
    const built = await ctx.buildMockExclave();
    const response = await fetch(`${ctx.baseUrl}/api/exclaves/${built.exclave.id}/download`, {
      headers: { authorization: `Bearer ${ctx.token}` },
    });
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/octet-stream");
    expect(response.headers.get("x-request-id")).toBeTruthy();
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
  });

  test("preflight OPTIONS answers carry the finalizer headers and request id", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/session`, {
      method: "OPTIONS",
      headers: { origin: "http://localhost:5173" },
    });
    expect(response.status).toBe(204);
    expect(response.headers.get("x-request-id")).toBeTruthy();
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
  });

  test("a cookie mutation without any Origin is blocked (strict CSRF)", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/logout`, {
      method: "POST",
      headers: { cookie: ctx.cookie },
    });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "Cross-site request blocked." });
  });

  test("a cookie mutation with a form Content-Type is blocked even same-origin", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/logout`, {
      method: "POST",
      headers: {
        cookie: ctx.cookie,
        origin: ctx.baseUrl,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: "x=1",
    });
    expect(response.status).toBe(403);
  });

  test("a body-less same-origin cookie mutation (the browser logout shape) passes", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/logout`, {
      method: "POST",
      headers: { cookie: ctx.cookie, origin: ctx.baseUrl },
    });
    expect(response.status).toBe(200);
    // The session was revoked: re-login for the shared beforeEach flow.
    await ctx.login();
  });

  test("a Bearer mutation without a cookie or Origin is not CSRF-blocked", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/logout`, {
      method: "POST",
      headers: { authorization: `Bearer ${ctx.token}` },
    });
    expect(response.status).toBe(200);
    await ctx.login();
  });

  test("an unsuffixed session cookie is not read back on a port-bearing host", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/auth/session`, {
      headers: { cookie: `${SESSION_COOKIE}=${ctx.token}` },
    });
    expect(response.status).toBe(401);
  });

  test("logout revokes every presented credential and clears both cookie names", async () => {
    // Two live sessions: one presented as the cookie, one as the Bearer.
    const first = await ctx.loginAttempt(ctx.password);
    const { token: cookieToken } = (await first.json()) as { token: string };
    const second = await ctx.loginAttempt(ctx.password);
    const { token: bearerToken } = (await second.json()) as { token: string };

    const port = new URL(ctx.baseUrl).port;
    const response = await fetch(`${ctx.baseUrl}/api/auth/logout`, {
      method: "POST",
      headers: {
        cookie: `${SESSION_COOKIE}_${port}=${cookieToken}`,
        authorization: `Bearer ${bearerToken}`,
        origin: ctx.baseUrl,
      },
    });
    expect(response.status).toBe(200);

    // Both cookie names are cleared: the port-suffixed one and the unsuffixed
    // fallback (two Set-Cookie headers — they cannot be comma-combined).
    const setCookies = response.headers.getSetCookie();
    expect(setCookies.length).toBe(2);
    expect(setCookies.every((value) => value.includes("Max-Age=0"))).toBe(true);
    expect(setCookies.some((value) => value.startsWith(`${SESSION_COOKIE}_${port}=`))).toBe(true);
    expect(setCookies.some((value) => value.startsWith(`${SESSION_COOKIE}=`))).toBe(true);

    // Both presented tokens are revoked, not just the first credential.
    for (const token of [cookieToken, bearerToken]) {
      const after = await fetch(`${ctx.baseUrl}/api/auth/session`, {
        headers: { authorization: `Bearer ${token}` },
      });
      expect(after.status).toBe(401);
    }
    await ctx.login();
  });
});

describe("trusted proxy over HTTP", () => {
  test("forwarded client IPs drive the rate limit only when the peer is trusted", async () => {
    const trusted = await makeTestServer({ trustProxy: ["127.0.0.1"] });
    try {
      // Eight failures attributed to the forwarded IP 1.2.3.4…
      for (let attempt = 0; attempt < 8; attempt += 1) {
        const response = await fetch(`${trusted.baseUrl}/api/auth/login`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-forwarded-for": "1.2.3.4" },
          body: JSON.stringify({ password: "wrong" }),
        });
        expect(response.status).toBe(401);
      }
      // …the ninth from that IP is 429, while another forwarded IP is not.
      const limited = await fetch(`${trusted.baseUrl}/api/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-forwarded-for": "1.2.3.4" },
        body: JSON.stringify({ password: "wrong" }),
      });
      expect(limited.status).toBe(429);
      const otherIp = await fetch(`${trusted.baseUrl}/api/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-forwarded-for": "5.6.7.8" },
        body: JSON.stringify({ password: "wrong" }),
      });
      expect(otherIp.status).toBe(401);
    } finally {
      await trusted.cleanup();
    }

    const untrusted = await makeTestServer();
    try {
      // Without MUZZLE_TRUST_PROXY the rotating header is ignored: every
      // failure lands on the socket peer and the budget exhausts anyway.
      for (let attempt = 0; attempt < 8; attempt += 1) {
        const response = await fetch(`${untrusted.baseUrl}/api/auth/login`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-forwarded-for": `10.9.8.${attempt}`,
          },
          body: JSON.stringify({ password: "wrong" }),
        });
        expect(response.status).toBe(401);
      }
      const limited = await fetch(`${untrusted.baseUrl}/api/auth/login`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-forwarded-for": "10.9.8.99" },
        body: JSON.stringify({ password: "wrong" }),
      });
      expect(limited.status).toBe(429);
    } finally {
      await untrusted.cleanup();
    }
  });

  test("same-origin mutations work through a trusted TLS-terminating proxy", async () => {
    const proxied = await makeTestServer({
      trustProxy: ["127.0.0.1"],
      corsOrigins: [],
    });
    try {
      await proxied.login();
      // The proxy terminates TLS: the request URL is http://127.0.0.1:port but
      // the browser's Origin is https://public.example — honored via the
      // forwarded proto/host because the peer is trusted. The public host
      // carries no port, so the session cookie is the unsuffixed name.
      const response = await fetch(`${proxied.baseUrl}/api/auth/logout`, {
        method: "POST",
        headers: {
          cookie: `${SESSION_COOKIE}=${proxied.token}`,
          origin: "https://public.example",
          "x-forwarded-proto": "https",
          "x-forwarded-host": "public.example",
        },
      });
      expect(response.status).toBe(200);
      // The Secure flag follows the forwarded proto on the cleared cookie.
      expect(response.headers.getSetCookie().every((value) => value.includes("Secure"))).toBe(true);
    } finally {
      await proxied.cleanup();
    }
  });

  test("the same forwarded headers from an untrusted peer stay cross-site", async () => {
    const direct = await makeTestServer({ corsOrigins: [] });
    try {
      await direct.login();
      const port = new URL(direct.baseUrl).port;
      const response = await fetch(`${direct.baseUrl}/api/auth/logout`, {
        method: "POST",
        headers: {
          cookie: `${SESSION_COOKIE}_${port}=${direct.token}`,
          origin: "https://public.example",
          "x-forwarded-proto": "https",
          "x-forwarded-host": "public.example",
        },
      });
      expect(response.status).toBe(403);
    } finally {
      await direct.cleanup();
    }
  });

  test("a redeem through a trusted proxy with the public https origin succeeds", async () => {
    const proxied = await makeTestServer({ trustProxy: ["127.0.0.1"], corsOrigins: [] });
    try {
      const issue = await fetch(`${proxied.baseUrl}/api/auth/pair`, {
        method: "POST",
        headers: { authorization: basicAuth(proxied.password) },
      });
      const { code } = (await issue.json()) as { code: string };

      const redeem = await fetch(`${proxied.baseUrl}/api/auth/pair/redeem`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://public.example",
          "x-forwarded-proto": "https",
          "x-forwarded-host": "public.example",
        },
        body: JSON.stringify({ code }),
      });
      expect(redeem.status).toBe(200);
      expect(redeem.headers.get("set-cookie") ?? "").toContain("Secure");
    } finally {
      await proxied.cleanup();
    }
  });
});
