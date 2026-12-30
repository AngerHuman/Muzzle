import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  DEFAULT_OUTBOUND_MAX_REDIRECTS,
  insecureHttpAllowedByDefault,
  isLinkLocalHost,
  isLoopbackHost,
  OutboundHttpError,
  outboundFetch,
  outboundUrlProblem,
  sha256Hex,
  verifyCachedSha256,
} from "./outbound";

/**
 * T14: the shared outbound HTTP helper — https-only default with the
 * loopback/dev opt-in, manual redirects with per-hop validation, the hard
 * byte cap with incremental SHA-256, the timeout, and the cache re-hash.
 * All fetch-level tests run against a loopback Bun.serve, so no external
 * network is ever touched.
 */

const servers: Bun.Server<undefined>[] = [];

afterEach(() => {
  for (const server of servers.splice(0)) void server.stop(true);
});

function serve(handler: (req: Request) => Response | Promise<Response>): string {
  const server = Bun.serve({ port: 0, fetch: handler });
  servers.push(server);
  return `http://127.0.0.1:${server.port}`;
}

describe("outbound URL policy", () => {
  test("https is always allowed; plain http is refused outside loopback by default", () => {
    expect(outboundUrlProblem(new URL("https://vault.example.com"))).toBeNull();
    expect(outboundUrlProblem(new URL("http://vault.example.com"))).toMatch(/plain http/u);
    expect(outboundUrlProblem(new URL("ftp://vault.example.com"))).toMatch(/http or https/u);
    expect(outboundUrlProblem(new URL("https://user:pw@vault.example.com"))).toMatch(/userinfo/u);
  });

  test("loopback hosts are the explicit local opt-in for plain http", () => {
    expect(isLoopbackHost("localhost")).toBe(true);
    expect(isLoopbackHost("127.0.0.1")).toBe(true);
    expect(isLoopbackHost("127.1.2.3")).toBe(true);
    expect(isLoopbackHost("[::1]")).toBe(true);
    expect(isLoopbackHost("vault.example.com")).toBe(false);
    expect(outboundUrlProblem(new URL("http://localhost:8080"))).toBeNull();
    expect(outboundUrlProblem(new URL("http://127.0.0.1:8080"))).toBeNull();
    expect(outboundUrlProblem(new URL("http://192.168.1.10:8080"))).toMatch(/plain http/u);
  });

  test("the explicit dev/test opt-in allows plain http anywhere", () => {
    expect(
      outboundUrlProblem(new URL("http://vault.example.com"), { allowInsecureHttp: true }),
    ).toBeNull();
  });

  test("the dev/test opt-in mirrors the NODE_ENV gate", () => {
    expect(insecureHttpAllowedByDefault({ NODE_ENV: "production" })).toBe(false);
    expect(insecureHttpAllowedByDefault({ NODE_ENV: "development" })).toBe(true);
    expect(insecureHttpAllowedByDefault({ NODE_ENV: "test" })).toBe(true);
    expect(insecureHttpAllowedByDefault({})).toBe(true);
  });

  test("link-local metadata addresses are identified for hop validation", () => {
    expect(isLinkLocalHost("169.254.169.254")).toBe(true);
    expect(isLinkLocalHost("[fe80::1]")).toBe(true);
    expect(isLinkLocalHost("192.168.1.10")).toBe(false);
  });
});

describe("outboundFetch scheme gate", () => {
  test("plain http to a non-loopback host is refused before any fetch", async () => {
    const promise = outboundFetch("http://vault.example.com/api/sync");
    await expect(promise).rejects.toMatchObject({ code: "insecure_scheme" });
  });

  test("a non-http(s) scheme is refused", async () => {
    await expect(outboundFetch("ftp://vault.example.com/x")).rejects.toMatchObject({
      code: "insecure_scheme",
    });
  });

  test("a relative URL is refused", async () => {
    await expect(outboundFetch("/api/sync")).rejects.toMatchObject({ code: "invalid_url" });
  });

  test("loopback plain http is fetched (the explicit local opt-in)", async () => {
    const base = serve(() => new Response("hello"));
    const res = await outboundFetch(`${base}/x`);
    expect(res.status).toBe(200);
    expect(new TextDecoder().decode(res.body)).toBe("hello");
  });
});

describe("outboundFetch redirects", () => {
  test("a redirect hop that downgrades to plain http is refused", async () => {
    const target = serve(() => new Response("secret"));
    const base = serve(
      () => new Response(null, { status: 302, headers: { location: `${target}/secret` } }),
    );
    // The initial loopback http URL is allowed, but the hop may not silently
    // stay on plain http without the explicit opt-in.
    await expect(outboundFetch(`${base}/start`)).rejects.toMatchObject({
      code: "redirect_rejected",
    });
  });

  test("a redirect hop to a link-local metadata address is refused", async () => {
    const base = serve(
      () =>
        new Response(null, {
          status: 302,
          headers: { location: "http://169.254.169.254/latest/meta-data" },
        }),
    );
    await expect(outboundFetch(`${base}/start`)).rejects.toMatchObject({
      code: "redirect_rejected",
    });
  });

  test("a redirect hop carrying userinfo is refused", async () => {
    const base = serve(
      () =>
        new Response(null, {
          status: 302,
          headers: { location: "https://user:pw@example.com/x" },
        }),
    );
    await expect(outboundFetch(`${base}/start`)).rejects.toMatchObject({
      code: "redirect_rejected",
    });
  });

  test("redirects are followed manually under the explicit opt-in", async () => {
    const target = serve(() => new Response("arrived"));
    const base = serve(
      () => new Response(null, { status: 302, headers: { location: `${target}/final` } }),
    );
    const res = await outboundFetch(`${base}/start`, { allowInsecureHttp: true });
    expect(res.status).toBe(200);
    expect(new TextDecoder().decode(res.body)).toBe("arrived");
    expect(res.url).toBe(`${target}/final`);
  });

  test("the hop count is bounded", async () => {
    const base = serve(() => new Response(null, { status: 302, headers: { location: "/loop" } }));
    await expect(outboundFetch(`${base}/loop`, { allowInsecureHttp: true })).rejects.toMatchObject({
      code: "too_many_redirects",
    });
    expect(DEFAULT_OUTBOUND_MAX_REDIRECTS).toBeGreaterThan(0);
  });

  test("a redirect status without a location is answered as-is", async () => {
    const base = serve(() => new Response("no-location", { status: 302 }));
    const res = await outboundFetch(`${base}/x`);
    expect(res.status).toBe(302);
    expect(new TextDecoder().decode(res.body)).toBe("no-location");
  });

  test("a 303 rewrites a POST to a GET without a body", async () => {
    const seen: { method: string; body: string }[] = [];
    const target = serve(async (req) => {
      seen.push({ method: req.method, body: await req.text() });
      return new Response("ok");
    });
    const base = serve(
      () => new Response(null, { status: 303, headers: { location: `${target}/after` } }),
    );
    const res = await outboundFetch(`${base}/submit`, {
      method: "POST",
      body: "payload",
      allowInsecureHttp: true,
    });
    expect(res.status).toBe(200);
    expect(seen).toEqual([{ method: "GET", body: "" }]);
  });
});

describe("outboundFetch body cap and hashing", () => {
  test("the hard byte cap cuts off an oversized body", async () => {
    const big = new Uint8Array(64 * 1024).fill(1);
    const base = serve(() => new Response(big));
    await expect(outboundFetch(`${base}/big`, { maxBytes: 1024 })).rejects.toMatchObject({
      code: "size",
    });
  });

  test("a body at the cap passes and carries its incremental SHA-256", async () => {
    const payload = new TextEncoder().encode("cap-exact");
    const base = serve(() => new Response(payload));
    const res = await outboundFetch(`${base}/exact`, { maxBytes: payload.length });
    expect(res.body.length).toBe(payload.length);
    expect(res.sha256).toBe(createHash("sha256").update(payload).digest("hex"));
    expect(res.sha256).toBe(sha256Hex(res.body));
  });

  test("a lying content-length does not bypass the streaming cap", async () => {
    const big = new Uint8Array(64 * 1024).fill(2);
    const base = serve(
      () =>
        new Response(big, {
          headers: { "content-length": "8" },
        }),
    );
    await expect(outboundFetch(`${base}/lie`, { maxBytes: 1024 })).rejects.toMatchObject({
      code: "size",
    });
  });
});

describe("outboundFetch timeout and caller abort", () => {
  test("the timeout bounds the exchange", async () => {
    const base = serve(async () => {
      await Bun.sleep(5_000);
      return new Response("late");
    });
    await expect(outboundFetch(`${base}/slow`, { timeoutMs: 50 })).rejects.toMatchObject({
      code: "timeout",
    });
  });

  test("the caller signal aborts the exchange", async () => {
    const base = serve(async () => {
      await Bun.sleep(5_000);
      return new Response("late");
    });
    const controller = new AbortController();
    const pending = outboundFetch(`${base}/slow`, { timeoutMs: 60_000, signal: controller.signal });
    controller.abort();
    await expect(pending).rejects.toMatchObject({ code: "aborted" });
  });

  test("refusals carry the OutboundHttpError type", async () => {
    const error = await outboundFetch("http://vault.example.com/").catch((e: unknown) => e);
    expect(error).toBeInstanceOf(OutboundHttpError);
  });
});

describe("cache re-hash", () => {
  test("a cached body verifies against its content address", () => {
    const bytes = new TextEncoder().encode("cached-artifact");
    const digest = sha256Hex(bytes);
    expect(verifyCachedSha256(bytes, digest)).toBe(true);
  });

  test("a tampered cached body fails the re-hash", () => {
    const bytes = new TextEncoder().encode("cached-artifact");
    const digest = sha256Hex(bytes);
    const tampered = new TextEncoder().encode("cached-artifacT");
    expect(verifyCachedSha256(tampered, digest)).toBe(false);
  });

  test("a malformed expected digest fails closed", () => {
    const bytes = new TextEncoder().encode("cached-artifact");
    expect(verifyCachedSha256(bytes, "not-hex")).toBe(false);
    expect(verifyCachedSha256(bytes, "")).toBe(false);
    expect(verifyCachedSha256(bytes, "AB".repeat(32))).toBe(false);
  });
});
