import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { join } from "node:path";
import { makeTestServer, type TestContext } from "./helpers";

let ctx: TestContext;

beforeAll(async () => {
  ctx = await makeTestServer();
});

afterAll(async () => {
  await ctx.cleanup();
});

describe("static UI and SPA fallback", () => {
  test("serves index.html for the root and enclave-side routes", async () => {
    const root = await fetch(`${ctx.baseUrl}/`);
    expect(root.status).toBe(200);
    expect(root.headers.get("content-type")).toContain("text/html");
    expect(await root.text()).toContain("SPA-INDEX");

    const route = await fetch(`${ctx.baseUrl}/enclaves/some/deep/route`);
    expect(route.status).toBe(200);
    expect(route.headers.get("content-type")).toContain("text/html");
    expect(await route.text()).toContain("SPA-INDEX");
  });

  test("serves real static assets", async () => {
    const response = await fetch(`${ctx.baseUrl}/assets/app.js`);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("javascript");
    expect(await response.text()).toContain("console.log");
  });

  test("unknown API paths stay JSON 404 and never fall back to the SPA", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/nope`);
    expect(response.status).toBe(404);
    expect(response.headers.get("content-type")).toContain("application/json");
    expect(await response.json()).toEqual({ error: "Not found." });

    const protectedPath = await fetch(`${ctx.baseUrl}/api/enclaves`);
    expect(protectedPath.status).toBe(401);
    expect(await protectedPath.json()).toEqual({ error: "Not authenticated." });
  });

  test("path traversal is rejected", async () => {
    const response = await fetch(`${ctx.baseUrl}/..%2f..%2fetc%2fpasswd`);
    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({ error: "Not found." });
  });

  test("CORS preflight and responses allow the configured origin with credentials", async () => {
    const preflight = await fetch(`${ctx.baseUrl}/api/health`, {
      method: "OPTIONS",
      headers: {
        origin: "http://localhost:5173",
        "access-control-request-method": "GET",
      },
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("access-control-allow-origin")).toBe("http://localhost:5173");
    expect(preflight.headers.get("access-control-allow-credentials")).toBe("true");

    const response = await fetch(`${ctx.baseUrl}/api/health`, {
      headers: { origin: "http://localhost:5173" },
    });
    expect(response.status).toBe(200);
    expect(response.headers.get("access-control-allow-origin")).toBe("http://localhost:5173");
    expect(response.headers.get("access-control-expose-headers")).toBe(
      "Content-Disposition, X-Request-Id",
    );
  });

  test("a missing static directory returns JSON 404", async () => {
    const missing = await makeTestServer({ staticDir: join("/tmp", "muzzle-does-not-exist") });
    try {
      const response = await fetch(`${missing.baseUrl}/enclaves`);
      expect(response.status).toBe(404);
      expect(await response.json()).toEqual({ error: "Not found." });
    } finally {
      await missing.cleanup();
    }
  });
});
