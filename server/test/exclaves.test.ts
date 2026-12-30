import { describe, expect, test } from "bun:test";
import { PRODUCT_VERSION } from "../src/core/version";
import type { ExclaveRecord } from "../src/features/exclaves";
import type { Stats } from "../src/features/stats";
import { makeTestServer, useTestServer } from "./helpers";

const ctx = useTestServer();

async function build(
  body: Record<string, unknown>,
): Promise<{ response: Response; exclave: ExclaveRecord | undefined }> {
  const response = await ctx.api("/api/exclaves/build", {
    method: "POST",
    body: JSON.stringify(body),
  });
  const exclave =
    response.status === 201
      ? ((await response.json()) as { exclave: ExclaveRecord }).exclave
      : undefined;
  return { response, exclave };
}

describe("exclaves API", () => {
  test("mock build returns a masked exclave and a stored artifact", async () => {
    const built = await ctx.buildMockExclave();
    expect(built.exclave.status).toBe("active");
    expect(built.exclave.token.startsWith("••••••••")).toBe(true);
    expect(built.exclave.token).toHaveLength(16);
    expect(built.exclave.sizeBytes).toBeGreaterThan(0);
    expect(built.exclave.downloads).toBe(0);
    expect(built.fileName).toContain(built.exclave.name);
    // The mTLS private key must never leak into API records.
    expect(JSON.stringify(built.exclave)).not.toContain(built.credentials.clientKey);

    const list = (await (await ctx.api("/api/exclaves")).json()) as ExclaveRecord[];
    expect(Array.isArray(list)).toBe(true);
    const stored = list.find((exclave) => exclave.id === built.exclave.id);
    expect(stored).toBeDefined();
    expect(stored?.downloads).toBe(1);
  });

  test("download streams the artifact, increments downloads and sets Content-Disposition", async () => {
    const built = await ctx.buildMockExclave();
    const response = await ctx.api(`/api/exclaves/${built.exclave.id}/download`);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/octet-stream");
    expect(response.headers.get("content-disposition")).toBe(
      `attachment; filename="${built.fileName}"`,
    );

    const artifact = (await response.json()) as {
      mock: boolean;
      exclave: { id: string; version: string };
      runtime: {
        protocol: string;
        exclaveTcpPort: number;
        clientCert?: string;
        clientKey?: string;
        enrollToken?: string;
        serverCert: string;
      };
    };
    expect(artifact.mock).toBe(true);
    expect(artifact.exclave.id).toBe(built.exclave.id);
    // The manifest names the version a real build would embed, so a mock build
    // never disagrees with the artifact it stands in for.
    expect(artifact.exclave.version).toBe(PRODUCT_VERSION);
    expect(artifact.runtime.protocol).toBe("muzzle-tcp-v2");
    expect(artifact.runtime.exclaveTcpPort).toBe(ctx.tcpPort);
    // 0.10.10 T24b: the default artifact embeds NO private key — only the
    // enrollment token the binary exchanges for a Hub-issued certificate at
    // first run (the legacy client cert/key pair appears only behind
    // MUZZLE_EXCLAVE_LEGACY_EMBED).
    expect(artifact.runtime.clientCert).toBeUndefined();
    expect(artifact.runtime.clientKey).toBeUndefined();
    expect(artifact.runtime.enrollToken?.startsWith("ex_live_")).toBe(true);
    // The enrollment token must never leak into API records either.
    expect(JSON.stringify(built.exclave)).not.toContain(artifact.runtime.enrollToken ?? "");
    expect(artifact.runtime.serverCert).toBe(ctx.serverCert);

    const list = (await (await ctx.api("/api/exclaves")).json()) as ExclaveRecord[];
    const stored = list.find((exclave) => exclave.id === built.exclave.id);
    expect(stored?.downloads).toBe(2);
  });

  test("POST revoke marks the exclave revoked and download returns 410", async () => {
    const built = await ctx.buildMockExclave();
    const response = await ctx.api(`/api/exclaves/${built.exclave.id}/revoke`, { method: "POST" });
    expect(response.status).toBe(200);
    const revoked = (await response.json()) as ExclaveRecord;
    expect(revoked.status).toBe("revoked");
    expect(revoked.revokedAt).toBeDefined();

    const download = await ctx.api(`/api/exclaves/${built.exclave.id}/download`);
    expect(download.status).toBe(410);
    expect(await download.json()).toEqual({
      error: "This exclave has been revoked and cannot be downloaded.",
    });
  });

  test("DELETE removes the row and the artifact; the id is gone afterwards", async () => {
    const built = await ctx.buildMockExclave();
    const id = built.exclave.id;

    const deleted = await ctx.api(`/api/exclaves/${id}`, { method: "DELETE" });
    expect(deleted.status).toBe(204);

    // Hard delete, not revoke: every lookup is 404 now.
    const record = await ctx.api(`/api/exclaves/${id}`);
    expect(record.status).toBe(404);

    const download = await ctx.api(`/api/exclaves/${id}/download`);
    expect(download.status).toBe(404);

    const list = (await (await ctx.api("/api/exclaves")).json()) as { id: string }[];
    expect(list.some((item) => item.id === id)).toBe(false);

    // A deleted exclave releases its name for a rebuild.
    const rebuilt = await ctx.api("/api/exclaves/build", {
      method: "POST",
      body: JSON.stringify({
        name: built.exclave.name,
        baseUrl: "http://127.0.0.1",
        port: 80,
        target: "bun-linux-x64",
      }),
    });
    expect(rebuilt.status).toBe(201);
  });

  test("DELETE on an unknown exclave returns 404", async () => {
    const missing = await ctx.api("/api/exclaves/ex_missing", { method: "DELETE" });
    expect(missing.status).toBe(404);
  });

  test("duplicate names use 409 and invalid build input uses 422", async () => {
    const name = `dupe-${crypto.randomUUID().slice(0, 8)}`;
    const first = await build({
      name,
      baseUrl: "http://127.0.0.1",
      port: 8081,
      target: "bun-linux-x64",
    });
    expect(first.response.status).toBe(201);

    const duplicate = await build({
      name: name.toUpperCase(),
      baseUrl: "http://127.0.0.1",
      port: 8081,
      target: "bun-linux-x64",
    });
    expect(duplicate.response.status).toBe(409);

    // One representative invalid case; the full 422 matrix lives in
    // exclaves/validation.test.ts.
    const badTarget = await build({
      name: `target-${crypto.randomUUID().slice(0, 8)}`,
      baseUrl: "http://127.0.0.1",
      port: 8081,
      target: "mips",
    });
    expect(badTarget.response.status).toBe(422);
  });

  test("a failed real build returns 502 and does not insert an exclave", async () => {
    const failing = await makeTestServer({ buildMock: false, buildScript: "/bin/false" });
    try {
      await failing.login();
      const response = await failing.api("/api/exclaves/build", {
        method: "POST",
        body: JSON.stringify({
          name: "failing-build",
          baseUrl: "http://127.0.0.1",
          port: 8081,
          target: "bun-linux-x64",
        }),
      });
      expect(response.status).toBe(502);
      const body = (await response.json()) as { error: string };
      expect(body.error).toContain("Exclave build failed");

      const list = (await (await failing.api("/api/exclaves")).json()) as ExclaveRecord[];
      expect(list).toEqual([]);
    } finally {
      await failing.cleanup();
    }
  });

  test("build requires authentication", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/exclaves/build`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "anonymous",
        baseUrl: "http://127.0.0.1",
        port: 8081,
        target: "bun-linux-x64",
      }),
    });
    expect(response.status).toBe(401);
  });

  test("GET /api/exclaves/:id returns the same shape as the list", async () => {
    const built = await ctx.buildMockExclave();
    const response = await ctx.api(`/api/exclaves/${built.exclave.id}`);
    expect(response.status).toBe(200);

    const record = (await response.json()) as ExclaveRecord;
    expect(record.id).toBe(built.exclave.id);
    expect(record.name).toBe(built.exclave.name);
    expect(record.token).toBe(built.exclave.token);
    expect(record.status).toBe("active");
    expect(record.connected).toBe(false);
    expect(record.activeSessions).toBe(0);
    expect(record.lastSeenAt).toBeNull();
    expect(record.sizeBytes).toBeGreaterThan(0);
    expect(record.downloads).toBe(1);
  });

  test("GET /api/exclaves/:id returns 404 for an unknown id", async () => {
    const response = await ctx.api("/api/exclaves/ex_missing");
    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({ error: "Exclave not found." });
  });

  test("GET /api/exclaves/:id requires admin auth", async () => {
    const built = await ctx.buildMockExclave();
    const response = await fetch(`${ctx.baseUrl}/api/exclaves/${built.exclave.id}`);
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "Not authenticated." });
  });

  test("GET /api/exclaves/build is 405 with Allow: POST (static beats :id)", async () => {
    // /api/exclaves/build is registered POST-only; a GET must hit that static
    // route (not the parameterised GET /api/exclaves/:id) and come back 405.
    const response = await ctx.api("/api/exclaves/build");
    expect(response.status).toBe(405);
    expect(response.headers.get("allow")).toBe("POST");
  });

  test("stats expose the documented shape", async () => {
    const response = await ctx.api("/api/stats");
    expect(response.status).toBe(200);
    const stats = (await response.json()) as Stats;
    expect(typeof stats.exclaves.total).toBe("number");
  });
});
