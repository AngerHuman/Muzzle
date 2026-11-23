import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import type { EnclaveRecord } from "../src/features/enclaves";
import type { Stats } from "../src/features/stats";
import { makeTestServer, type TestContext } from "./helpers";

let ctx: TestContext;

beforeAll(async () => {
  ctx = await makeTestServer();
});

afterAll(async () => {
  await ctx.cleanup();
});

beforeEach(async () => {
  await ctx.login();
});

async function build(
  body: Record<string, unknown>,
): Promise<{ response: Response; enclave: EnclaveRecord | undefined }> {
  const response = await ctx.api("/api/enclaves/build", {
    method: "POST",
    body: JSON.stringify(body),
  });
  const enclave =
    response.status === 201
      ? ((await response.json()) as { enclave: EnclaveRecord }).enclave
      : undefined;
  return { response, enclave };
}

describe("enclaves API", () => {
  test("GET /api/enclaves returns an array", async () => {
    const response = await ctx.api("/api/enclaves");
    expect(response.status).toBe(200);
    expect(Array.isArray(await response.json())).toBe(true);
  });

  test("mock build returns a masked enclave and a stored artifact", async () => {
    const built = await ctx.buildMockEnclave();
    expect(built.enclave.status).toBe("active");
    expect(built.enclave.token.startsWith("••••••••")).toBe(true);
    expect(built.enclave.token).toHaveLength(16);
    expect(built.enclave.token).not.toContain(built.token);
    expect(built.token.startsWith("ag_live_")).toBe(true);
    expect(built.enclave.sizeBytes).toBeGreaterThan(0);
    expect(built.enclave.downloads).toBe(0);
    expect(built.fileName).toContain(built.enclave.name);
    expect(built.fileName.endsWith(built.token.slice(-8))).toBe(true);
    expect(JSON.stringify(built.enclave)).not.toContain(built.token);

    const list = (await (await ctx.api("/api/enclaves")).json()) as EnclaveRecord[];
    expect(Array.isArray(list)).toBe(true);
    const stored = list.find((enclave) => enclave.id === built.enclave.id);
    expect(stored).toBeDefined();
    expect(stored?.downloads).toBe(1);
  });

  test("download streams the artifact, increments downloads and sets Content-Disposition", async () => {
    const built = await ctx.buildMockEnclave();
    const response = await ctx.api(`/api/enclaves/${built.enclave.id}/download`);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/octet-stream");
    expect(response.headers.get("content-disposition")).toBe(
      `attachment; filename="${built.fileName}"`,
    );

    const artifact = (await response.json()) as {
      mock: boolean;
      enclave: { id: string };
      runtime: { token: string; tokenEmbedded: boolean };
    };
    expect(artifact.mock).toBe(true);
    expect(artifact.enclave.id).toBe(built.enclave.id);
    expect(artifact.runtime.token).toBe(built.token);
    expect(artifact.runtime.tokenEmbedded).toBe(true);

    const list = (await (await ctx.api("/api/enclaves")).json()) as EnclaveRecord[];
    const stored = list.find((enclave) => enclave.id === built.enclave.id);
    expect(stored?.downloads).toBe(2);
  });

  test("POST revoke marks the enclave revoked and download returns 410", async () => {
    const built = await ctx.buildMockEnclave();
    const response = await ctx.api(`/api/enclaves/${built.enclave.id}/revoke`, { method: "POST" });
    expect(response.status).toBe(200);
    const revoked = (await response.json()) as EnclaveRecord;
    expect(revoked.status).toBe("revoked");
    expect(revoked.revokedAt).toBeDefined();

    const download = await ctx.api(`/api/enclaves/${built.enclave.id}/download`);
    expect(download.status).toBe(410);
    expect(await download.json()).toEqual({
      error: "This enclave has been revoked and cannot be downloaded.",
    });
  });

  test("DELETE revokes with 204 and unknown enclaves return 404", async () => {
    const built = await ctx.buildMockEnclave();
    const deleted = await ctx.api(`/api/enclaves/${built.enclave.id}`, { method: "DELETE" });
    expect(deleted.status).toBe(204);

    const download = await ctx.api(`/api/enclaves/${built.enclave.id}/download`);
    expect(download.status).toBe(410);

    const missing = await ctx.api("/api/enclaves/cl_missing/download");
    expect(missing.status).toBe(404);
  });

  test("enclave validation and duplicate names use 422/409", async () => {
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

    const badName = await build({
      name: "a",
      baseUrl: "http://127.0.0.1",
      port: 8081,
      target: "bun-linux-x64",
    });
    expect(badName.response.status).toBe(422);

    const badTarget = await build({
      name: `target-${crypto.randomUUID().slice(0, 8)}`,
      baseUrl: "http://127.0.0.1",
      port: 8081,
      target: "mips",
    });
    expect(badTarget.response.status).toBe(422);

    const badPort = await build({
      name: `port-${crypto.randomUUID().slice(0, 8)}`,
      baseUrl: "http://127.0.0.1",
      port: 0,
      target: "bun-linux-x64",
    });
    expect(badPort.response.status).toBe(422);

    const badUrl = await build({
      name: `url-${crypto.randomUUID().slice(0, 8)}`,
      baseUrl: "http://127.0.0.1/some/path",
      port: 8081,
      target: "bun-linux-x64",
    });
    expect(badUrl.response.status).toBe(422);
  });

  test("a failed real build returns 502 and does not insert an enclave", async () => {
    const failing = await makeTestServer({ buildMock: false, buildScript: "/bin/false" });
    try {
      await failing.login();
      const response = await failing.api("/api/enclaves/build", {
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
      expect(body.error).toContain("Enclave build failed");

      const list = (await (await failing.api("/api/enclaves")).json()) as EnclaveRecord[];
      expect(list).toEqual([]);
    } finally {
      await failing.cleanup();
    }
  });

  test("build requires authentication", async () => {
    const response = await fetch(`${ctx.baseUrl}/api/enclaves/build`, {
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

  test("enclave session history is an array", async () => {
    const built = await ctx.buildMockEnclave();
    const response = await ctx.api(`/api/enclaves/${built.enclave.id}/sessions`);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual([]);
  });

  test("GET /api/enclaves/:id returns the same shape as the list", async () => {
    const built = await ctx.buildMockEnclave();
    const response = await ctx.api(`/api/enclaves/${built.enclave.id}`);
    expect(response.status).toBe(200);

    const record = (await response.json()) as EnclaveRecord;
    expect(record.id).toBe(built.enclave.id);
    expect(record.name).toBe(built.enclave.name);
    expect(record.token).toBe(built.enclave.token);
    expect(record.status).toBe("active");
    expect(record.connected).toBe(false);
    expect(record.activeSessions).toBe(0);
    expect(record.lastSeenAt).toBeNull();
    expect(record.sizeBytes).toBeGreaterThan(0);
    expect(record.downloads).toBe(1);
  });

  test("GET /api/enclaves/:id returns 404 for an unknown id", async () => {
    const response = await ctx.api("/api/enclaves/cl_missing");
    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({ error: "Enclave not found." });
  });

  test("GET /api/enclaves/:id requires admin auth", async () => {
    const built = await ctx.buildMockEnclave();
    const response = await fetch(`${ctx.baseUrl}/api/enclaves/${built.enclave.id}`);
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "Not authenticated." });
  });

  test("stats expose the documented shape", async () => {
    const response = await ctx.api("/api/stats");
    expect(response.status).toBe(200);
    const stats = (await response.json()) as Stats;
    expect(stats.enclaves).toHaveProperty("total");
    expect(stats.enclaves).toHaveProperty("active");
    expect(stats.enclaves).toHaveProperty("revoked");
    expect(stats.enclaves).toHaveProperty("connected");
    expect(stats.secrets).toHaveProperty("total");
    expect(stats.sessions).toHaveProperty("active");
    expect(stats.sessions).toHaveProperty("total");
  });
});
