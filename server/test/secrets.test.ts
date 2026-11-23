import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import type { SecretRecord } from "../src/features/secrets";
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

async function createSecret(
  body: Record<string, unknown>,
): Promise<{ response: Response; record: SecretRecord | undefined }> {
  const response = await ctx.api("/api/secrets", {
    method: "POST",
    body: JSON.stringify(body),
  });
  const record = response.status === 201 ? ((await response.json()) as SecretRecord) : undefined;
  return { response, record };
}

describe("secrets API", () => {
  test("GET /api/secrets returns an array", async () => {
    const response = await ctx.api("/api/secrets");
    expect(response.status).toBe(200);
    expect(Array.isArray(await response.json())).toBe(true);
  });

  test("create, list, patch and delete a secret", async () => {
    const key = `lifecycle_${crypto.randomUUID().slice(0, 8)}`;
    const value = "sk-proj-super-secret-value";
    const created = await createSecret({
      key,
      value,
      modes: { plain: false, inject: true, rest: true },
      allowedDomains: ["example.com"],
      allowedBins: ["curl"],
    });

    expect(created.response.status).toBe(201);
    const record = created.record;
    expect(record).toBeDefined();
    if (!record) return;

    expect(record.key).toBe(key);
    expect(record.maskedValue).toBe("sk-proj-••••••••");
    expect(record.maskedValue).not.toContain("super-secret");
    expect(record.modes).toEqual({ plain: false, inject: true, rest: true });
    expect(record.allowedDomains).toEqual(["example.com"]);
    expect(record.allowedBins).toEqual(["curl"]);

    const listed = (await (await ctx.api("/api/secrets")).json()) as SecretRecord[];
    expect(listed.some((item) => item.id === record.id)).toBe(true);

    const patched = await ctx.api(`/api/secrets/${record.id}`, {
      method: "PATCH",
      body: JSON.stringify({
        modes: { plain: true, rest: false },
        allowedDomains: ["example.org", "example.net"],
      }),
    });
    expect(patched.status).toBe(200);
    const updated = (await patched.json()) as SecretRecord;
    expect(updated.modes).toEqual({ plain: true, inject: true, rest: false });
    expect(updated.allowedDomains).toEqual(["example.org", "example.net"]);

    const deleted = await ctx.api(`/api/secrets/${record.id}`, { method: "DELETE" });
    expect(deleted.status).toBe(204);

    const after = (await (await ctx.api("/api/secrets")).json()) as SecretRecord[];
    expect(after.some((item) => item.id === record.id)).toBe(false);
  });

  test("duplicate secret keys return 409", async () => {
    const key = `duplicate_${crypto.randomUUID().slice(0, 8)}`;
    const first = await createSecret({ key, value: "one" });
    expect(first.response.status).toBe(201);

    const second = await createSecret({ key, value: "two" });
    expect(second.response.status).toBe(409);
    expect((await second.response.json()) as { error: string }).toHaveProperty("error");

    if (first.record) {
      await ctx.api(`/api/secrets/${first.record.id}`, { method: "DELETE" });
    }
  });

  test("invalid key and value return 422", async () => {
    const badKey = await createSecret({ key: "bad key!", value: "value" });
    expect(badKey.response.status).toBe(422);

    const badValue = await createSecret({
      key: `empty_${crypto.randomUUID().slice(0, 8)}`,
      value: "",
    });
    expect(badValue.response.status).toBe(422);

    const badModes = await createSecret({
      key: `modes_${crypto.randomUUID().slice(0, 8)}`,
      value: "value",
      modes: { plain: "yes" },
    });
    expect(badModes.response.status).toBe(422);
  });

  test("list responses never contain the raw secret value", async () => {
    const key = `leak_${crypto.randomUUID().slice(0, 8)}`;
    const value = "ghp_this-must-never-leak-1234567890";
    const created = await createSecret({ key, value });
    expect(created.response.status).toBe(201);

    const response = await ctx.api("/api/secrets");
    const text = await response.text();
    expect(text).not.toContain(value);
    expect(text).toContain("ghp_••••••••");

    if (created.record) {
      await ctx.api(`/api/secrets/${created.record.id}`, { method: "DELETE" });
    }
  });

  test("missing secrets return 404 and anonymous calls 401", async () => {
    const missing = await ctx.api("/api/secrets/sec_missing", { method: "DELETE" });
    expect(missing.status).toBe(404);

    const anonymous = await fetch(`${ctx.baseUrl}/api/secrets`);
    expect(anonymous.status).toBe(401);
  });
});
