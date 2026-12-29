import { describe, expect, test } from "bun:test";
import { insertBindingRow } from "../src/features/external/repository";
import { insertPolicyRow, type SecretRecord } from "../src/features/secrets";
import { useTestServer } from "./helpers";

const ctx = useTestServer();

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
  test("create, list, patch and delete a secret", async () => {
    const key = `lifecycle_${crypto.randomUUID().slice(0, 8)}`;
    const value = "sk-proj-super-secret-value";

    const beforeCreate = (await (await ctx.api("/api/secrets")).json()) as SecretRecord[];
    expect(Array.isArray(beforeCreate)).toBe(true);
    expect(beforeCreate.some((item) => item.key === key)).toBe(false);

    const created = await createSecret({
      key,
      value,
      modes: { plain: false, inject: true, browser: true },
      allowedDomains: ["example.com"],
      allowedBins: ["curl"],
    });

    expect(created.response.status).toBe(201);
    const record = created.record;
    expect(record).toBeDefined();
    if (!record) return;

    expect(record.key).toBe(key);
    expect(record.maskedFields.value).toBe("sk-proj-••••••••");
    expect(JSON.stringify(record)).not.toContain("super-secret");
    expect(record.modes).toEqual({ plain: false, inject: true, browser: true });
    expect(record.allowedDomains).toEqual(["example.com"]);
    expect(record.allowedBins).toEqual(["curl"]);

    const listed = (await (await ctx.api("/api/secrets")).json()) as SecretRecord[];
    expect(listed.some((item) => item.id === record.id)).toBe(true);

    const patched = await ctx.api(`/api/secrets/${record.id}`, {
      method: "PATCH",
      body: JSON.stringify({
        modes: { plain: true, browser: false },
        allowedDomains: ["example.org", "example.net"],
      }),
    });
    expect(patched.status).toBe(200);
    const updated = (await patched.json()) as SecretRecord;
    expect(updated.modes).toEqual({ plain: true, inject: true, browser: false });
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

  test("typed login secret: create with data, masked fields, no plaintext leak", async () => {
    const key = `login_${crypto.randomUUID().slice(0, 8)}`;
    const created = await createSecret({
      key,
      type: "login",
      data: {
        username: "alice@example.com",
        password: "sk-proj-typed-secret-pw",
        uris: [{ uri: "https://example.com", match: "exact" }],
      },
    });
    expect(created.response.status).toBe(201);
    const record = created.record;
    if (!record) return;

    expect(record.type).toBe("login");
    expect(record.maskedFields).toEqual({
      username: "alice@example.com",
      password: "sk-proj-••••••••",
      uris: [{ uri: "https://example.com", match: "exact" }],
    });

    const response = await ctx.api("/api/secrets");
    const text = await response.text();
    expect(text).not.toContain("typed-secret-pw");

    const patched = await ctx.api(`/api/secrets/${record.id}`, {
      method: "PATCH",
      body: JSON.stringify({
        data: { type: "login", password: "ghp_rotated-token-123", username: "alice" },
      }),
    });
    expect(patched.status).toBe(200);
    const updated = (await patched.json()) as SecretRecord;
    // PATCH merges: fields absent from the payload (uris here) are kept.
    expect(updated.maskedFields).toEqual({
      password: "ghp_••••••••",
      username: "alice",
      uris: [{ uri: "https://example.com", match: "exact" }],
    });

    // The `value` shorthand is only for text/note: a card create with it is a 422.
    const cardViaValue = await createSecret({
      key: `${key}_card`,
      type: "card",
      value: "4242424242424242",
    });
    expect(cardViaValue.response.status).toBe(422);
    // …and a card payload without `number` is a 422 too.
    const badCard = await createSecret({
      key: `${key}_bad`,
      type: "card",
      data: { brand: "visa" },
    });
    expect(badCard.response.status).toBe(422);

    // `null` in a patch deletes the field (the null-deletion convention).
    const nulled = await ctx.api(`/api/secrets/${record.id}`, {
      method: "PATCH",
      body: JSON.stringify({ data: { username: null } }),
    });
    expect(nulled.status).toBe(200);
    const nulledRecord = (await nulled.json()) as SecretRecord;
    expect(nulledRecord.maskedFields).toEqual({
      password: "ghp_••••••••",
      uris: [{ uri: "https://example.com", match: "exact" }],
    });

    await ctx.api(`/api/secrets/${record.id}`, { method: "DELETE" });
  });

  test("note annotation: create, patch, clear and validation", async () => {
    const key = `note_${crypto.randomUUID().slice(0, 8)}`;
    const created = await createSecret({
      key,
      value: "note-value",
      note: "http://192.0.2.10:8096",
    });
    expect(created.response.status).toBe(201);
    const record = created.record;
    if (!record) return;
    expect(record.note).toBe("http://192.0.2.10:8096");

    // Absent note defaults to "".
    const plain = await createSecret({ key: `${key}_plain`, value: "v" });
    expect(plain.record?.note).toBe("");

    // `note: null` is rejected on create (clearing is a PATCH-only marker).
    const nullOnCreate = await createSecret({ key: `${key}_null`, value: "v", note: null });
    expect(nullOnCreate.response.status).toBe(422);

    const patched = await ctx.api(`/api/secrets/${record.id}`, {
      method: "PATCH",
      body: JSON.stringify({ note: "https://media.example.com" }),
    });
    expect(patched.status).toBe(200);
    expect(((await patched.json()) as SecretRecord).note).toBe("https://media.example.com");

    // `null` in a PATCH clears the note.
    const cleared = await ctx.api(`/api/secrets/${record.id}`, {
      method: "PATCH",
      body: JSON.stringify({ note: null }),
    });
    expect(cleared.status).toBe(200);
    expect(((await cleared.json()) as SecretRecord).note).toBe("");

    const tooLong = await ctx.api(`/api/secrets/${record.id}`, {
      method: "PATCH",
      body: JSON.stringify({ note: "x".repeat(4097) }),
    });
    expect(tooLong.status).toBe(422);

    const wrongType = await ctx.api(`/api/secrets/${record.id}`, {
      method: "PATCH",
      body: JSON.stringify({ note: 42 }),
    });
    expect(wrongType.status).toBe(422);

    await ctx.api(`/api/secrets/${record.id}`, { method: "DELETE" });
    if (plain.record) {
      await ctx.api(`/api/secrets/${plain.record.id}`, { method: "DELETE" });
    }
  });

  test("DELETE /api/secrets is 405 with Allow: GET, POST", async () => {
    const response = await ctx.api("/api/secrets", { method: "DELETE" });
    expect(response.status).toBe(405);
    expect(response.headers.get("allow")).toBe("GET, POST");
  });

  describe("SSOT P0 F02: unknown keys are rejected, not silently stripped", () => {
    test("a typo in allowedDomains (allowed_domains) is rejected, not stripped", async () => {
      const key = `f02_domains_${crypto.randomUUID().slice(0, 8)}`;
      const response = await ctx.api("/api/secrets", {
        method: "POST",
        body: JSON.stringify({
          key,
          value: "secret-value",
          allowed_domains: ["example.com"], // snake_case typo
        }),
      });
      expect(response.status).toBe(422);
      const body = (await response.json()) as { error: string };
      expect(body.error).toContain("allowed_domains");
    });

    test("a typo in modes (e.g. injects) is rejected, not stripped", async () => {
      const key = `f02_modes_${crypto.randomUUID().slice(0, 8)}`;
      const response = await ctx.api("/api/secrets", {
        method: "POST",
        body: JSON.stringify({
          key,
          value: "secret-value",
          modes: { plain: false, injects: true, browser: true }, // "injects" typo
        }),
      });
      expect(response.status).toBe(422);
      const body = (await response.json()) as { error: string };
      expect(body.error).toContain("injects");
    });

    test("an unknown top-level key on secret create is rejected", async () => {
      const key = `f02_top_${crypto.randomUUID().slice(0, 8)}`;
      const response = await ctx.api("/api/secrets", {
        method: "POST",
        body: JSON.stringify({
          key,
          value: "secret-value",
          unknownField: "should-be-rejected",
        }),
      });
      expect(response.status).toBe(422);
      const body = (await response.json()) as { error: string };
      expect(body.error).toContain("unknownField");
    });

    test("an unknown key in login data is rejected", async () => {
      const key = `f02_data_${crypto.randomUUID().slice(0, 8)}`;
      const response = await ctx.api("/api/secrets", {
        method: "POST",
        body: JSON.stringify({
          key,
          type: "login",
          data: {
            username: "alice",
            password: "secret-pw",
            pasword: "typo-field", // "pasword" typo
          },
        }),
      });
      expect(response.status).toBe(422);
      const body = (await response.json()) as { error: string };
      expect(body.error).toContain("pasword");
    });

    test("an unknown key in uris entries is rejected", async () => {
      const key = `f02_uris_${crypto.randomUUID().slice(0, 8)}`;
      const response = await ctx.api("/api/secrets", {
        method: "POST",
        body: JSON.stringify({
          key,
          type: "login",
          data: {
            username: "alice",
            password: "secret-pw",
            uris: [{ uri: "https://example.com", match: "exact", extra: "rejected" }],
          },
        }),
      });
      expect(response.status).toBe(422);
      const body = (await response.json()) as { error: string };
      expect(body.error).toContain("extra");
    });

    test("an unknown key on secret PATCH is rejected", async () => {
      const key = `f02_patch_${crypto.randomUUID().slice(0, 8)}`;
      const created = await createSecret({ key, value: "v" });
      expect(created.response.status).toBe(201);
      if (!created.record) return;

      const response = await ctx.api(`/api/secrets/${created.record.id}`, {
        method: "PATCH",
        body: JSON.stringify({
          allowedDomain: ["example.com"], // singular typo
        }),
      });
      expect(response.status).toBe(422);
      const body = (await response.json()) as { error: string };
      expect(body.error).toContain("allowedDomain");

      await ctx.api(`/api/secrets/${created.record.id}`, { method: "DELETE" });
    });

    test("a valid payload with all declared fields is accepted", async () => {
      const key = `f02_valid_${crypto.randomUUID().slice(0, 8)}`;
      const created = await createSecret({
        key,
        type: "login",
        data: {
          username: "alice",
          password: "secret-pw",
          uris: [{ uri: "https://example.com", match: "exact" }],
        },
        modes: { plain: false, inject: true, browser: false },
        allowedDomains: ["example.com"],
        allowedBins: ["curl"],
        note: "a note",
      });
      expect(created.response.status).toBe(201);
      if (created.record) {
        await ctx.api(`/api/secrets/${created.record.id}`, { method: "DELETE" });
      }
    });
  });

  test("a policy patch on an external secret keeps provenance and pending/missing", async () => {
    const created = await ctx.api("/api/sources", {
      method: "POST",
      body: JSON.stringify({
        kind: "vaultwarden",
        name: "provenance-patch",
        baseUrl: "https://vault.example.com",
        config: { email: "ops@example.com", masterPassword: "test-master-password" },
      }),
    });
    expect(created.status).toBe(201);
    const source = (await created.json()) as { id: string; name: string };

    // An imported login whose fields never arrived (pending) and which the
    // source stopped reporting (missing): both facts must survive a policy
    // edit, because the SPA just showed them for this row.
    const seeded = insertPolicyRow(ctx.instance.db, {
      key: "ext_provenance_patch_login",
      type: "login",
      modes: { plain: true, inject: false, browser: false },
      allowedDomains: [],
      allowedBins: [],
      note: "",
    });
    const checkedAt = new Date().toISOString();
    insertBindingRow(ctx.instance.db, {
      secretId: seeded.id,
      sourceId: source.id,
      externalRef: "item-1",
      itemType: "login",
      providerItemType: "login",
      presenceJson: JSON.stringify({ username: false, password: false }),
      urisJson: "[]",
      revision: null,
      updatedAt: null,
      checkedAt,
    });
    ctx.instance.db
      .query("UPDATE secret_bindings SET missing_since = ? WHERE secret_id = ?")
      .run(checkedAt, seeded.id);

    const patched = await ctx.api(`/api/secrets/${seeded.id}`, {
      method: "PATCH",
      body: JSON.stringify({ note: "pinned by ops" }),
    });
    expect(patched.status).toBe(200);
    const updated = (await patched.json()) as Record<string, unknown>;

    // The policy edit itself landed...
    expect(updated.note).toBe("pinned by ops");
    expect(updated.modes).toEqual({ plain: true, inject: false, browser: false });
    // ...and the imported provenance is still in the response.
    expect(updated.origin).toBe("external");
    expect(updated.source).toBe(source.name);
    expect(updated.pending).toBe(true);
    expect(updated.pendingReason).toBe("empty_fields");
    expect(updated.missing).toBe(true);
  });
});
