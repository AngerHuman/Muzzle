import { describe, expect, test } from "bun:test";
import { isSqliteConstraintError } from "../src/core/db";
import { insertBindingRow } from "../src/features/external/repository";
import { insertPolicyRow, type SecretRecord } from "../src/features/secrets";
import type { SourceRecord } from "../src/features/sources";
import { useTestServer } from "./helpers";

const ctx = useTestServer();

const VAULT = {
  kind: "vaultwarden",
  baseUrl: "https://vault.example.com",
  config: { email: "ops@example.com", masterPassword: "test-master-password" },
};

/** Creates one enabled source; each test names its own rows, so they never share. */
async function createSource(name: string): Promise<SourceRecord> {
  const response = await ctx.api("/api/sources", {
    method: "POST",
    body: JSON.stringify({ ...VAULT, name }),
  });
  if (response.status !== 201) {
    throw new Error(`create failed: ${response.status} ${await response.text()}`);
  }
  return (await response.json()) as SourceRecord;
}

function rename(id: string, name: unknown): Promise<Response> {
  return ctx.api(`/api/sources/${id}`, {
    method: "PATCH",
    body: JSON.stringify({ name }),
  });
}

describe("sources API renames", () => {
  test("a rename keeps the id, the kind, the config and the bindings' anchor", async () => {
    const created = await createSource("alias-before");
    const response = await rename(created.id, "alias-after");
    expect(response.status).toBe(200);

    const updated = (await response.json()) as SourceRecord;
    expect(updated.name).toBe("alias-after");
    // The id is what bindings point at, so it must survive the rename.
    expect(updated.id).toBe(created.id);
    expect(updated.kind).toBe(created.kind);
    expect(updated.baseUrl).toBe(created.baseUrl);
    // The secret never comes back across the wire; only its presence does.
    expect(updated.config.hasMasterPassword).toBe(true);
    expect(JSON.stringify(updated)).not.toContain("test-master-password");

    const listed = (await (await ctx.api("/api/sources")).json()) as { sources: SourceRecord[] };
    expect(listed.sources.find((row) => row.id === created.id)?.name).toBe("alias-after");
  });

  test("a name another row already answers to is refused with 409", async () => {
    await createSource("taken");
    const other = await createSource("renamer");

    const response = await rename(other.id, "taken");
    expect(response.status).toBe(409);
    expect(((await response.json()) as { error: string }).error).toContain(
      'A source named "taken" already exists.',
    );
  });

  test("a rename obeys the same name rules as a create", async () => {
    const created = await createSource("valid-name");

    const response = await rename(created.id, "Not_Valid");
    expect(response.status).toBe(422);
    expect(((await response.json()) as { error: string }).error).toContain('Field "name"');
  });

  test("patching a row to the name it already has is a no-op, not a conflict", async () => {
    const created = await createSource("same-name");

    const response = await rename(created.id, "same-name");
    expect(response.status).toBe(200);
    expect(((await response.json()) as SourceRecord).name).toBe("same-name");
  });
});

describe("sources API redaction for a row without a driver", () => {
  test("a no_driver row is listed and detailed, but its stored config never crosses the wire", async () => {
    // A row restored from a build that had a driver for this kind, carrying an
    // inline secret at rest. Inserted directly, bypassing validation, like a
    // database restored from an older version.
    const now = new Date().toISOString();
    ctx.instance.db
      .query("INSERT OR IGNORE INTO source_kinds (kind) VALUES ('bitwarden-cli')")
      .run();
    ctx.instance.db
      .query(
        `INSERT INTO secret_sources
          (id, name, kind, base_url, config_json, credential_ref, refresh_mode,
           refresh_ttl_ms, max_concurrent, enabled, decryptable, created_at, updated_at)
         VALUES ('src_legacy_api', 'legacy-api', 'bitwarden-cli', 'https://legacy.example.com/',
                 ?, NULL, 'op', NULL, 4, 1, 0, ?, ?)`,
      )
      .run(JSON.stringify({ email: "a@b.c", masterPassword: "AT-REST-SECRET" }), now, now);

    const list = await ctx.api("/api/sources");
    expect(list.status).toBe(200);
    const listBody = await list.text();
    expect(listBody).not.toContain("AT-REST-SECRET");
    expect(listBody).not.toContain("a@b.c");
    const listed = JSON.parse(listBody) as { sources: SourceRecord[] };
    const legacy = listed.sources.find((row) => row.id === "src_legacy_api");
    expect(legacy?.status).toBe("no_driver");
    expect(legacy?.config).toEqual({});

    const detail = await ctx.api("/api/sources/src_legacy_api");
    expect(detail.status).toBe(200);
    const detailBody = await detail.text();
    expect(detailBody).not.toContain("AT-REST-SECRET");
    expect(detailBody).not.toContain("a@b.c");
    const record = JSON.parse(detailBody) as SourceRecord;
    expect(record.status).toBe("no_driver");
    expect(record.config).toEqual({});
  });
});

describe("sources API default modes", () => {
  test("a new source defaults to inject-only and accepts explicit modes", async () => {
    const created = await createSource("modes-default");
    expect(created.defaultModes).toEqual({ plain: false, inject: true, browser: false });

    const explicit = await ctx.api("/api/sources", {
      method: "POST",
      body: JSON.stringify({
        ...VAULT,
        name: "modes-explicit",
        defaultModes: { plain: true, inject: false, browser: true },
      }),
    });
    expect(explicit.status).toBe(201);
    expect(((await explicit.json()) as SourceRecord).defaultModes).toEqual({
      plain: true,
      inject: false,
      browser: true,
    });
  });

  test("malformed default modes are refused with 422", async () => {
    const nonBoolean = await ctx.api("/api/sources", {
      method: "POST",
      body: JSON.stringify({
        ...VAULT,
        name: "modes-bad-1",
        defaultModes: { plain: "yes", inject: true, browser: false },
      }),
    });
    expect(nonBoolean.status).toBe(422);

    const unknownKey = await ctx.api("/api/sources", {
      method: "POST",
      body: JSON.stringify({
        ...VAULT,
        name: "modes-bad-2",
        defaultModes: { plain: true, inject: true, browser: false, write: true },
      }),
    });
    expect(unknownKey.status).toBe(422);
  });

  test("SSOT P0 F02: unknown top-level keys on source create are rejected", async () => {
    const response = await ctx.api("/api/sources", {
      method: "POST",
      body: JSON.stringify({
        ...VAULT,
        name: "f02-unknown-top",
        default_modes: { plain: true }, // snake_case typo
      }),
    });
    expect(response.status).toBe(422);
    const body = (await response.json()) as { error: string };
    expect(body.error).toContain("default_modes");
  });

  test("SSOT P0 F02: unknown top-level keys on source PATCH are rejected", async () => {
    const created = await createSource("f02-patch-unknown");
    const response = await ctx.api(`/api/sources/${created.id}`, {
      method: "PATCH",
      body: JSON.stringify({
        max_concurrent: 5, // snake_case typo
      }),
    });
    expect(response.status).toBe(422);
    const body = (await response.json()) as { error: string };
    expect(body.error).toContain("max_concurrent");
  });

  test("SSOT P0 F02: unknown keys in refresh are rejected", async () => {
    const response = await ctx.api("/api/sources", {
      method: "POST",
      body: JSON.stringify({
        ...VAULT,
        name: "f02-refresh-unknown",
        refresh: { mode: "op", ttlMs: 60000, extra: "rejected" },
      }),
    });
    expect(response.status).toBe(422);
    const body = (await response.json()) as { error: string };
    expect(body.error).toContain("extra");
  });

  test("a patch updates default modes partially and never touches secrets", async () => {
    const created = await createSource("modes-patch");

    // One imported secret with its own, deliberately distinct modes: if the
    // patch were retroactive, every one of them would flip to the new default.
    const seeded = insertPolicyRow(ctx.instance.db, {
      key: "ext_modes_patch_item",
      type: "login",
      modes: { plain: false, inject: false, browser: true },
      allowedDomains: [],
      allowedBins: [],
      note: "",
    });
    insertBindingRow(ctx.instance.db, {
      secretId: seeded.id,
      sourceId: created.id,
      externalRef: "item-1",
      itemType: "login",
      providerItemType: "login",
      presenceJson: JSON.stringify({ username: true, password: true }),
      urisJson: "[]",
      revision: null,
      updatedAt: null,
      checkedAt: new Date().toISOString(),
    });

    const patch = await ctx.api(`/api/sources/${created.id}`, {
      method: "PATCH",
      body: JSON.stringify({ defaultModes: { plain: true } }),
    });
    expect(patch.status).toBe(200);
    expect(((await patch.json()) as SourceRecord).defaultModes).toEqual({
      plain: true,
      inject: true,
      browser: false,
    });

    // The patch is source policy for future imports only: the bound secret's
    // own modes are untouched.
    const listed = (await (await ctx.api("/api/secrets")).json()) as SecretRecord[];
    expect(listed.find((row) => row.id === seeded.id)?.modes).toEqual({
      plain: false,
      inject: false,
      browser: true,
    });

    const badPatch = await ctx.api(`/api/sources/${created.id}`, {
      method: "PATCH",
      body: JSON.stringify({ defaultModes: { browser: 1 } }),
    });
    expect(badPatch.status).toBe(422);
  });

  test("the manual bind route is gone", async () => {
    const created = await createSource("bind-gone");

    const response = await ctx.api(`/api/sources/${created.id}/bind`, {
      method: "POST",
      body: JSON.stringify({ externalRef: "item-1" }),
    });
    expect(response.status).toBe(404);
    expect(((await response.json()) as { error: string }).error).toBe("Not found.");
  });
});

describe("sources API — typed SQLite constraint classification", () => {
  test("a FOREIGN KEY violation on source delete classifies via typed SQLiteError.code", () => {
    // Direct database-level test: a source with a bound secret cannot be
    // deleted (ON DELETE RESTRICT), and the resulting SQLiteError must
    // classify as FOREIGN KEY via its typed code.
    const now = new Date().toISOString();
    ctx.instance.db.query("INSERT OR IGNORE INTO source_kinds (kind) VALUES ('vaultwarden')").run();
    ctx.instance.db
      .query(
        `INSERT INTO secret_sources
          (id, name, kind, base_url, config_json, refresh_mode, max_concurrent,
           enabled, decryptable, created_at, updated_at)
         VALUES ('src_fk_test', 'fk-test', 'vaultwarden', 'https://vault.example.com',
                 '{}', 'cache', 4, 1, 1, ?, ?)`,
      )
      .run(now, now);
    ctx.instance.db
      .query(
        `INSERT INTO secrets (id, key, type, created_at, updated_at)
         VALUES ('sec_fk_test', 'fk-secret', 'text', ?, ?)`,
      )
      .run(now, now);
    ctx.instance.db
      .query(
        `INSERT INTO secret_bindings
          (secret_id, source_id, external_ref, item_type, created_at, updated_at)
         VALUES ('sec_fk_test', 'src_fk_test', 'item-1', 'login', ?, ?)`,
      )
      .run(now, now);

    // Deleting the source must violate the FOREIGN KEY constraint.
    try {
      ctx.instance.db.query("DELETE FROM secret_sources WHERE id = 'src_fk_test'").run();
      expect.unreachable("should have thrown a FOREIGN KEY constraint error");
    } catch (error) {
      expect(isSqliteConstraintError(error, "FOREIGN KEY")).toBe(true);
      expect(isSqliteConstraintError(error, "UNIQUE")).toBe(false);
      expect(isSqliteConstraintError(error, "CHECK")).toBe(false);
    }

    // Cleanup.
    ctx.instance.db.query("DELETE FROM secret_bindings WHERE secret_id = 'sec_fk_test'").run();
    ctx.instance.db.query("DELETE FROM secrets WHERE id = 'sec_fk_test'").run();
    ctx.instance.db.query("DELETE FROM secret_sources WHERE id = 'src_fk_test'").run();
  });

  test("a plain Error with a FOREIGN KEY message does not classify", () => {
    const fakeError = new Error("FOREIGN KEY constraint failed");
    expect(isSqliteConstraintError(fakeError, "FOREIGN KEY")).toBe(false);
  });
});
