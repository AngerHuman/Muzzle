import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/core/config";
import { openDatabase } from "../src/core/db";
import { httpStatusForProvider } from "../src/core/providers/http-status";
import type {
  ProviderListResult,
  ProviderReveal,
  ProviderSecretMeta,
  SecretProvider,
} from "../src/core/providers/port";
import { createProviderRegistry } from "../src/core/providers/registry";
import { getBindingView, syncSourcePresence } from "../src/features/external";
import { insertBindingRow } from "../src/features/external/repository";
import {
  authorizePolicy,
  FIELD_PRESENT,
  getSecretRowByKey,
  updateSecretPolicy,
} from "../src/features/secrets";
import { insertPolicyRow } from "../src/features/secrets/repository";
import { validateSecretCreate } from "../src/features/secrets/validation";
import {
  createSourceDirectory,
  describeSourceKinds,
  listSourceItems,
  loadProviderSlot,
  probeSource,
  runSourceSyncPass,
  SOURCE_SPECS,
  specFor,
  toSourceRecord,
} from "../src/features/sources";
import { type ConfigSchema, validateConfig } from "../src/features/sources/config-schema";
import { getSourceRow, insertSourceRow } from "../src/features/sources/repository";
import { SOURCE_KINDS } from "../src/features/sources/types";
import { validateSourceCreate, validateSourcePatch } from "../src/features/sources/validation";
import { provenanceForSecrets, revealFromVault } from "../src/features/vault";

function createTestDb(): { db: Database; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-kinds-"));
  const db = openDatabase(join(dir, "muzzle.db"));
  return {
    db,
    cleanup: () => {
      db.close();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

/** The caller exclave of every reveal in this file (0.10.8 T22 ACL gate). */
const EXCLAVE_ID = "ex_provider_kinds_test";

const VAULT_SOURCE = {
  name: "vw",
  kind: "vaultwarden",
  baseUrl: "https://vault.example.com",
  config: { email: "ops@example.com", masterPassword: "test-master-password" },
} as const;

function insertLegacySourceRow(db: Database, kind: string, enabled = 1): string {
  // Rows can carry a kind this build has no driver for (the build that created
  // them may have had one). Inserted directly to bypass validation, like a
  // database restored from an older version.
  const now = new Date().toISOString();
  // Exactly what the migration does for a restored database: keep the kind the
  // row carries, so the foreign key accepts it and status reports `no_driver`.
  db.query("INSERT OR IGNORE INTO source_kinds (kind) VALUES (?)").run(kind);
  db.query(
    `INSERT INTO secret_sources
      (id, name, kind, base_url, config_json, credential_ref, refresh_mode,
       refresh_ttl_ms, max_concurrent, enabled, decryptable, created_at, updated_at)
     VALUES ('src_legacy', 'legacy', ?, 'https://legacy.example.com/', '{}', NULL, 'op',
             NULL, 4, ?, 0, ?, ?)`,
  ).run(kind, enabled, now, now);
  return "src_legacy";
}

function fakeProvider(): SecretProvider {
  return {
    async probe() {
      return { ok: true, status: "reachable" };
    },
    async list(): Promise<ProviderListResult> {
      return {
        items: [
          {
            externalRef: "db-prod",
            type: "text",
            label: "db prod",
            // `constructor` and `uris` are refused at bind: one is a prototype
            // member, the other is listing metadata, never a field.
            fieldPresence: { value: true, DB_PASSWORD: true, totp: true, constructor: true },
            uris: [{ uri: "https://db.example.com" }],
            decryptable: true,
          },
        ],
      };
    },
    async reveal(): Promise<ProviderReveal> {
      return {
        fields: { value: "kv-value", DB_PASSWORD: "hunter2" },
        freshness: "op",
      };
    },
  };
}

describe("source kinds are a table, not an if-chain", () => {
  test("a spec is looked up by own key, never through the prototype", () => {
    expect(specFor("vaultwarden")).toBeDefined();
    expect(specFor("toString")).toBeUndefined();
    expect(specFor("constructor")).toBeUndefined();
    expect(specFor("no-such-kind")).toBeUndefined();
    // Every member of the declared list is described; `satisfies` makes this
    // true at compile time, the assert catches a cast that bypassed it.
    for (const kind of SOURCE_KINDS) expect(SOURCE_SPECS[kind]).toBeDefined();
  });

  test("a patch validates against the row's kind", () => {
    expect(
      validateSourcePatch("vaultwarden", { config: { email: "a@b.c", masterPassword: "inline" } }),
    ).toMatchObject({ credentialRef: null });
  });

  test("a typo in a config key is refused on write", () => {
    // Silently dropping it would mean the operator's setting is lost with no
    // signal; the schema knows the full key set, so it can say so.
    expect(() =>
      validateSourceCreate({
        ...VAULT_SOURCE,
        config: { email: "ops@example.com", masterPassword: "PW", timeoutMS: 5000 },
      }),
    ).toThrow(/Unknown config field\(s\).*timeoutMS/u);
  });

  test("an undriven row can still be disabled, retimed and rate-limited", () => {
    // A restored row whose build is gone must remain operable, or DELETE is the
    // only exit left to the operator.
    expect(validateSourcePatch("bitwarden-cli", { enabled: false })).toEqual({ enabled: false });
    expect(validateSourcePatch("bitwarden-cli", { maxConcurrent: 2 })).toEqual({
      maxConcurrent: 2,
    });
    expect(
      validateSourcePatch("bitwarden-cli", { refresh: { mode: "cache", ttlMs: 60_000 } }),
    ).toMatchObject({ refreshMode: "cache", refreshTtlMs: 60_000 });
    // Fields that need a config schema do need the spec.
    expect(() => validateSourcePatch("bitwarden-cli", { config: {} })).toThrow(/no driver/u);
    expect(() => validateSourcePatch("bitwarden-cli", { baseUrl: null })).toThrow(/no driver/u);
  });
});

describe("source records never echo provider secrets", () => {
  test("an inline secret is replaced by a presence flag, keyed by the spec", () => {
    const { db, cleanup } = createTestDb();
    try {
      const created = validateSourceCreate({
        ...VAULT_SOURCE,
        config: { email: "ops@example.com", masterPassword: "s3cret-inline" },
      });
      const record = toSourceRecord(insertSourceRow(db, created));

      expect(record.config.hasMasterPassword).toBe(true);
      expect(record.config.masterPassword).toBeUndefined();
      expect(JSON.stringify(record)).not.toContain("s3cret-inline");
    } finally {
      cleanup();
    }
  });

  test("a prototype-named kind leaks no config and is not reported as ready", () => {
    // The CHECK constraint keeps such a kind out of the table, so this pins the
    // projection itself: a truthy prototype member must not act as a spec.
    const now = "2026-11-29T00:00:00.000Z";
    const record = toSourceRecord({
      id: "src_proto",
      name: "proto",
      kind: "toString",
      base_url: "https://legacy.example.com/",
      config_json: JSON.stringify({ email: "a@b.c", masterPassword: "AT-REST-SECRET" }),
      credential_ref: null,
      refresh_mode: "op",
      refresh_ttl_ms: null,
      max_concurrent: 4,
      default_plain: 0,
      default_inject: 1,
      default_browser: 0,
      enabled: 1,
      decryptable: 1,
      last_sync_at: null,
      last_error: null,
      created_at: now,
      updated_at: now,
    });

    expect(specFor("toString")).toBeUndefined();
    expect(record.status).toBe("no_driver");
    // Fail closed: no driver means no declared secret set, so nothing from
    // config_json crosses the wire — not even non-secret-looking keys.
    expect(record.config).toEqual({});
    expect(JSON.stringify(record)).not.toContain("AT-REST-SECRET");
    expect(JSON.stringify(record)).not.toContain("a@b.c");
  });

  test("a no_driver row fails closed: its stored config never crosses the wire", () => {
    // A row restored from a build that had a driver for this kind, carrying an
    // inline secret at rest. Inserted directly, like a restored database.
    const { db, cleanup } = createTestDb();
    try {
      const now = new Date().toISOString();
      db.query("INSERT OR IGNORE INTO source_kinds (kind) VALUES ('bitwarden-cli')").run();
      db.query(
        `INSERT INTO secret_sources
          (id, name, kind, base_url, config_json, credential_ref, refresh_mode,
           refresh_ttl_ms, max_concurrent, enabled, decryptable, created_at, updated_at)
         VALUES ('src_nodriver', 'nodriver', 'bitwarden-cli', 'https://legacy.example.com/',
                 ?, NULL, 'op', NULL, 4, 1, 0, ?, ?)`,
      ).run(JSON.stringify({ email: "a@b.c", masterPassword: "AT-REST-SECRET" }), now, now);

      const row = getSourceRow(db, "src_nodriver");
      if (!row) throw new Error("legacy row missing");
      const record = toSourceRecord(row);

      expect(record.status).toBe("no_driver");
      expect(record.config).toEqual({});
      expect(JSON.stringify(record)).not.toContain("AT-REST-SECRET");
      expect(JSON.stringify(record)).not.toContain("a@b.c");
    } finally {
      cleanup();
    }
  });
});

describe("a kind without a driver is reported as such", () => {
  test("status distinguishes disabled from no_driver, and probe says which", async () => {
    const { db, cleanup } = createTestDb();
    try {
      const enabledId = insertLegacySourceRow(db, "bitwarden-cli");
      const enabled = getSourceRow(db, enabledId);
      expect(enabled && toSourceRecord(enabled).status).toBe("no_driver");

      const disabled = { ...(enabled as NonNullable<typeof enabled>), enabled: 0 };
      db.query("UPDATE secret_sources SET enabled = 0 WHERE id = ?").run(enabledId);
      const afterDisable = getSourceRow(db, enabledId);
      expect(afterDisable && toSourceRecord(afterDisable).status).toBe("disabled");
      expect(disabled).toBeDefined();

      const registry = createProviderRegistry(() => undefined);
      await expect(
        probeSource(db, afterDisable as NonNullable<typeof afterDisable>, registry),
      ).rejects.toThrow(/has no driver/u);
      await expect(
        listSourceItems(afterDisable as NonNullable<typeof afterDisable>, registry),
      ).rejects.toThrow(/has no driver/u);
    } finally {
      cleanup();
    }
  });

  test("a usable kind still builds its provider from the spec", () => {
    const { db, cleanup } = createTestDb();
    try {
      const created = validateSourceCreate(VAULT_SOURCE);
      const row = insertSourceRow(db, created);
      expect(loadProviderSlot(db, row.id, loadConfig({}, {}))).toBeDefined();
    } finally {
      cleanup();
    }
  });
});

describe("a missing credential degrades a source instead of disabling it", () => {
  test("the row stays enabled and the variable is reported", async () => {
    const { db, cleanup } = createTestDb();
    const envVar = "MUZZLE_TEST_MISSING_PW";
    delete process.env[envVar];
    try {
      const row = insertSourceRow(db, validateSourceCreate(VAULT_SOURCE));
      // Simulate a row with a missing credential_ref (e.g. a future env-based provider).
      db.query("UPDATE secret_sources SET credential_ref = ? WHERE id = ?").run(envVar, row.id);

      const report = await runSourceSyncPass(
        db,
        createProviderRegistry(() => undefined),
      );
      const after = getSourceRow(db, row.id);

      expect(after?.enabled).toBe(1);
      expect(after?.last_error).toContain(envVar);
      expect(report.degraded).toBe(1);
    } finally {
      cleanup();
    }
  });
});

describe("provider-declared fields are bounded by the type vocabulary", () => {
  test("a foreign name opens a field; a type-owned name cannot be reopened", () => {
    const { db, cleanup } = createTestDb();
    try {
      const policy = insertPolicyRow(db, {
        key: "ext_kv_db",
        type: "text",
        modes: { plain: true, inject: true, browser: true },
        allowedDomains: [],
        allowedBins: [],
        note: "",
        // 0.10.8 T22: these tests exercise policy/reveal behavior, not the
        // per-exclave ACL — opt into legacy-style access explicitly.
        exclaveScope: "all",
      });
      const presence = {
        value: true,
        DB_PASSWORD: true,
        // `totp` belongs to `login`: a provider cannot make it readable on a
        // `text` secret just because upstream lists it.
        totp: true,
        uris: true,
        constructor: true,
      };

      expect(authorizePolicy(policy, "plain", undefined, "DB_PASSWORD", presence)).toEqual({
        ok: true,
        target: "DB_PASSWORD",
      });
      expect(authorizePolicy(policy, "plain", undefined, "totp", presence)).toEqual({
        error: "field_not_found",
        field: "totp",
      });
      expect(authorizePolicy(policy, "plain", undefined, "uris", presence)).toEqual({
        error: "field_not_found",
        field: "uris",
      });
      expect(authorizePolicy(policy, "plain", undefined, "constructor", presence)).toEqual({
        error: "field_not_found",
        field: "constructor",
      });
      // Without the provider's declaration the type vocabulary alone governs.
      expect(authorizePolicy(policy, "plain", undefined, "DB_PASSWORD")).toEqual({
        error: "field_not_found",
        field: "DB_PASSWORD",
      });
    } finally {
      cleanup();
    }
  });

  test("import sanitizes the upstream map, and reveal agrees with the listing", async () => {
    const { db, cleanup } = createTestDb();
    try {
      const source = insertSourceRow(db, validateSourceCreate(VAULT_SOURCE));
      const registry = createProviderRegistry(() => ({
        provider: fakeProvider(),
        maxConcurrent: 1,
      }));

      // The pass imports every reported item; the operator then loosens the
      // imported row's modes (the only policy the old bind form carried).
      await syncSourcePresence(db, createSourceDirectory(db), source.id, registry);
      const importedRow = getSecretRowByKey(db, "ext_vw_db_prod");
      if (!importedRow) throw new Error("db-prod was not imported");
      updateSecretPolicy(db, importedRow, {
        modes: { plain: true, inject: true, browser: true },
        exclaveScope: "all",
      });
      const binding = getBindingView(db, importedRow.id);
      if (!binding) throw new Error("binding missing after import");

      // Stored as the provider reported it — its own `totp` claim is honest for
      // its items — but prototype members and `uris` never reach the binding.
      expect(binding.presence).toEqual({ value: true, DB_PASSWORD: true, totp: true });

      const revealed = await revealFromVault(
        db,
        registry,
        "ext_vw_db_prod",
        EXCLAVE_ID,
        "plain",
        undefined,
        "DB_PASSWORD",
      );
      expect(revealed).toMatchObject({ value: "hunter2" });

      const totp = await revealFromVault(
        db,
        registry,
        "ext_vw_db_prod",
        EXCLAVE_ID,
        "plain",
        undefined,
        "totp",
      );
      expect(totp).toEqual({ error: "field_not_found", field: "totp" });

      // The listing must not answer EMPTY for a field the reveal path serves.
      const fields = provenanceForSecrets(db, [binding.secretId]).get(binding.secretId)?.fields;
      expect(fields).toEqual({ value: FIELD_PRESENT, DB_PASSWORD: FIELD_PRESENT });
    } finally {
      cleanup();
    }
  });
});

describe("the console contract is data, not a second copy", () => {
  test("every kind describes the config it expects, secrets included", () => {
    const descriptors = describeSourceKinds();
    expect(descriptors.map((descriptor) => descriptor.kind)).toEqual([...SOURCE_KINDS]);

    const vaultwarden = descriptors.find((descriptor) => descriptor.kind === "vaultwarden");
    expect(vaultwarden?.requiresBaseUrl).toBe(true);
    expect(vaultwarden?.config.fields.find((field) => field.name === "masterPassword")?.type).toBe(
      "secret",
    );
    expect(vaultwarden?.config.fields.find((field) => field.name === "clientSecret")?.type).toBe(
      "secret",
    );
    expect(vaultwarden?.config.together).toEqual([["clientId", "clientSecret"]]);
    // The labels the console shows come from here, so it never invents its own.
    expect(vaultwarden?.config.fields.every((field) => field.label.length > 0)).toBe(true);
  });

  // The kind lives in the table key and nowhere else, so a copied spec entry
  // cannot report the kind it was copied from.
  test("a spec does not restate its own kind", () => {
    for (const kind of SOURCE_KINDS) {
      expect(SOURCE_SPECS[kind].describe()).not.toHaveProperty("kind");
    }
    expect(describeSourceKinds().map((descriptor) => descriptor.kind)).toEqual([...SOURCE_KINDS]);
  });

  test("a custom secret has no local payload", () => {
    expect(() => validateSecretCreate({ key: "local-custom", type: "custom", data: {} })).toThrow(
      /bound to a source/u,
    );
  });
});

describe("the provider's own item type survives the import", () => {
  test("an unknown type becomes custom, is recorded verbatim, and stays pending", async () => {
    const { db, cleanup } = createTestDb();
    try {
      const source = insertSourceRow(db, validateSourceCreate(VAULT_SOURCE));
      let items: ProviderSecretMeta[] = [
        {
          externalRef: "ssh-1",
          type: "ssh-key",
          fieldPresence: { privateKey: true, publicKey: true },
          decryptable: true,
        },
      ];
      let revealCalls = 0;
      const provider: SecretProvider = {
        async probe() {
          return { ok: true };
        },
        async list(): Promise<ProviderListResult> {
          return { items };
        },
        async reveal(): Promise<ProviderReveal> {
          revealCalls += 1;
          // Serves whatever shape the current listing claims, as a real
          // provider would after its item changed type.
          return items[0]?.type === "text"
            ? { fields: { value: "PRIVATE" }, freshness: "op" }
            : { fields: { privateKey: "PRIVATE", publicKey: "PUBLIC" }, freshness: "op" };
        },
      };
      const registry = createProviderRegistry(() => ({ provider, maxConcurrent: 1 }));

      await syncSourcePresence(db, createSourceDirectory(db), source.id, registry);
      const importedRow = getSecretRowByKey(db, "ext_vw_ssh_1");
      if (!importedRow) throw new Error("ssh-1 was not imported");
      updateSecretPolicy(db, importedRow, {
        modes: { plain: true, inject: true, browser: true },
        exclaveScope: "all",
      });

      // Policy gets the `custom` projection; the provider's word is kept, so the
      // coercion can be undone without a second trip upstream. Until a mapping
      // exists the row is pending and fails closed — no reveal ever leaves.
      const binding = getBindingView(db, importedRow.id);
      expect(binding?.itemType).toBe("custom");
      expect(binding?.providerItemType).toBe("ssh-key");
      expect(binding?.presence).toEqual({ privateKey: true, publicKey: true });
      expect(binding?.pending).toBe(true);
      expect(binding?.pendingReason).toBe("unknown_type");

      const pending = await revealFromVault(
        db,
        registry,
        "ext_vw_ssh_1",
        EXCLAVE_ID,
        "plain",
        undefined,
        "privateKey",
      );
      expect(pending).toEqual({
        error: "secret_pending",
        reason: "unknown_type",
        sourceId: source.id,
        providerType: "ssh-key",
      });
      expect(revealCalls).toBe(0);

      // A later sync that reports a known type maps the policy row and clears
      // the pending state; the coercion is reversible in both directions.
      items = [
        {
          externalRef: "ssh-1",
          type: "text",
          fieldPresence: { value: true },
          decryptable: true,
        },
      ];
      await syncSourcePresence(db, createSourceDirectory(db), source.id, registry);
      const cleared = getBindingView(db, importedRow.id);
      expect(cleared?.itemType).toBe("text");
      expect(cleared?.pending).toBe(false);
      expect(cleared?.pendingReason).toBeNull();

      const revealed = await revealFromVault(
        db,
        registry,
        "ext_vw_ssh_1",
        EXCLAVE_ID,
        "plain",
        undefined,
        "value",
      );
      expect(revealed).toMatchObject({ value: "PRIVATE" });
      expect(revealCalls).toBe(1);
    } finally {
      cleanup();
    }
  });
});

describe("revisions are part of the reveal contract", () => {
  test("a cached binding carries its revision; a fresh read does not", async () => {
    const { db, cleanup } = createTestDb();
    try {
      const source = insertSourceRow(
        db,
        validateSourceCreate({
          ...VAULT_SOURCE,
          // A revision guards a cached copy; an `op` read is fresh by definition.
          refresh: { mode: "cache", ttlMs: 60_000 },
        }),
      );
      const policy = insertPolicyRow(db, {
        key: "ext_rev",
        type: "text",
        modes: { plain: true, inject: true, browser: true },
        allowedDomains: [],
        allowedBins: [],
        note: "",
        exclaveScope: "all",
      });
      insertBindingRow(db, {
        secretId: policy.id,
        sourceId: source.id,
        externalRef: "item-1",
        itemType: "text",
        providerItemType: "text",
        presenceJson: JSON.stringify({ value: true }),
        urisJson: "[]",
        revision: "r1",
        updatedAt: null,
      });

      const seen: Array<{ revision?: string }> = [];
      const provider: SecretProvider = {
        async probe() {
          return { ok: true };
        },
        async list(): Promise<ProviderListResult> {
          return { items: [] };
        },
        async reveal(ref): Promise<ProviderReveal> {
          seen.push(ref);
          return { fields: { value: "v1" }, freshness: "op" };
        },
      };
      const registry = createProviderRegistry(() => ({ provider, maxConcurrent: 1 }));

      const result = await revealFromVault(
        db,
        registry,
        "ext_rev",
        EXCLAVE_ID,
        "plain",
        undefined,
        "value",
      );
      expect(result).toMatchObject({ value: "v1" });
      expect(seen.at(-1)?.revision).toBe("r1");
      expect(httpStatusForProvider("revision_mismatch")).toBe(409);

      // Same binding, an on-demand source: no token is demanded, because the
      // value read now is not a cached copy that could be stale.
      db.query("UPDATE secret_sources SET refresh_mode = 'op' WHERE id = ?").run(source.id);
      await revealFromVault(db, registry, "ext_rev", EXCLAVE_ID, "plain", undefined, "value");
      expect(seen.at(-1)?.revision).toBeUndefined();
    } finally {
      cleanup();
    }
  });
});

describe("a custom item keeps its own field names until a type maps them", () => {
  test("the provider fields are listed, but reveal fails closed while pending", async () => {
    const { db, cleanup } = createTestDb();
    try {
      const source = insertSourceRow(db, validateSourceCreate(VAULT_SOURCE));
      let items: ProviderSecretMeta[] = [
        {
          externalRef: "kv-1",
          type: "kv-item",
          fieldPresence: { value: true, password: true, DB_PASSWORD: true },
          decryptable: true,
        },
      ];
      let revealCalls = 0;
      const provider: SecretProvider = {
        async probe() {
          return { ok: true };
        },
        async list(): Promise<ProviderListResult> {
          return { items };
        },
        async reveal(): Promise<ProviderReveal> {
          revealCalls += 1;
          return {
            fields: { value: "v", password: "p", DB_PASSWORD: "d" },
            freshness: "op",
          };
        },
      };
      const registry = createProviderRegistry(() => ({ provider, maxConcurrent: 1 }));

      await syncSourcePresence(db, createSourceDirectory(db), source.id, registry);
      const importedRow = getSecretRowByKey(db, "ext_vw_kv_1");
      if (!importedRow) throw new Error("kv-1 was not imported");
      updateSecretPolicy(db, importedRow, {
        modes: { plain: true, inject: true, browser: true },
        exclaveScope: "all",
      });

      const binding = getBindingView(db, importedRow.id);
      expect(binding?.itemType).toBe("custom");
      expect(binding?.pending).toBe(true);
      expect(binding?.pendingReason).toBe("unknown_type");

      // Fail closed before any provider call: the type mapping is out of scope,
      // so a custom item serves nothing, not even its own field names.
      expect(
        await revealFromVault(
          db,
          registry,
          "ext_vw_kv_1",
          EXCLAVE_ID,
          "plain",
          undefined,
          "password",
        ),
      ).toEqual({
        error: "secret_pending",
        reason: "unknown_type",
        sourceId: source.id,
        providerType: "kv-item",
      });
      expect(revealCalls).toBe(0);

      const fields = provenanceForSecrets(db, [importedRow.id]).get(importedRow.id)?.fields;
      expect(fields).toEqual({
        value: FIELD_PRESENT,
        password: FIELD_PRESENT,
        DB_PASSWORD: FIELD_PRESENT,
      });

      // Once the source reports a type Muzzle can map, the row stops being
      // custom and its fields become readable under the mapped vocabulary.
      items = [
        {
          externalRef: "kv-1",
          type: "login",
          fieldPresence: { username: false, password: true, totp: false, DB_PASSWORD: true },
          decryptable: true,
        },
      ];
      await syncSourcePresence(db, createSourceDirectory(db), source.id, registry);
      const cleared = getBindingView(db, importedRow.id);
      expect(cleared?.itemType).toBe("login");
      expect(cleared?.pending).toBe(false);

      // `password` belongs to `login`; the provider's own `DB_PASSWORD` keeps
      // its provider-declared readability under the mapped type.
      expect(
        await revealFromVault(
          db,
          registry,
          "ext_vw_kv_1",
          EXCLAVE_ID,
          "plain",
          undefined,
          "password",
        ),
      ).toMatchObject({ value: "p" });
      expect(
        await revealFromVault(
          db,
          registry,
          "ext_vw_kv_1",
          EXCLAVE_ID,
          "plain",
          undefined,
          "DB_PASSWORD",
        ),
      ).toMatchObject({ value: "d" });
      expect(revealCalls).toBe(2);
    } finally {
      cleanup();
    }
  });
});

describe("an enum config field", () => {
  test("accepts a listed value and rejects anything else instead of coercing", () => {
    const schema = {
      fields: [
        { name: "format", type: "enum", values: ["kv", "cli"], label: "Format" },
        { name: "note", type: "string", maxLength: 4, label: "Note" },
      ],
      together: [],
      atLeastOneOf: [],
    } as const satisfies ConfigSchema;

    expect(validateConfig(schema, { format: "cli" })).toEqual({ format: "cli" });
    expect(() => validateConfig(schema, { format: "json" })).toThrow(/must be one of: kv, cli/u);
    expect(() => validateConfig(schema, { note: "too long" })).toThrow(/at most 4/u);
  });
});

describe("an env config field", () => {
  test("accepts 128 chars, rejects 129, and stores the value verbatim", () => {
    const schema = {
      fields: [{ name: "tokenEnv", type: "env", required: true, label: "Token env" }],
      together: [],
      atLeastOneOf: [],
    } as const satisfies ConfigSchema;

    // The shared protocol rule (SOURCE_ENV_NAME_RE): same alphabet as the
    // inject rule, capped at 128 chars for the bounded config column.
    expect(validateConfig(schema, { tokenEnv: "A".repeat(128) })).toEqual({
      tokenEnv: "A".repeat(128),
    });
    expect(() => validateConfig(schema, { tokenEnv: "A".repeat(129) })).toThrow(
      /must be an environment variable name/u,
    );
    // Verbatim, like the server stores it: no trim, so surrounding spaces are
    // rejected rather than silently cleaned.
    expect(() => validateConfig(schema, { tokenEnv: " TOKEN " })).toThrow(
      /must be an environment variable name/u,
    );
    expect(validateConfig(schema, { tokenEnv: "MY_TOKEN" })).toEqual({ tokenEnv: "MY_TOKEN" });
  });
});
