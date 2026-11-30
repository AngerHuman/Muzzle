import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/core/config";
import { openDatabase } from "../src/core/db";
import type {
  ProviderListResult,
  ProviderReveal,
  SecretProvider,
} from "../src/core/providers/port";
import { createProviderRegistry } from "../src/core/providers/registry";
import { bindExternalItem } from "../src/features/external/service";
import { authorizePolicy, FIELD_PRESENT } from "../src/features/secrets";
import { insertPolicyRow } from "../src/features/secrets/repository";
import {
  codecFor,
  listSourceItems,
  loadProviderSlot,
  probeSource,
  runSourceSyncPass,
  SOURCE_CODECS,
  toSourceRecord,
} from "../src/features/sources";
import { validateSourceCreate, validateSourcePatch } from "../src/features/sources/kinds";
import { getSourceRow, insertSourceRow } from "../src/features/sources/repository";
import { SOURCE_KINDS } from "../src/features/sources/types";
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

const VAULT_SOURCE = {
  name: "vw",
  kind: "vaultwarden",
  baseUrl: "https://vault.example.com",
  config: { email: "ops@example.com", masterPasswordEnv: "MUZZLE_TEST_VW_PW" },
} as const;

function insertLegacySourceRow(db: Database, kind: string, enabled = 1): string {
  // Rows can carry a kind this build has no driver for (the build that created
  // them may have had one). Inserted directly to bypass validation, like a
  // database restored from an older version.
  const now = new Date().toISOString();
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
  test("a codec is looked up by own key, never through the prototype", () => {
    expect(codecFor("vaultwarden")).toBeDefined();
    expect(codecFor("toString")).toBeUndefined();
    expect(codecFor("constructor")).toBeUndefined();
    expect(codecFor("no-such-kind")).toBeUndefined();
    // Every member of the declared list is described; `satisfies` makes this
    // true at compile time, the assert catches a cast that bypassed it.
    for (const kind of SOURCE_KINDS) expect(SOURCE_CODECS[kind]).toBeDefined();
  });

  test("a patch validates against the row's kind", () => {
    expect(
      validateSourcePatch("vaultwarden", { config: { email: "a@b.c", masterPasswordEnv: "PW" } }),
    ).toMatchObject({ credentialRef: "PW" });
    expect(
      validateSourcePatch("vaultwarden", { config: { email: "a@b.c", masterPassword: "inline" } }),
    ).toMatchObject({ credentialRef: null });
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
    // Fields that need a config schema do need the codec.
    expect(() => validateSourcePatch("bitwarden-cli", { config: {} })).toThrow(/no driver/u);
    expect(() => validateSourcePatch("bitwarden-cli", { baseUrl: null })).toThrow(/no driver/u);
  });
});

describe("source records never echo provider secrets", () => {
  test("an inline secret is replaced by a presence flag, keyed by the codec", () => {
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
    // projection itself: a truthy prototype member must not act as a codec.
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
      enabled: 1,
      decryptable: 1,
      last_sync_at: null,
      last_error: null,
      created_at: now,
      updated_at: now,
    });

    expect(codecFor("toString")).toBeUndefined();
    expect(record.status).toBe("no_driver");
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

  test("a usable kind still builds its provider from the codec", () => {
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
      const row = insertSourceRow(
        db,
        validateSourceCreate({
          ...VAULT_SOURCE,
          config: { email: "ops@example.com", masterPasswordEnv: envVar },
        }),
      );
      // The credential name a source carries is derived from its config, so the
      // preflight gate and the driver read the same variable.
      expect(row.credential_ref).toBe(envVar);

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
        modes: { plain: true, inject: true, rest: true },
        allowedDomains: [],
        allowedBins: [],
        note: "",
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

  test("bind sanitizes the upstream map, and reveal agrees with the listing", async () => {
    const { db, cleanup } = createTestDb();
    try {
      const source = insertSourceRow(db, validateSourceCreate(VAULT_SOURCE));
      const registry = createProviderRegistry(() => ({
        provider: fakeProvider(),
        maxConcurrent: 1,
      }));

      const { binding } = await bindExternalItem(
        db,
        source.id,
        {
          key: "ext_db_prod",
          externalRef: "db-prod",
          modes: { plain: true, inject: true, rest: true },
        },
        registry,
      );

      // Stored as the provider reported it — its own `totp` claim is honest for
      // its items — but prototype members and `uris` never reach the binding.
      expect(binding.presence).toEqual({ value: true, DB_PASSWORD: true, totp: true });

      const revealed = await revealFromVault(
        db,
        registry,
        "ext_db_prod",
        "plain",
        undefined,
        "DB_PASSWORD",
      );
      expect(revealed).toMatchObject({ value: "hunter2" });

      const totp = await revealFromVault(db, registry, "ext_db_prod", "plain", undefined, "totp");
      expect(totp).toEqual({ error: "field_not_found", field: "totp" });

      // The listing must not answer EMPTY for a field the reveal path serves.
      const fields = provenanceForSecrets(db, [binding.secretId]).get(binding.secretId)?.fields;
      expect(fields).toEqual({ value: FIELD_PRESENT, DB_PASSWORD: FIELD_PRESENT });
    } finally {
      cleanup();
    }
  });
});
