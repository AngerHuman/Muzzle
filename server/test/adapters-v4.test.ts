import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDatabase } from "../src/core/db";
import type {
  ProviderListResult,
  ProviderReveal,
  ProviderSecretMeta,
  SecretProvider,
} from "../src/core/providers/port";
import { runProcess, sanitizeDiagnostic } from "../src/core/providers/process";
import { createProviderRegistry } from "../src/core/providers/registry";
import { createSingleFlight } from "../src/core/providers/singleflight";
import { bindExternalItem, getBindingView, syncSourcePresence } from "../src/features/external";
import { createSecret } from "../src/features/secrets/service";
import { validateSecretCreate } from "../src/features/secrets/validation";
import { createSource, createSourceDirectory } from "../src/features/sources";
import { validateSourceCreate } from "../src/features/sources/validation";
import { listVault, revealFromVault } from "../src/features/vault";

function createTestDb(): { db: Database; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-v4-"));
  const db = openDatabase(join(dir, "muzzle.db"));
  return {
    db,
    cleanup: () => {
      db.close();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

function makeFakeProvider(options: {
  onReveal?: (ref: string) => Promise<ProviderReveal>;
}): SecretProvider {
  return {
    async probe() {
      return { ok: true, status: "unlocked", syncedAt: "2026-11-29T00:00:00.000Z" };
    },
    async list(): Promise<ProviderListResult> {
      return {
        items: [
          {
            externalRef: "item-1",
            type: "login",
            label: "GitHub Prod",
            fieldPresence: { username: true, password: true, totp: false },
            uris: [{ uri: "https://user:pass@github.com/login?token=123#frag", match: "host" }],
            revision: "rev-1",
            updatedAt: "2026-11-29T00:00:00.000Z",
            deletedAt: null,
            decryptable: true,
          },
          {
            externalRef: "item-2",
            type: "text",
            label: "API Key",
            fieldPresence: { value: true },
            revision: "rev-2",
            deletedAt: null,
            decryptable: true,
          },
        ],
      };
    },
    async reveal(ref) {
      if (options.onReveal) return options.onReveal(ref.ref);
      return {
        fields: { username: "octocat", password: "super-secret-password" },
        revision: "rev-1",
        freshness: "cache",
      };
    },
  };
}

describe("v4 Policy vs Value separation", () => {
  test("secrets table has no data column; local lives in secret_values, external in secret_bindings", async () => {
    const { db, cleanup } = createTestDb();
    try {
      const cols = (db.query("PRAGMA table_info(secrets)").all() as { name: string }[]).map(
        (c) => c.name,
      );
      expect(cols).not.toContain("data");

      const local = createSecret(db, {
        key: "local_key",
        type: "text",
        data: { type: "text", value: "local-val" },
        modes: { plain: true, inject: true, rest: false },
        allowedDomains: [],
        allowedBins: [],
        note: "",
      });

      const localVal = db
        .query("SELECT data FROM secret_values WHERE secret_id = ?")
        .get(local.id) as { data: string } | null;
      expect(localVal).not.toBeNull();

      const source = createSource(db, {
        name: "vw",
        kind: "vaultwarden",
        baseUrl: "https://vault.example.com",
        config: { email: "test@example.com", masterPassword: "test-password" },
        credentialRef: null,
        refreshMode: "cache",
        refreshTtlMs: null,
        maxConcurrent: 2,
        enabled: true,
      });

      const provider = makeFakeProvider({});
      const registry = createProviderRegistry(() => ({ provider, maxConcurrent: 2 }));

      const { secret } = await bindExternalItem(
        db,
        createSourceDirectory(db),
        source.id,
        { externalRef: "item-1", modes: { plain: false, inject: true, rest: false } },
        registry,
      );

      // External secret has NO row in secret_values (never a fake '{}')
      const extVal = db.query("SELECT data FROM secret_values WHERE secret_id = ?").get(secret.id);
      expect(extVal).toBeNull();
      expect(getBindingView(db, secret.id)?.externalRef).toBe("item-1");

      // listVault projects both cleanly without any corrupt flag
      const listing = listVault(db);
      const extEntry = listing.secrets.find((s) => s.key === secret.key) as unknown as Record<
        string,
        unknown
      >;
      expect(extEntry).toBeDefined();
      expect(extEntry.origin).toBe("external");
      expect(extEntry.corrupt).toBeUndefined();
      expect(extEntry.fields).toEqual({
        username: "<REDACTED>",
        password: "<REDACTED>",
        totp: "EMPTY",
      });
      // URIs are stripped of userinfo/query/fragment
      expect(extEntry.uris).toEqual([{ uri: "https://github.com/login", match: "host" }]);
    } finally {
      cleanup();
    }
  });

  test("policy gate runs BEFORE external provider (forbidden mode/bin never calls reveal)", async () => {
    const { db, cleanup } = createTestDb();
    try {
      const source = createSource(db, {
        name: "vw",
        kind: "vaultwarden",
        baseUrl: "https://vault.example.com",
        config: { email: "test@example.com", masterPassword: "test-password" },
        credentialRef: null,
        refreshMode: "cache",
        refreshTtlMs: null,
        maxConcurrent: 2,
        enabled: true,
      });

      let revealCalls = 0;
      const provider = makeFakeProvider({
        async onReveal() {
          revealCalls += 1;
          return { fields: { password: "secret" }, freshness: "cache" };
        },
      });
      const registry = createProviderRegistry(() => ({ provider, maxConcurrent: 2 }));

      const { secret } = await bindExternalItem(
        db,
        createSourceDirectory(db),
        source.id,
        {
          externalRef: "item-1",
          modes: { plain: false, inject: true, rest: false },
          allowedBins: ["curl"],
        },
        registry,
      );

      // 1. Forbidden mode (plain=false) -> 0 provider calls
      const plainRes = await revealFromVault(
        db,
        registry,
        secret.key,
        "plain",
        undefined,
        "password",
      );
      expect(plainRes).toEqual({ error: "mode_forbidden", mode: "plain" });
      expect(revealCalls).toBe(0);

      // 2. Forbidden binary (cat not in ["curl"]) -> 0 provider calls
      const binRes = await revealFromVault(db, registry, secret.key, "inject", "cat", "password");
      expect(binRes).toEqual({ error: "bin_not_allowed", command: "cat" });
      expect(revealCalls).toBe(0);

      // 2b. Requesting non-revealable "uris" field on login -> 0 provider calls
      const urisRes = await revealFromVault(db, registry, secret.key, "inject", "curl", "uris");
      expect(urisRes).toEqual({ error: "field_not_found", field: "uris" });
      expect(revealCalls).toBe(0);

      // 3. Allowed binary -> 1 provider call
      const okRes = await revealFromVault(db, registry, secret.key, "inject", "curl", "password");
      expect(okRes).toEqual({ value: "secret", sourceId: source.id });
      expect(revealCalls).toBe(1);
    } finally {
      cleanup();
    }
  });

  test("single-flight deduplicates concurrent reveals for the same bound key", async () => {
    const { db, cleanup } = createTestDb();
    try {
      const source = createSource(db, {
        name: "vw",
        kind: "vaultwarden",
        baseUrl: "https://vault.example.com",
        config: { email: "test@example.com", masterPassword: "test-password" },
        credentialRef: null,
        refreshMode: "cache",
        refreshTtlMs: null,
        maxConcurrent: 4,
        enabled: true,
      });

      let revealCalls = 0;
      const provider = makeFakeProvider({
        async onReveal() {
          revealCalls += 1;
          await Bun.sleep(30);
          return {
            fields: { username: "octocat", password: "pw" },
            freshness: "cache",
          };
        },
      });
      const registry = createProviderRegistry(() => ({ provider, maxConcurrent: 4 }));
      const flight = createSingleFlight();

      const { secret } = await bindExternalItem(
        db,
        createSourceDirectory(db),
        source.id,
        { externalRef: "item-1", modes: { plain: true, inject: true, rest: false } },
        registry,
      );

      const results = await Promise.all([
        revealFromVault(db, registry, secret.key, "plain", undefined, "username", flight),
        revealFromVault(db, registry, secret.key, "plain", undefined, "password", flight),
        revealFromVault(db, registry, secret.key, "plain", undefined, "password", flight),
      ]);

      expect(revealCalls).toBe(1);
      expect(results).toEqual([
        { value: "octocat", sourceId: source.id },
        { value: "pw", sourceId: source.id },
        { value: "pw", sourceId: source.id },
      ]);
    } finally {
      cleanup();
    }
  });

  test("migrates pre-v4 secrets.data into secret_values and drops secrets.data", () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-v4-mig-"));
    const dbPath = join(dir, "legacy.db");
    try {
      const raw = new Database(dbPath, { create: true });
      raw.exec(`
        CREATE TABLE secrets (
          id TEXT PRIMARY KEY,
          key TEXT NOT NULL UNIQUE,
          type TEXT NOT NULL DEFAULT 'text',
          data TEXT NOT NULL DEFAULT '{}',
          plain INTEGER NOT NULL DEFAULT 0,
          inject INTEGER NOT NULL DEFAULT 1,
          rest INTEGER NOT NULL DEFAULT 1,
          allowed_domains TEXT NOT NULL DEFAULT '[]',
          allowed_bins TEXT NOT NULL DEFAULT '[]',
          note TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        INSERT INTO secrets VALUES (
          'sec_legacy', 'legacy_key', 'text', '{"type":"text","value":"migrated-val"}',
          1, 1, 0, '[]', '[]', 'hello', '2026-01-01', '2026-01-01'
        );
      `);
      raw.close();

      const db = openDatabase(dbPath);
      const cols = (db.query("PRAGMA table_info(secrets)").all() as { name: string }[]).map(
        (c) => c.name,
      );
      expect(cols).not.toContain("data");

      const val = db
        .query("SELECT data FROM secret_values WHERE secret_id = 'sec_legacy'")
        .get() as { data: string } | null;
      expect(val?.data).toBe('{"type":"text","value":"migrated-val"}');
      db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("process transport hygiene", () => {
  test("sanitizeDiagnostic redacts credentials BEFORE length capping", () => {
    const secret = "MY_SUPER_SECRET_SESSION_KEY_12345";
    const prefix = "x".repeat(290);
    const out = sanitizeDiagnostic(`${prefix} ${secret} tail`, [secret]);
    expect(out).not.toContain("MY_SUPER_SECRET");
    expect(out.length).toBeLessThanOrEqual(300);
  });

  test("runProcess kills subprocess on oversize output", async () => {
    const res = await runProcess({
      argv: [process.execPath, "-e", "process.stdout.write('A'.repeat(20000))"],
      env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
      timeoutMs: 5_000,
      outputCapBytes: 1024,
    });
    expect(res.kind).toBe("size");
  });

  test("runProcess kills subprocess on timeout", async () => {
    const res = await runProcess({
      argv: [process.execPath, "-e", "setTimeout(() => {}, 10000)"],
      env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
      timeoutMs: 120,
      outputCapBytes: 4096,
    });
    expect(res.kind).toBe("timeout");
  });
});

describe("v4 security & validation guards", () => {
  test("ext_ prefix is reserved and rejected on local secret create", () => {
    expect(() =>
      validateSecretCreate({
        key: "ext_vw_prod",
        value: "nope",
      }),
    ).toThrow(/ext_/u);
  });

  test("vaultwarden source validation requires baseUrl, email, and masterPassword", () => {
    expect(() =>
      validateSourceCreate({
        name: "vw",
        kind: "vaultwarden",
        config: { email: "test@example.com", masterPassword: "test-password" },
      }),
    ).toThrow(/baseUrl/u);
    expect(() =>
      validateSourceCreate({
        name: "vw",
        kind: "vaultwarden",
        baseUrl: "https://vault.example.com",
        config: { email: "not-an-email", masterPassword: "test-password" },
      }),
    ).toThrow(/email/u);
  });

  test("syncSourcePresence returns 404 for unknown source id", async () => {
    const { db, cleanup } = createTestDb();
    try {
      const registry = createProviderRegistry(() => undefined);
      await expect(
        syncSourcePresence(db, createSourceDirectory(db), "src_nonexistent", registry),
      ).rejects.toThrow(/Source not found/u);
    } finally {
      cleanup();
    }
  });
});

/** Provider whose listing the test drives, so one pass can differ from the next. */
function makeMutableProvider(): {
  provider: SecretProvider;
  set: (next: ProviderSecretMeta[]) => void;
} {
  let items: ProviderSecretMeta[] = [];
  return {
    set(next) {
      items = next;
    },
    provider: {
      async probe() {
        return { ok: true, status: "unlocked", syncedAt: "2026-11-29T00:00:00.000Z" };
      },
      async list(): Promise<ProviderListResult> {
        return { items };
      },
      async reveal() {
        return { error: "not_found" };
      },
    },
  };
}

function upstreamItem(
  ref: string,
  options: { deletedAt?: string | null; decryptable?: boolean } = {},
): ProviderSecretMeta {
  const decryptable = options.decryptable ?? true;
  return {
    externalRef: ref,
    type: "login",
    label: ref,
    // A driver that cannot read an item declares no fields: `fieldPresence` is
    // what it is willing to reveal, and it is willing to reveal nothing.
    fieldPresence: decryptable ? { username: true, password: true, totp: false } : {},
    ...(decryptable ? { revision: "rev-1", updatedAt: "2026-11-29T00:00:00.000Z" } : {}),
    deletedAt: options.deletedAt ?? null,
    decryptable,
  };
}

describe("v4 upstream deletion is evidence, not a mirror of the last read", () => {
  test("only a complete read replaces a binding; a failed or absent one only ages it", async () => {
    const { db, cleanup } = createTestDb();
    try {
      const source = createSource(db, {
        name: "vw",
        kind: "vaultwarden",
        baseUrl: "https://vault.example.com",
        config: { email: "test@example.com", masterPassword: "test-password" },
        credentialRef: null,
        refreshMode: "op",
        refreshTtlMs: null,
        maxConcurrent: 4,
        enabled: true,
      });

      const upstream = makeMutableProvider();
      upstream.set([upstreamItem("item-1")]);
      const registry = createProviderRegistry(() => ({
        provider: upstream.provider,
        maxConcurrent: 4,
      }));
      const directory = createSourceDirectory(db);

      await bindExternalItem(
        db,
        directory,
        source.id,
        {
          externalRef: "item-1",
          key: "ext_item_1",
          modes: { plain: true, inject: false, rest: false },
        },
        registry,
      );

      const row = () =>
        db
          .query(
            "SELECT presence_json, revision, external_deleted_at, last_check_at FROM secret_bindings WHERE external_ref = 'item-1'",
          )
          .get() as {
          presence_json: string;
          revision: string | null;
          external_deleted_at: string | null;
          last_check_at: string;
        };
      const observationOf = ({
        presence_json,
        revision,
        external_deleted_at,
      }: ReturnType<typeof row>) => ({
        presence_json,
        revision,
        external_deleted_at,
      });

      const healthy = observationOf(row());
      expect(healthy).toEqual({
        presence_json: '{"username":true,"password":true,"totp":false}',
        revision: "rev-1",
        external_deleted_at: null,
      });

      // 1. The source moves the item to its trash and reports a timestamp.
      upstream.set([upstreamItem("item-1", { deletedAt: "2026-11-30T18:16:42.908Z" })]);
      const trashed = await syncSourcePresence(db, directory, source.id, registry);
      expect(trashed.missing).toEqual([]);
      expect(row().external_deleted_at).toBe("2026-11-30T18:16:42.908Z");
      expect(
        await revealFromVault(db, registry, "ext_item_1", "plain", undefined, "password"),
      ).toEqual({
        error: "external_error",
        code: "deleted",
        detail: "item is in the upstream trash",
        sourceId: source.id,
      });

      // 2. A read that cannot decrypt the item is not an observation at all: it
      //    must not blank the field map, the revision or the trash flag. Only the
      //    "we asked" clock moves.
      const afterTrash = row();
      await Bun.sleep(5);
      upstream.set([upstreamItem("item-1", { decryptable: false })]);
      await syncSourcePresence(db, directory, source.id, registry);
      const afterUnreadable = row();
      expect(observationOf(afterUnreadable)).toEqual(observationOf(afterTrash));
      expect(afterUnreadable.last_check_at).not.toBe(afterTrash.last_check_at);

      // 3. The source stops listing it: reported as missing, and the row keeps
      //    its last real observation while the clock keeps aging.
      await Bun.sleep(5);
      upstream.set([]);
      const gone = await syncSourcePresence(db, directory, source.id, registry);
      expect(gone.missing).toEqual(["item-1"]);
      expect(gone.applied).toBe(0);
      expect(observationOf(row())).toEqual(observationOf(afterTrash));
      expect(row().last_check_at).not.toBe(afterUnreadable.last_check_at);

      // 4. Restored upstream: a complete read replaces the observation, so the
      //    trash flag clears on its own.
      upstream.set([upstreamItem("item-1")]);
      await syncSourcePresence(db, directory, source.id, registry);
      expect(observationOf(row())).toEqual(healthy);
    } finally {
      cleanup();
    }
  });
});
