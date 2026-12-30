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
import { getBindingView, syncSourcePresence } from "../src/features/external";
import {
  createSecret,
  getSecretRowByKey,
  toSecretRecord,
  updateSecretPolicy,
} from "../src/features/secrets/service";
import { validateSecretCreate } from "../src/features/secrets/validation";
import {
  createSource,
  createSourceDirectory,
  getSource,
  updateSource,
} from "../src/features/sources";
import { validateSourceCreate } from "../src/features/sources/validation";
import {
  listVault,
  provenanceForSecrets,
  revealFieldsFromVault,
  revealFromVault,
} from "../src/features/vault";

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

/** The caller exclave of every reveal in this file (0.10.8 T22 ACL gate). */
const EXCLAVE_ID = "ex_adapters_v4_test";

const SOURCE_DEFAULT_MODES = { plain: false, inject: true, browser: false } as const;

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
        modes: { plain: true, inject: true, browser: false },
        allowedDomains: [],
        allowedBins: [],
        note: "",
        requireApproval: false,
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
        defaultModes: { ...SOURCE_DEFAULT_MODES },
        enabled: true,
      });

      const provider = makeFakeProvider({});
      const registry = createProviderRegistry(() => ({ provider, maxConcurrent: 2 }));

      // Import reconciles every reported item; item-1 becomes ext_vw_github_prod.
      const report = await syncSourcePresence(db, createSourceDirectory(db), source.id, registry);
      expect(report.created).toBe(2);

      const importedRow = getSecretRowByKey(db, "ext_vw_github_prod");
      if (!importedRow) throw new Error("item-1 was not imported");
      const secret = toSecretRecord(importedRow);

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
      expect(extEntry.pending).toBe(false);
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
        defaultModes: { ...SOURCE_DEFAULT_MODES },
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

      await syncSourcePresence(db, createSourceDirectory(db), source.id, registry);
      const importedRow = getSecretRowByKey(db, "ext_vw_github_prod");
      if (!importedRow) throw new Error("item-1 was not imported");
      // The only operator-owned field the test needs: the binary allow-list.
      updateSecretPolicy(db, importedRow, { allowedBins: ["curl"], exclaveScope: "all" });

      // 1. Forbidden mode (plain=false) -> 0 provider calls
      const plainRes = await revealFromVault(
        db,
        registry,
        "ext_vw_github_prod",
        EXCLAVE_ID,
        "plain",
        undefined,
        "password",
      );
      expect(plainRes).toEqual({ error: "mode_forbidden", mode: "plain" });
      expect(revealCalls).toBe(0);

      // 2. Forbidden binary (cat not in ["curl"]) -> 0 provider calls
      const binRes = await revealFromVault(
        db,
        registry,
        "ext_vw_github_prod",
        EXCLAVE_ID,
        "inject",
        "cat",
        "password",
      );
      expect(binRes).toEqual({ error: "bin_not_allowed", command: "cat" });
      expect(revealCalls).toBe(0);

      // 2b. Requesting non-revealable "uris" field on login -> 0 provider calls
      const urisRes = await revealFromVault(
        db,
        registry,
        "ext_vw_github_prod",
        EXCLAVE_ID,
        "inject",
        "curl",
        "uris",
      );
      expect(urisRes).toEqual({ error: "field_not_found", field: "uris" });
      expect(revealCalls).toBe(0);

      // 3. Allowed binary -> 1 provider call
      const okRes = await revealFromVault(
        db,
        registry,
        "ext_vw_github_prod",
        EXCLAVE_ID,
        "inject",
        "curl",
        "password",
      );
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
        defaultModes: { ...SOURCE_DEFAULT_MODES },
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

      await syncSourcePresence(db, createSourceDirectory(db), source.id, registry);
      const importedRow = getSecretRowByKey(db, "ext_vw_github_prod");
      if (!importedRow) throw new Error("item-1 was not imported");
      updateSecretPolicy(db, importedRow, { modes: { plain: true }, exclaveScope: "all" });

      const results = await Promise.all([
        revealFromVault(
          db,
          registry,
          "ext_vw_github_prod",
          EXCLAVE_ID,
          "plain",
          undefined,
          "username",
          flight,
        ),
        revealFromVault(
          db,
          registry,
          "ext_vw_github_prod",
          EXCLAVE_ID,
          "plain",
          undefined,
          "password",
          flight,
        ),
        revealFromVault(
          db,
          registry,
          "ext_vw_github_prod",
          EXCLAVE_ID,
          "plain",
          undefined,
          "password",
          flight,
        ),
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
  options: {
    deletedAt?: string | null;
    decryptable?: boolean;
    revision?: string;
    type?: string;
    label?: string;
    fieldPresence?: Record<string, boolean>;
  } = {},
): ProviderSecretMeta {
  const decryptable = options.decryptable ?? true;
  const revision = options.revision ?? "rev-1";
  return {
    externalRef: ref,
    type: options.type ?? "login",
    label: options.label ?? ref,
    // A driver that cannot read an item declares no fields: `fieldPresence` is
    // what it is willing to reveal, and it is willing to reveal nothing.
    fieldPresence: decryptable
      ? (options.fieldPresence ?? { username: true, password: true, totp: false })
      : {},
    ...(decryptable ? { revision, updatedAt: `${revision}-at` } : {}),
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
        defaultModes: { ...SOURCE_DEFAULT_MODES },
        enabled: true,
      });

      const upstream = makeMutableProvider();
      upstream.set([upstreamItem("item-1")]);
      const registry = createProviderRegistry(() => ({
        provider: upstream.provider,
        maxConcurrent: 4,
      }));
      const directory = createSourceDirectory(db);

      await syncSourcePresence(db, directory, source.id, registry);
      const importedRow = getSecretRowByKey(db, "ext_vw_item_1");
      if (!importedRow) throw new Error("item-1 was not imported");
      // Operator-owned policy on top of the imported row.
      updateSecretPolicy(db, importedRow, {
        key: "ext_item_1",
        modes: { plain: true, inject: false, browser: false },
        // 0.10.8 T22: opt into legacy-style access (these tests exercise
        // reveal/policy behavior, not the per-exclave ACL).
        exclaveScope: "all",
      });

      const row = () =>
        db
          .query(
            "SELECT presence_json, revision, external_deleted_at, missing_since, last_check_at FROM secret_bindings WHERE external_ref = 'item-1'",
          )
          .get() as {
          presence_json: string;
          revision: string | null;
          external_deleted_at: string | null;
          missing_since: string | null;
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
        await revealFromVault(
          db,
          registry,
          "ext_item_1",
          EXCLAVE_ID,
          "plain",
          undefined,
          "password",
        ),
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
      //    its last real observation while the clock keeps aging. The policy
      //    row is never deleted.
      await Bun.sleep(5);
      upstream.set([]);
      const gone = await syncSourcePresence(db, directory, source.id, registry);
      expect(gone.missing).toEqual(["item-1"]);
      expect(gone.applied).toBe(0);
      expect(observationOf(row())).toEqual(observationOf(afterTrash));
      expect(row().missing_since).not.toBeNull();
      expect(row().last_check_at).not.toBe(afterUnreadable.last_check_at);
      expect(getSecretRowByKey(db, "ext_item_1")).toBeDefined();
      // The trash flag outlives the item upstream, so it keeps winning over
      // the absence: both facts are recorded, the stronger one answers.
      expect(
        await revealFromVault(
          db,
          registry,
          "ext_item_1",
          EXCLAVE_ID,
          "plain",
          undefined,
          "password",
        ),
      ).toEqual({
        error: "external_error",
        code: "deleted",
        detail: "item is in the upstream trash",
        sourceId: source.id,
      });

      // 4. Restored upstream: a complete read replaces the observation, so the
      //    trash flag and the missing mark clear on their own.
      upstream.set([upstreamItem("item-1")]);
      await syncSourcePresence(db, directory, source.id, registry);
      expect(observationOf(row())).toEqual(healthy);
      expect(row().missing_since).toBeNull();
      // The operator's policy survived the whole round trip.
      const policy = getSecretRowByKey(db, "ext_item_1");
      expect(policy?.plain).toBe(1);
      expect(policy?.inject).toBe(0);
    } finally {
      cleanup();
    }
  });
});

describe("import reconciliation", () => {
  test("one pass reports created, updated, unchanged and missing", async () => {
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
        defaultModes: { ...SOURCE_DEFAULT_MODES },
        enabled: true,
      });

      const upstream = makeMutableProvider();
      upstream.set([upstreamItem("item-1")]);
      const registry = createProviderRegistry(() => ({
        provider: upstream.provider,
        maxConcurrent: 4,
      }));
      const directory = createSourceDirectory(db);

      const first = await syncSourcePresence(db, directory, source.id, registry);
      expect(first).toMatchObject({
        checked: 1,
        created: 1,
        updated: 0,
        unchanged: 0,
        applied: 1,
        missing: [],
      });
      const importedRow = getSecretRowByKey(db, "ext_vw_item_1");
      if (!importedRow) throw new Error("item-1 was not imported");
      updateSecretPolicy(db, importedRow, { modes: { plain: true }, exclaveScope: "all" });

      // Nothing changed upstream: the row is only touched by the check clock.
      const second = await syncSourcePresence(db, directory, source.id, registry);
      expect(second).toMatchObject({
        checked: 1,
        created: 0,
        updated: 0,
        unchanged: 1,
        applied: 0,
        missing: [],
      });

      // A new revision is a real update.
      upstream.set([upstreamItem("item-1", { revision: "rev-2" })]);
      const third = await syncSourcePresence(db, directory, source.id, registry);
      expect(third).toMatchObject({
        checked: 1,
        created: 0,
        updated: 1,
        unchanged: 0,
        applied: 1,
        missing: [],
      });

      // Dropped upstream: missing, never deleted.
      upstream.set([]);
      const fourth = await syncSourcePresence(db, directory, source.id, registry);
      expect(fourth.checked).toBe(0);
      expect(fourth.missing).toEqual(["item-1"]);
      expect(getSecretRowByKey(db, "ext_vw_item_1")).toBeDefined();
      // Ops against the dropped item fail closed with a clear reason.
      expect(
        await revealFromVault(
          db,
          registry,
          "ext_vw_item_1",
          EXCLAVE_ID,
          "plain",
          undefined,
          "password",
        ),
      ).toEqual({
        error: "external_error",
        code: "missing",
        detail: "item is no longer reported by source",
        sourceId: source.id,
      });
    } finally {
      cleanup();
    }
  });

  test("defaultModes apply to imports only, never retroactively", async () => {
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
        defaultModes: { ...SOURCE_DEFAULT_MODES },
        enabled: true,
      });

      const upstream = makeMutableProvider();
      upstream.set([upstreamItem("item-1")]);
      const registry = createProviderRegistry(() => ({
        provider: upstream.provider,
        maxConcurrent: 4,
      }));
      const directory = createSourceDirectory(db);

      await syncSourcePresence(db, directory, source.id, registry);
      const firstRow = getSecretRowByKey(db, "ext_vw_item_1");
      if (!firstRow) throw new Error("item-1 was not imported");

      // The operator tightens the imported row; the source default then changes.
      updateSecretPolicy(db, firstRow, {
        modes: { plain: true, inject: false, browser: false },
        allowedBins: ["curl"],
        note: "operator note",
        exclaveScope: "all",
      });
      const sourceRow = getSource(db, source.id);
      if (!sourceRow) throw new Error("source row missing");
      updateSource(db, sourceRow, { defaultModes: { plain: true, browser: true } }, registry);

      upstream.set([upstreamItem("item-1"), upstreamItem("item-2")]);
      const report = await syncSourcePresence(db, directory, source.id, registry);
      expect(report.created).toBe(1);

      const existing = getSecretRowByKey(db, "ext_vw_item_1");
      const imported = getSecretRowByKey(db, "ext_vw_item_2");
      expect(existing?.plain).toBe(1);
      expect(existing?.inject).toBe(0);
      expect(existing?.browser).toBe(0);
      expect(existing?.allowed_bins).toBe(JSON.stringify(["curl"]));
      expect(existing?.note).toBe("operator note");
      // The new row arrived with the new defaults, not the old ones.
      expect(imported?.plain).toBe(1);
      expect(imported?.inject).toBe(1);
      expect(imported?.browser).toBe(1);
    } finally {
      cleanup();
    }
  });

  test("an unknown provider type imports pending, fails closed, and clears when mapped", async () => {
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
        defaultModes: { ...SOURCE_DEFAULT_MODES },
        enabled: true,
      });

      let revealCalls = 0;
      const upstream = makeMutableProvider();
      upstream.set([
        upstreamItem("ssh-1", {
          type: "ssh-key",
          label: "ssh key",
          fieldPresence: { privateKey: true, publicKey: true },
        }),
      ]);
      const registry = createProviderRegistry(() => ({
        provider: {
          ...upstream.provider,
          async reveal() {
            revealCalls += 1;
            return { fields: { username: "PRIVATE" }, freshness: "op" };
          },
        },
        maxConcurrent: 4,
      }));
      const directory = createSourceDirectory(db);

      await syncSourcePresence(db, directory, source.id, registry);
      const importedRow = getSecretRowByKey(db, "ext_vw_ssh_key");
      if (!importedRow) throw new Error("ssh-1 was not imported");
      updateSecretPolicy(db, importedRow, { modes: { plain: true }, exclaveScope: "all" });

      const binding = getBindingView(db, importedRow.id);
      expect(binding?.itemType).toBe("custom");
      expect(binding?.providerItemType).toBe("ssh-key");
      expect(binding?.pending).toBe(true);
      expect(binding?.pendingReason).toBe("unknown_type");

      // Fail closed with a clear reason, before any provider call.
      expect(
        await revealFromVault(
          db,
          registry,
          "ext_vw_ssh_key",
          EXCLAVE_ID,
          "plain",
          undefined,
          "privateKey",
        ),
      ).toEqual({
        error: "secret_pending",
        reason: "unknown_type",
        sourceId: source.id,
        providerType: "ssh-key",
      });
      expect(revealCalls).toBe(0);

      // The provenance surface says the same thing.
      const provenance = provenanceForSecrets(db, [importedRow.id]).get(importedRow.id);
      expect(provenance?.pending).toBe(true);
      expect(provenance?.pendingReason).toBe("unknown_type");
      expect(provenance?.providerItemType).toBe("ssh-key");

      // A later sync that reports a known type clears the pending state.
      upstream.set([upstreamItem("ssh-1", { type: "login", label: "ssh key" })]);
      await syncSourcePresence(db, directory, source.id, registry);
      const cleared = getBindingView(db, importedRow.id);
      expect(cleared?.itemType).toBe("login");
      expect(cleared?.pending).toBe(false);
      expect(cleared?.pendingReason).toBeNull();
      expect(
        await revealFromVault(
          db,
          registry,
          "ext_vw_ssh_key",
          EXCLAVE_ID,
          "plain",
          undefined,
          "username",
        ),
      ).toMatchObject({ value: "PRIVATE" });
      expect(revealCalls).toBe(1);
    } finally {
      cleanup();
    }
  });

  test("an item with no readable fields imports pending as empty_fields and clears on a field", async () => {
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
        defaultModes: { ...SOURCE_DEFAULT_MODES },
        enabled: true,
      });

      const upstream = makeMutableProvider();
      upstream.set([
        upstreamItem("empty-1", {
          fieldPresence: { username: false, password: false, totp: false },
        }),
      ]);
      const registry = createProviderRegistry(() => ({
        provider: upstream.provider,
        maxConcurrent: 4,
      }));
      const directory = createSourceDirectory(db);

      await syncSourcePresence(db, directory, source.id, registry);
      const importedRow = getSecretRowByKey(db, "ext_vw_empty_1");
      if (!importedRow) throw new Error("empty-1 was not imported");
      updateSecretPolicy(db, importedRow, { modes: { plain: true }, exclaveScope: "all" });

      const binding = getBindingView(db, importedRow.id);
      expect(binding?.pending).toBe(true);
      expect(binding?.pendingReason).toBe("empty_fields");
      expect(
        await revealFromVault(
          db,
          registry,
          "ext_vw_empty_1",
          EXCLAVE_ID,
          "plain",
          undefined,
          "password",
        ),
      ).toEqual({
        error: "secret_pending",
        reason: "empty_fields",
        sourceId: source.id,
      });

      // The next sync that sees a field clears it.
      upstream.set([upstreamItem("empty-1")]);
      await syncSourcePresence(db, directory, source.id, registry);
      const cleared = getBindingView(db, importedRow.id);
      expect(cleared?.pending).toBe(false);
      expect(cleared?.pendingReason).toBeNull();
    } finally {
      cleanup();
    }
  });

  test("a failed listing preserves bindings and flips the source to not decryptable", async () => {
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
        defaultModes: { ...SOURCE_DEFAULT_MODES },
        enabled: true,
      });

      const upstream = makeMutableProvider();
      upstream.set([upstreamItem("item-1")]);
      const registry = createProviderRegistry(() => ({
        provider: upstream.provider,
        maxConcurrent: 4,
      }));
      const directory = createSourceDirectory(db);

      await syncSourcePresence(db, directory, source.id, registry);
      const importedRow = getSecretRowByKey(db, "ext_vw_item_1");
      if (!importedRow) throw new Error("item-1 was not imported");
      updateSecretPolicy(db, importedRow, { modes: { plain: true }, exclaveScope: "all" });

      const before = db
        .query(
          "SELECT presence_json, revision, external_deleted_at, missing_since, last_check_at, decryptable FROM secret_bindings WHERE external_ref = 'item-1'",
        )
        .get();

      // The source locks: no observation at all, and the health records it.
      const locked = makeMutableProvider();
      const lockedRegistry = createProviderRegistry(() => ({
        provider: {
          ...locked.provider,
          async list(): Promise<ProviderListResult> {
            return { error: "locked", detail: "vault is locked" };
          },
        },
        maxConcurrent: 4,
      }));
      await expect(syncSourcePresence(db, directory, source.id, lockedRegistry)).rejects.toThrow(
        /vault is locked/u,
      );

      const after = db
        .query(
          "SELECT presence_json, revision, external_deleted_at, missing_since, last_check_at, decryptable FROM secret_bindings WHERE external_ref = 'item-1'",
        )
        .get();
      expect(after).toEqual(before);

      // The source's own health flipped, so the binding surfaces pending.
      const sourceRow = getSource(db, source.id);
      expect(sourceRow?.decryptable).toBe(0);
      expect(sourceRow?.last_error).toBe("vault is locked");

      const binding = getBindingView(db, importedRow.id);
      expect(binding?.pending).toBe(true);
      expect(binding?.pendingReason).toBe("not_decryptable");

      let revealCalls = 0;
      const revealRegistry = createProviderRegistry(() => ({
        provider: {
          ...locked.provider,
          async list(): Promise<ProviderListResult> {
            return { error: "locked" };
          },
          async reveal() {
            revealCalls += 1;
            return { fields: { password: "x" }, freshness: "op" };
          },
        },
        maxConcurrent: 4,
      }));
      expect(
        await revealFromVault(
          db,
          revealRegistry,
          "ext_vw_item_1",
          EXCLAVE_ID,
          "plain",
          undefined,
          "password",
        ),
      ).toEqual({
        error: "external_error",
        code: "not_decryptable",
        detail: "source cannot decrypt items",
        sourceId: source.id,
      });
      expect(revealCalls).toBe(0);
    } finally {
      cleanup();
    }
  });

  test("two upstream items sharing a label both import with distinct keys", async () => {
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
        defaultModes: { ...SOURCE_DEFAULT_MODES },
        enabled: true,
      });

      const upstream = makeMutableProvider();
      upstream.set([
        upstreamItem("ref-a", { label: "Prod DB" }),
        upstreamItem("ref-b", { label: "Prod DB" }),
      ]);
      const registry = createProviderRegistry(() => ({
        provider: upstream.provider,
        maxConcurrent: 4,
      }));

      const report = await syncSourcePresence(db, createSourceDirectory(db), source.id, registry);
      expect(report.created).toBe(2);
      expect(report.applied).toBe(2);

      const keys = (
        db.query("SELECT key FROM secrets WHERE key LIKE 'ext_vw_prod_db%'").all() as {
          key: string;
        }[]
      ).map((row) => row.key);
      expect(keys).toHaveLength(2);
      expect(new Set(keys).size).toBe(2);
      expect(keys).toContain("ext_vw_prod_db");
    } finally {
      cleanup();
    }
  });
});

describe("multi-field reveal (revealFieldsFromVault)", () => {
  async function setupBoundLogin(options: {
    onReveal?: (ref: string) => Promise<ProviderReveal>;
  }): Promise<{
    db: Database;
    cleanup: () => void;
    registry: ReturnType<typeof createProviderRegistry>;
    flight: ReturnType<typeof createSingleFlight>;
    revealCalls: () => number;
    key: string;
  }> {
    const { db, cleanup } = createTestDb();
    const source = createSource(db, {
      name: "vw",
      kind: "vaultwarden",
      baseUrl: "https://vault.example.com",
      config: { email: "test@example.com", masterPassword: "test-password" },
      credentialRef: null,
      refreshMode: "cache",
      refreshTtlMs: null,
      maxConcurrent: 4,
      defaultModes: { ...SOURCE_DEFAULT_MODES },
      enabled: true,
    });

    let revealCalls = 0;
    const provider = makeFakeProvider({
      async onReveal(ref) {
        revealCalls += 1;
        if (options.onReveal) return options.onReveal(ref);
        return {
          fields: { username: "octocat", password: "ext-multi-pw", totp: "ext-multi-totp" },
          freshness: "cache",
        };
      },
    });
    const registry = createProviderRegistry(() => ({ provider, maxConcurrent: 4 }));
    const flight = createSingleFlight();

    await syncSourcePresence(db, createSourceDirectory(db), source.id, registry);
    const importedRow = getSecretRowByKey(db, "ext_vw_github_prod");
    if (!importedRow) throw new Error("item-1 was not imported");
    updateSecretPolicy(db, importedRow, {
      allowedBins: ["curl"],
      modes: { inject: true },
      exclaveScope: "all",
    });

    return {
      db,
      cleanup,
      registry,
      flight,
      revealCalls: () => revealCalls,
      key: "ext_vw_github_prod",
    };
  }

  test("one external reveal call serves every requested field of one bound secret", async () => {
    const ctx = await setupBoundLogin({});
    try {
      const result = await revealFieldsFromVault(
        ctx.db,
        ctx.registry,
        ctx.key,
        EXCLAVE_ID,
        "inject",
        "curl",
        ["username", "password"],
        ctx.flight,
      );
      expect(ctx.revealCalls()).toBe(1);
      expect(result).toEqual({
        values: { username: "octocat", password: "ext-multi-pw" },
        // login sensitivity: password; username stays non-sensitive.
        sensitiveFields: ["password"],
        sourceId: expect.any(String),
      });
    } finally {
      ctx.cleanup();
    }
  });

  test("one missing field fails the whole external reveal with zero values", async () => {
    const ctx = await setupBoundLogin({});
    try {
      // `uris` is never a revealable string field: 0 provider calls.
      const urisRes = await revealFieldsFromVault(
        ctx.db,
        ctx.registry,
        ctx.key,
        EXCLAVE_ID,
        "inject",
        "curl",
        ["username", "uris"],
        ctx.flight,
      );
      expect(urisRes).toEqual({ error: "field_not_found", field: "uris" });
      expect(ctx.revealCalls()).toBe(0);

      // A field absent from the binding's presence map (a foreign name the
      // provider never declared).
      const absentRes = await revealFieldsFromVault(
        ctx.db,
        ctx.registry,
        ctx.key,
        EXCLAVE_ID,
        "inject",
        "curl",
        ["username", "cvv"],
        ctx.flight,
      );
      expect(absentRes).toEqual({ error: "field_not_found", field: "cvv" });
      expect(ctx.revealCalls()).toBe(0);

      // The provider answers but one value is empty: still zero values out.
      const emptyCtx = await setupBoundLogin({
        async onReveal() {
          return { fields: { username: "octocat", password: "" }, freshness: "cache" };
        },
      });
      try {
        const emptyRes = await revealFieldsFromVault(
          emptyCtx.db,
          emptyCtx.registry,
          emptyCtx.key,
          EXCLAVE_ID,
          "inject",
          "curl",
          ["username", "password"],
          emptyCtx.flight,
        );
        expect(emptyRes).toEqual({ error: "field_not_found", field: "password" });
        expect(emptyCtx.revealCalls()).toBe(1);
        expect(JSON.stringify(emptyRes)).not.toContain("octocat");
      } finally {
        emptyCtx.cleanup();
      }
    } finally {
      ctx.cleanup();
    }
  });

  test("the binary gate runs before any provider call in the multi-field path", async () => {
    const ctx = await setupBoundLogin({});
    try {
      const gated = await revealFieldsFromVault(
        ctx.db,
        ctx.registry,
        ctx.key,
        EXCLAVE_ID,
        "inject",
        "cat", // not in allowedBins ["curl"]
        ["username", "password"],
        ctx.flight,
      );
      expect(gated).toEqual({ error: "bin_not_allowed", command: "cat" });
      expect(ctx.revealCalls()).toBe(0);
    } finally {
      ctx.cleanup();
    }
  });

  test("the single-field wrapper delegates to the same core", async () => {
    const ctx = await setupBoundLogin({});
    try {
      // The wrapper walks the same path: mode + binary gate, one provider call.
      expect(
        await revealFromVault(
          ctx.db,
          ctx.registry,
          ctx.key,
          EXCLAVE_ID,
          "inject",
          "curl",
          "password",
        ),
      ).toEqual({ value: "ext-multi-pw", sourceId: expect.any(String) });
      expect(ctx.revealCalls()).toBe(1);
    } finally {
      ctx.cleanup();
    }
  });
});
