/**
 * Unit tests for browser fill_secret resolution (fill-policy.ts).
 *
 * Local-vault regression plus the external (provider-bound) path driven by a
 * mock ProviderRegistry/SecretProvider: policy order (provider never called
 * when a check denies), fail-closed binding/source/provider state mappings,
 * TOTP/MFA refusal, value validation, single-flight dedup, and no value
 * material in any error.
 */

import type { Database } from "bun:sqlite";
import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDatabase } from "../src/core/db";
import {
  type ExternalRef,
  type ProviderRegistry,
  type ProviderReveal,
  RegistryError,
  type SecretProvider,
} from "../src/core/providers/port";
import { createSingleFlight, type SingleFlight } from "../src/core/providers/singleflight";
import { resolveBrowserFill } from "../src/features/browser/fill-policy";
import type { BrowserServiceErrorCode } from "../src/features/browser/service";
import { insertBindingRow } from "../src/features/external/repository";
import { insertSecretRow } from "../src/features/secrets/repository";
import { validateSecretCreate } from "../src/features/secrets/validation";
import { insertSourceRow } from "../src/features/sources/repository";
import { validateSourceCreate } from "../src/features/sources/validation";

const HOST = "login.test";
const SECRET_PASSWORD = "s3cret-fill-password";
const EXTERNAL_PASSWORD = "ext-s3cret-password";
/** The caller exclave of every fill in this file (0.10.8 T22 ACL gate). */
const EXCLAVE_ID = "ex_browser_fill_test";

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()?.();
});

function createTestDb(): Database {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-browser-fill-"));
  const db = openDatabase(join(dir, "muzzle.db"));
  cleanups.push(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return db;
}

/** Inserts a local-vault login secret; returns its row id. */
function insertLocalLogin(
  db: Database,
  key: string,
  data: { username?: string; password?: string; totp?: string | null },
  allowedDomains: string[] = [HOST],
): string {
  const row = insertSecretRow(db, {
    ...validateSecretCreate({
      key,
      type: "login",
      data: { type: "login", ...data },
      // 0.10.8 T22: new secrets default to all modes off / deny-all ACL /
      // empty-domain deny. These tests exercise the fill policy itself, so
      // they opt into browser mode + legacy-style access explicitly, and
      // default the domain policy to the test host.
      modes: { plain: false, inject: false, browser: true },
    }),
    exclaveScope: "all",
  });
  db.query("UPDATE secrets SET allowed_domains = ? WHERE id = ?").run(
    JSON.stringify(allowedDomains),
    row.id,
  );
  return row.id;
}

interface ExternalOptions {
  presence?: Record<string, boolean>;
  itemType?: string;
  sourceEnabled?: boolean;
  sourceDecryptable?: boolean;
  bindingDecryptable?: boolean;
  deleted?: boolean;
  missing?: boolean;
  revision?: string | null;
  refreshMode?: "op" | "cache";
  allowedDomains?: string[];
}

/** Inserts a source + login secret + binding; returns ids. */
function insertExternalLogin(
  db: Database,
  key: string,
  opts: ExternalOptions = {},
): {
  secretId: string;
  sourceId: string;
} {
  const source = insertSourceRow(
    db,
    validateSourceCreate({
      name: "vw",
      kind: "vaultwarden",
      baseUrl: "https://vault.example.com",
      config: { email: "ops@example.com", masterPassword: "test-master-password" },
    }),
  );
  if (opts.sourceEnabled === false) {
    db.query("UPDATE secret_sources SET enabled = 0 WHERE id = ?").run(source.id);
  }
  if (opts.sourceDecryptable === false) {
    db.query("UPDATE secret_sources SET decryptable = 0 WHERE id = ?").run(source.id);
  }
  if (opts.refreshMode) {
    db.query("UPDATE secret_sources SET refresh_mode = ? WHERE id = ?").run(
      opts.refreshMode,
      source.id,
    );
  }
  const row = insertSecretRow(db, {
    ...validateSecretCreate({
      key,
      type: "login",
      data: { type: "login", username: "alice", password: "local-placeholder" },
      // 0.10.8 T22: see insertLocalLogin — explicit browser mode + access.
      modes: { plain: false, inject: false, browser: true },
    }),
    exclaveScope: "all",
  });
  // A pure external secret carries no local value payload.
  db.query("DELETE FROM secret_values WHERE secret_id = ?").run(row.id);
  // 0.10.8 T22: an absent domain policy defaults to the test host (empty now
  // means deny-all); tests that exercise the empty/corrupt policy overwrite
  // the column directly.
  db.query("UPDATE secrets SET allowed_domains = ? WHERE id = ?").run(
    JSON.stringify(opts.allowedDomains ?? [HOST]),
    row.id,
  );
  insertBindingRow(db, {
    secretId: row.id,
    sourceId: source.id,
    externalRef: "item-1",
    itemType: (opts.itemType ?? "login") as never,
    providerItemType: opts.itemType ?? "login",
    presenceJson: JSON.stringify(opts.presence ?? { username: true, password: true }),
    urisJson: "[]",
    revision: opts.revision === undefined ? "rev-1" : opts.revision,
    updatedAt: null,
    decryptable: opts.bindingDecryptable === false ? 0 : 1,
  });
  if (opts.deleted) {
    db.query("UPDATE secret_bindings SET external_deleted_at = ? WHERE secret_id = ?").run(
      new Date().toISOString(),
      row.id,
    );
  }
  if (opts.missing) {
    db.query("UPDATE secret_bindings SET missing_since = ? WHERE secret_id = ?").run(
      new Date().toISOString(),
      row.id,
    );
  }
  return { secretId: row.id, sourceId: source.id };
}

interface MockProvider {
  provider: SecretProvider;
  calls: ExternalRef[];
}

/** A mock provider whose reveal answer is swappable per test. */
function mockProvider(answer: () => ProviderReveal | Promise<ProviderReveal>): MockProvider {
  const calls: ExternalRef[] = [];
  const provider: SecretProvider = {
    async probe() {
      return { ok: true };
    },
    async list() {
      return { items: [] };
    },
    async reveal(ref: ExternalRef): Promise<ProviderReveal> {
      calls.push(ref);
      return answer();
    },
  };
  return { provider, calls };
}

/** A hand-rolled registry around the mock provider, with injectable failures. */
function mockRegistry(
  mock: MockProvider,
  opts: { registryError?: RegistryError; throwError?: Error } = {},
): ProviderRegistry {
  return {
    async withProvider<T>(
      _sourceId: string,
      fn: (provider: SecretProvider) => Promise<T>,
    ): Promise<T> {
      if (opts.registryError) throw opts.registryError;
      if (opts.throwError) throw opts.throwError;
      return fn(mock.provider);
    },
    invalidate: () => {},
    dispose: () => {},
  };
}

const okReveal = (fields: Record<string, string>): ProviderReveal => ({
  fields,
  freshness: "op",
});

async function resolve(
  db: Database,
  key: string,
  providers: { registry?: ProviderRegistry; flight?: SingleFlight } = {},
  host: string | null = HOST,
  requestedField?: "username" | "password",
) {
  return resolveBrowserFill(db, key, host, EXCLAVE_ID, providers, requestedField);
}

describe("resolveBrowserFill — local vault (regression)", () => {
  test("resolves username/password from the local value store", async () => {
    const db = createTestDb();
    insertLocalLogin(db, "poc-login", { username: "alice", password: SECRET_PASSWORD });
    const res = await resolve(db, "poc-login");
    expect(res).toEqual({ ok: true, values: { username: "alice", password: SECRET_PASSWORD } });
  });

  test("omits username when the local secret has none", async () => {
    const db = createTestDb();
    insertLocalLogin(db, "poc-login", { password: SECRET_PASSWORD });
    const res = await resolve(db, "poc-login");
    expect(res).toEqual({ ok: true, values: { password: SECRET_PASSWORD } });
  });

  test("refuses a non-login local secret", async () => {
    const db = createTestDb();
    insertSecretRow(db, {
      ...validateSecretCreate({
        key: "poc-login",
        type: "text",
        data: { type: "text", value: "x" },
        // 0.10.8 T22: opt into browser mode + access so the TYPE check (not
        // the ACL/mode/domain gates) is what refuses this secret.
        modes: { plain: false, inject: false, browser: true },
        allowedDomains: [HOST],
      }),
      exclaveScope: "all",
    });
    const res = await resolve(db, "poc-login");
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("secret_unsupported");
  });

  test("refuses local TOTP material as human_required", async () => {
    const db = createTestDb();
    insertLocalLogin(db, "poc-login", { password: SECRET_PASSWORD, totp: "JBSWY3DPEHPK3PXP" });
    const res = await resolve(db, "poc-login");
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("human_required");
  });

  test("refuses a local secret without a password", async () => {
    const db = createTestDb();
    const id = insertLocalLogin(db, "poc-login", { username: "alice", password: SECRET_PASSWORD });
    // The create DTO requires a password; strip it from the stored blob to
    // simulate a degraded local record.
    db.query("UPDATE secret_values SET data = ? WHERE secret_id = ?").run(
      JSON.stringify({ type: "login", username: "alice" }),
      id,
    );
    const res = await resolve(db, "poc-login");
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("secret_unsupported");
  });

  test("refuses an unknown key", async () => {
    const db = createTestDb();
    const res = await resolve(db, "poc-login");
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("secret_unsupported");
  });
});

describe("resolveBrowserFill — policy order (provider never called on deny)", () => {
  test("0.10.8 T22: an empty allowed_domains denies every host (fail-closed), provider untouched", async () => {
    const db = createTestDb();
    // Explicitly empty policy: under the fail-closed defaults an empty list
    // is deny-all — it used to mean "no restriction".
    insertExternalLogin(db, "ext-login", { allowedDomains: [] });
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) }, "evil.test");
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("not_allowed");
    expect(mock.calls).toHaveLength(0);
  });

  test("no session host yet with a configured domain policy → not_allowed, provider untouched", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", { allowedDomains: ["login.test"] });
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) }, null);
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("not_allowed");
    expect(mock.calls).toHaveLength(0);
  });

  test("secret allowed_domains denying the host → not_allowed, provider untouched", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", { allowedDomains: ["other.test"] });
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("not_allowed");
    expect(mock.calls).toHaveLength(0);
  });

  test("secret allowed_domains covering the host → resolves", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", { allowedDomains: ["login.test"] });
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(true);
  });

  test('wildcard "*.example.com" entries match subdomains only (case-insensitive)', async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", { allowedDomains: ["*.example.com"] });
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const sub = await resolve(db, "ext-login", { registry: mockRegistry(mock) }, "App.Example.COM");
    expect(sub.ok).toBe(true);
    // The apex itself is not a subdomain.
    const apex = await resolve(db, "ext-login", { registry: mockRegistry(mock) }, "example.com");
    expect(apex.ok).toBe(false);
    if (!apex.ok) expect(apex.error.code).toBe("not_allowed");
    expect(mock.calls).toHaveLength(1);
  });

  test('a legacy "*" entry denies every host (there is no allow-all entry)', async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", { allowedDomains: ["*"] });
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("not_allowed");
    expect(mock.calls).toHaveLength(0);
  });

  test("corrupt allowed_domains JSON denies (fail-closed), provider untouched", async () => {
    const db = createTestDb();
    const { secretId } = insertExternalLogin(db, "ext-login");
    // Corrupt JSON: not parseable at all.
    db.query("UPDATE secrets SET allowed_domains = ? WHERE id = ?").run(
      "{not valid json",
      secretId,
    );
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("not_allowed");
    expect(mock.calls).toHaveLength(0);
  });

  test("non-array allowed_domains denies (fail-closed)", async () => {
    const db = createTestDb();
    const { secretId } = insertExternalLogin(db, "ext-login");
    db.query("UPDATE secrets SET allowed_domains = ? WHERE id = ?").run(
      '{"domains": ["login.test"]}',
      secretId,
    );
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("not_allowed");
    expect(mock.calls).toHaveLength(0);
  });

  test("array with only non-string entries denies (fail-closed)", async () => {
    const db = createTestDb();
    const { secretId } = insertExternalLogin(db, "ext-login");
    db.query("UPDATE secrets SET allowed_domains = ? WHERE id = ?").run(
      "[123, null, true]",
      secretId,
    );
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("not_allowed");
    expect(mock.calls).toHaveLength(0);
  });

  test("0.10.8 T22: empty string allowed_domains denies (fail-closed)", async () => {
    const db = createTestDb();
    const { secretId } = insertExternalLogin(db, "ext-login");
    db.query("UPDATE secrets SET allowed_domains = ? WHERE id = ?").run("", secretId);
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("not_allowed");
    expect(mock.calls).toHaveLength(0);
  });

  test("0.10.8 T22: empty array allowed_domains denies (fail-closed)", async () => {
    const db = createTestDb();
    const { secretId } = insertExternalLogin(db, "ext-login");
    db.query("UPDATE secrets SET allowed_domains = ? WHERE id = ?").run("[]", secretId);
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("not_allowed");
    expect(mock.calls).toHaveLength(0);
  });
});

describe("resolveBrowserFill — external success path", () => {
  test("resolves username/password through the provider", async () => {
    const db = createTestDb();
    const { sourceId } = insertExternalLogin(db, "ext-login");
    const mock = mockProvider(() =>
      okReveal({ username: "bob@example.com", password: EXTERNAL_PASSWORD }),
    );
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res).toEqual({
      ok: true,
      values: { username: "bob@example.com", password: EXTERNAL_PASSWORD },
    });
    expect(mock.calls).toHaveLength(1);
    expect(mock.calls[0]?.sourceId).toBe(sourceId);
    expect(mock.calls[0]?.ref).toBe("item-1");
  });

  test("omits username when the item has no username field", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", { presence: { password: true } });
    const mock = mockProvider(() => okReveal({ password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res).toEqual({ ok: true, values: { password: EXTERNAL_PASSWORD } });
  });

  test("passes the revision guard only for cached reads", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", { refreshMode: "cache", revision: "rev-9" });
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(true);
    expect(mock.calls[0]?.revision).toBe("rev-9");

    const db2 = createTestDb();
    insertExternalLogin(db2, "ext-login", { refreshMode: "op", revision: "rev-9" });
    const mock2 = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const res2 = await resolve(db2, "ext-login", { registry: mockRegistry(mock2) });
    expect(res2.ok).toBe(true);
    expect(mock2.calls[0]?.revision).toBeUndefined();
  });

  test("concurrent fills share one provider call through the single-flight", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login");
    let revealCalls = 0;
    const mock = mockProvider(() => {
      revealCalls += 1;
      return new Promise<ProviderReveal>((resolvePromise) =>
        setTimeout(
          () => resolvePromise(okReveal({ username: "alice", password: EXTERNAL_PASSWORD })),
          20,
        ),
      );
    });
    const flight = createSingleFlight();
    const providers = { registry: mockRegistry(mock), flight };
    const [a, b] = await Promise.all([
      resolve(db, "ext-login", providers),
      resolve(db, "ext-login", providers),
    ]);
    expect(a.ok).toBe(true);
    expect(b.ok).toBe(true);
    expect(revealCalls).toBe(1);
  });
});

describe("resolveBrowserFill — external policy refusals (provider untouched)", () => {
  test("TOTP presence → human_required", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", {
      presence: { username: true, password: true, totp: true },
    });
    const mock = mockProvider(() => okReveal({ password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("human_required");
    expect(mock.calls).toHaveLength(0);
  });

  test("non-login item type → secret_unsupported", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", { itemType: "card", presence: { password: true } });
    const mock = mockProvider(() => okReveal({ password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("secret_unsupported");
    expect(mock.calls).toHaveLength(0);
  });

  test("no password field → secret_unsupported", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", { presence: { username: true } });
    const mock = mockProvider(() => okReveal({ username: "alice" }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("secret_unsupported");
    expect(mock.calls).toHaveLength(0);
  });
});

describe("resolveBrowserFill — binding/source state mappings (fail closed)", () => {
  const cases: Array<{
    name: string;
    opts: Parameters<typeof insertExternalLogin>[2];
    code: BrowserServiceErrorCode;
  }> = [
    { name: "source disabled", opts: { sourceEnabled: false }, code: "upstream_unavailable" },
    { name: "item in trash", opts: { deleted: true }, code: "not_found" },
    { name: "item missing upstream", opts: { missing: true }, code: "not_found" },
    { name: "source locked", opts: { sourceDecryptable: false }, code: "upstream_auth" },
    { name: "binding not decryptable", opts: { bindingDecryptable: false }, code: "upstream_auth" },
    { name: "unknown provider type", opts: { itemType: "custom" }, code: "secret_pending" },
    { name: "zero fields", opts: { presence: {} }, code: "secret_pending" },
  ];
  for (const c of cases) {
    test(`${c.name} → ${c.code}, provider untouched`, async () => {
      const db = createTestDb();
      insertExternalLogin(db, "ext-login", c.opts);
      const mock = mockProvider(() => okReveal({ password: EXTERNAL_PASSWORD }));
      const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe(c.code);
      expect(mock.calls).toHaveLength(0);
    });
  }

  test("no registry configured → upstream_unavailable", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login");
    const res = await resolve(db, "ext-login", {});
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("upstream_unavailable");
  });

  test("registry disabled error → upstream_unavailable", async () => {
    const db = createTestDb();
    const { sourceId } = insertExternalLogin(db, "ext-login");
    const mock = mockProvider(() => okReveal({ password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", {
      registry: mockRegistry(mock, {
        registryError: new RegistryError("disabled", sourceId, "source is disabled or unavailable"),
      }),
    });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("upstream_unavailable");
    expect(mock.calls).toHaveLength(0);
  });

  test("inflight overflow → rate_limited", async () => {
    const db = createTestDb();
    const { sourceId } = insertExternalLogin(db, "ext-login");
    const mock = mockProvider(() => okReveal({ password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", {
      registry: mockRegistry(mock, {
        registryError: new RegistryError("inflight_overflow", sourceId, "too many inflight"),
      }),
    });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("rate_limited");
  });

  test("unexpected driver throw → upstream_unavailable", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login");
    const mock = mockProvider(() => okReveal({ password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", {
      registry: mockRegistry(mock, { throwError: new Error("spawn bw failed") }),
    });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("upstream_unavailable");
  });
});

describe("resolveBrowserFill — provider reveal error mappings", () => {
  const cases: Array<{ providerCode: string; expected: BrowserServiceErrorCode }> = [
    { providerCode: "not_found", expected: "not_found" },
    { providerCode: "deleted", expected: "not_found" },
    { providerCode: "missing", expected: "not_found" },
    { providerCode: "revision_mismatch", expected: "not_found" },
    { providerCode: "locked", expected: "upstream_auth" },
    { providerCode: "not_decryptable", expected: "upstream_auth" },
    { providerCode: "disabled", expected: "upstream_unavailable" },
    { providerCode: "upstream_unavailable", expected: "upstream_unavailable" },
    { providerCode: "upstream_auth", expected: "upstream_auth" },
    { providerCode: "upstream_timeout", expected: "upstream_timeout" },
    { providerCode: "upstream_rate_limited", expected: "upstream_rate_limited" },
    { providerCode: "field_missing", expected: "secret_unsupported" },
    { providerCode: "invalid_response", expected: "server_error" },
    { providerCode: "size", expected: "server_error" },
  ];
  for (const c of cases) {
    test(`${c.providerCode} → ${c.expected}`, async () => {
      const db = createTestDb();
      insertExternalLogin(db, "ext-login");
      const mock = mockProvider(() => ({
        error: c.providerCode as never,
        detail: "raw provider payload that must not leak",
      }));
      const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe(c.expected);
        // No raw provider payload in the error.
        expect(res.error.message).not.toContain("raw provider payload");
      }
    });
  }
});

describe("resolveBrowserFill — value validation (all-or-nothing)", () => {
  test("empty password from provider fails the whole fill with no values", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login");
    const mock = mockProvider(() => okReveal({ username: "alice", password: "" }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("secret_unsupported");
      expect(JSON.stringify(res.error)).not.toContain(EXTERNAL_PASSWORD);
    }
  });

  test("empty username from provider fails the whole fill", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login");
    const mock = mockProvider(() => okReveal({ username: "", password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("secret_unsupported");
  });

  test("missing password key in the reveal answer fails the fill", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login");
    const mock = mockProvider(() => okReveal({ username: "alice" }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("secret_unsupported");
  });

  test("no value material in any error message", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login");
    const mock = mockProvider(() => ({
      error: "upstream_unavailable" as const,
      detail: `payload containing ${EXTERNAL_PASSWORD}`,
    }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(JSON.stringify(res.error)).not.toContain(EXTERNAL_PASSWORD);
    }
  });
});

// ---------------------------------------------------------------------------
// Field-specific resolution — only requested fields are required
// ---------------------------------------------------------------------------

describe("resolveBrowserFill — field-specific requirements (external)", () => {
  test("password-only request succeeds when the item has no username", async () => {
    const db = createTestDb();
    // Presence says username exists, but the provider returns no username.
    // A password-only request must NOT fail because of the missing username.
    insertExternalLogin(db, "ext-login", { presence: { username: true, password: true } });
    const mock = mockProvider(() => okReveal({ password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) }, HOST, "password");
    expect(res).toEqual({ ok: true, values: { password: EXTERNAL_PASSWORD } });
  });

  test("password-only request does not require username presence", async () => {
    const db = createTestDb();
    // Presence says NO username at all. Password-only must still succeed.
    insertExternalLogin(db, "ext-login", { presence: { password: true } });
    const mock = mockProvider(() => okReveal({ password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) }, HOST, "password");
    expect(res).toEqual({ ok: true, values: { password: EXTERNAL_PASSWORD } });
  });

  test("username-only request succeeds when the item has no password", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", { presence: { username: true } });
    const mock = mockProvider(() => okReveal({ username: "alice" }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) }, HOST, "username");
    expect(res).toEqual({ ok: true, values: { username: "alice" } });
  });

  test("username-only request fails when username presence is false", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", { presence: { password: true } });
    const mock = mockProvider(() => okReveal({ password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) }, HOST, "username");
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("secret_unsupported");
    expect(mock.calls).toHaveLength(0); // provider never called
  });

  test("username-only request fails when the provider returns an empty username", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", { presence: { username: true, password: true } });
    const mock = mockProvider(() => okReveal({ username: "", password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) }, HOST, "username");
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("secret_unsupported");
  });

  test("password-only request fails when the provider returns an empty password", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", { presence: { username: true, password: true } });
    const mock = mockProvider(() => okReveal({ username: "alice", password: "" }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) }, HOST, "password");
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("secret_unsupported");
  });

  test("generic fill (no field) still requires password — backward compatible", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", { presence: { username: true } });
    const mock = mockProvider(() => okReveal({ username: "alice" }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("secret_unsupported");
    expect(mock.calls).toHaveLength(0);
  });

  test("generic fill with empty username still fails (validate-before-return)", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "ext-login", { presence: { username: true, password: true } });
    const mock = mockProvider(() => okReveal({ username: "", password: EXTERNAL_PASSWORD }));
    const res = await resolve(db, "ext-login", { registry: mockRegistry(mock) });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("secret_unsupported");
  });
});

describe("resolveBrowserFill — field-specific requirements (local)", () => {
  test("username-only request succeeds when the local secret has no password", async () => {
    const db = createTestDb();
    const id = insertLocalLogin(db, "poc-login", {
      username: "alice",
      password: SECRET_PASSWORD,
    });
    // Strip the password to simulate a degraded local record.
    db.query("UPDATE secret_values SET data = ? WHERE secret_id = ?").run(
      JSON.stringify({ type: "login", username: "alice" }),
      id,
    );
    const res = await resolve(db, "poc-login", {}, HOST, "username");
    expect(res).toEqual({ ok: true, values: { username: "alice" } });
  });

  test("username-only request fails when the local secret has no username", async () => {
    const db = createTestDb();
    insertLocalLogin(db, "poc-login", { password: SECRET_PASSWORD });
    const res = await resolve(db, "poc-login", {}, HOST, "username");
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("secret_unsupported");
  });

  test("password-only request succeeds when the local secret has no username", async () => {
    const db = createTestDb();
    insertLocalLogin(db, "poc-login", { password: SECRET_PASSWORD });
    const res = await resolve(db, "poc-login", {}, HOST, "password");
    expect(res).toEqual({ ok: true, values: { password: SECRET_PASSWORD } });
  });

  test("generic fill still requires password — backward compatible", async () => {
    const db = createTestDb();
    const id = insertLocalLogin(db, "poc-login", {
      username: "alice",
      password: SECRET_PASSWORD,
    });
    db.query("UPDATE secret_values SET data = ? WHERE secret_id = ?").run(
      JSON.stringify({ type: "login", username: "alice" }),
      id,
    );
    const res = await resolve(db, "poc-login");
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error.code).toBe("secret_unsupported");
  });
});

describe("resolveBrowserFill — browser mode enforcement (0.10.0 PR 3)", () => {
  /**
   * Pins the PR 3 behavior: the `browser` mode flag is the fill opt-in. A
   * secret with browser = 0 is refused IMMEDIATELY after the row read,
   * before the domain policy, before any provider I/O and before any value
   * is resolved. Approval gating (require_approval) is deliberately NOT
   * enforced here — it lives in the ops handler and the claim materializer.
   */

  test("refuses a local secret with browser mode off, before any value is read", async () => {
    const db = createTestDb();
    const id = insertLocalLogin(db, "no-browser-login", {
      username: "alice",
      password: SECRET_PASSWORD,
    });
    db.query("UPDATE secrets SET browser = 0 WHERE id = ?").run(id);

    const res = await resolve(db, "no-browser-login");
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("not_allowed");
      // No value material in the error.
      expect(res.error.message).not.toContain(SECRET_PASSWORD);
    }
  });

  test("refuses an external secret with browser mode off BEFORE any provider I/O", async () => {
    const db = createTestDb();
    const { secretId } = insertExternalLogin(db, "no-browser-ext-login");
    db.query("UPDATE secrets SET browser = 0 WHERE id = ?").run(secretId);

    // A spy registry: any provider access at all would increment the counter.
    let registryCalls = 0;
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const spyRegistry: ProviderRegistry = {
      async withProvider<T>(
        _sourceId: string,
        fn: (provider: SecretProvider) => Promise<T>,
      ): Promise<T> {
        registryCalls += 1;
        return fn(mock.provider);
      },
      invalidate: () => {},
      dispose: () => {},
    };

    const res = await resolve(db, "no-browser-ext-login", { registry: spyRegistry });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("not_allowed");
      expect(res.error.message).not.toContain(EXTERNAL_PASSWORD);
    }
    // The mode gate fired before the registry — and therefore the provider —
    // was ever touched.
    expect(registryCalls).toBe(0);
    expect(mock.calls).toHaveLength(0);
  });

  test("an approval-gated secret still resolves at the policy layer (gating is the handler's)", async () => {
    // PR 3 moved the require_approval gate out of resolveBrowserFill into the
    // ops handler (request time) and the claim materializer (post-consume),
    // so an approved fill can resolve a gated secret at claim time.
    const db = createTestDb();
    const id = insertLocalLogin(db, "gated-login", {
      username: "alice",
      password: SECRET_PASSWORD,
    });
    db.query("UPDATE secrets SET require_approval = 1 WHERE id = ?").run(id);

    const res = await resolve(db, "gated-login");
    expect(res).toEqual({ ok: true, values: { username: "alice", password: SECRET_PASSWORD } });
  });

  test("a browser-mode-on secret still resolves (the gate is scoped to browser = 0)", async () => {
    const db = createTestDb();
    insertLocalLogin(db, "open-login", { username: "alice", password: SECRET_PASSWORD });
    const res = await resolve(db, "open-login");
    expect(res).toEqual({ ok: true, values: { username: "alice", password: SECRET_PASSWORD } });
  });
});

describe("resolveBrowserFill — abort signal (0.10.0 PR 3)", () => {
  /**
   * Pins the fill_aborted boundary behavior: the Hub claim deadline (or an
   * MCP cancellation) aborts the resolve at every I/O boundary — before the
   * provider is touched, and after an in-flight reveal returns (the provider
   * port carries no abort, so the answer is discarded rather than used).
   */

  test("a pre-aborted signal refuses an external secret before any provider I/O", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "abort-ext-login");
    const controller = new AbortController();
    controller.abort();

    let registryCalls = 0;
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const spyRegistry: ProviderRegistry = {
      async withProvider<T>(
        _sourceId: string,
        fn: (provider: SecretProvider) => Promise<T>,
      ): Promise<T> {
        registryCalls += 1;
        return fn(mock.provider);
      },
      invalidate: () => {},
      dispose: () => {},
    };

    const res = await resolveBrowserFill(
      db,
      "abort-ext-login",
      HOST,
      EXCLAVE_ID,
      { registry: spyRegistry },
      undefined,
      controller.signal,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("fill_aborted");
      expect(res.error.message).not.toContain(EXTERNAL_PASSWORD);
    }
    expect(registryCalls).toBe(0);
    expect(mock.calls).toHaveLength(0);
    db.close();
  });

  test("a pre-aborted signal refuses a local secret with fill_aborted", async () => {
    const db = createTestDb();
    insertLocalLogin(db, "abort-local-login", {
      username: "alice",
      password: SECRET_PASSWORD,
    });
    const controller = new AbortController();
    controller.abort();

    const res = await resolveBrowserFill(
      db,
      "abort-local-login",
      HOST,
      EXCLAVE_ID,
      {},
      undefined,
      controller.signal,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("fill_aborted");
      expect(res.error.message).not.toContain(SECRET_PASSWORD);
    }
    db.close();
  });

  test("a signal aborted mid-reveal discards the revealed values (fill_aborted)", async () => {
    const db = createTestDb();
    insertExternalLogin(db, "abort-mid-login");
    const controller = new AbortController();
    // The Hub deadline fires while the provider call is in flight: the port
    // carries no abort, so the reveal completes — but its answer must be
    // discarded at the post-reveal boundary, never resolved into a fill.
    const mock = mockProvider(() => {
      controller.abort();
      return okReveal({ username: "alice", password: EXTERNAL_PASSWORD });
    });
    const registry = mockRegistry(mock);

    const res = await resolveBrowserFill(
      db,
      "abort-mid-login",
      HOST,
      EXCLAVE_ID,
      { registry },
      undefined,
      controller.signal,
    );
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("fill_aborted");
      expect(res.error.message).not.toContain(EXTERNAL_PASSWORD);
    }
    // The provider was called (the in-flight call cannot be cancelled) but
    // its answer was discarded.
    expect(mock.calls).toHaveLength(1);
    db.close();
  });
});
