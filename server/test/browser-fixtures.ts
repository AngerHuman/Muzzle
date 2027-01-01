/**
 * Shared DB fixtures for the browser fill / approval test suites.
 *
 * The adopting suites differ in ACL posture, requireApproval handling,
 * allowedDomains mechanics (create-DTO vs post-insert UPDATE), source naming
 * and binding state, so every difference is an explicit option instead of a
 * blindly merged default:
 * - `modes` / `requireApproval` / `exclaveScope` capture the ACL posture
 *   (omitted `requireApproval` keeps the 0.10.8 T22 fail-closed DTO default).
 * - `allowedDomainsVia` selects whether the domain policy rides the create DTO
 *   ("dto") or a post-insert UPDATE ("update", the default) — the two mechanics
 *   the suites historically used, preserved per call site.
 * - `sourceName` captures the source naming (a fixed "vw" or a key-derived
 *   name), and the external options keep the rich binding/source state
 *   (presence, itemType, refreshMode, revision, deleted/missing, decryptable
 *   flags, breakDriver).
 */
import type { Database } from "bun:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { SecretExclaveScope } from "@muzzle/protocol";
import { openDatabase } from "../src/core/db";
import {
  type ExternalRef,
  type ProviderRegistry,
  type ProviderReveal,
  type RegistryError,
  type SecretProvider,
} from "../src/core/providers/port";
import { insertBindingRow } from "../src/features/external/repository";
import { insertSecretRow } from "../src/features/secrets/repository";
import type { SecretModes, SecretRow } from "../src/features/secrets/types";
import { validateSecretCreate } from "../src/features/secrets/validation";
import { insertSourceRow } from "../src/features/sources/repository";
import { validateSourceCreate } from "../src/features/sources/validation";

/** The test host every adopting suite allows by default. */
export const FIXTURE_HOST = "login.test";

/** The browser-only mode opt-in most fill suites use (0.10.8 T22 explicit opt-in). */
const BROWSER_ONLY_MODES: SecretModes = { plain: false, inject: false, browser: true };

/**
 * 0.10.8 T22 fail-closed defaults for new secrets: all modes off, approval ON,
 * deny-all ACL and empty-domain deny. The fixtures opt in explicitly (browser
 * mode, legacy-style exclave access, the test host allowed) because the
 * adopting suites exercise the fill/claim flow itself, not the defaults.
 */

/** An in-memory test database. */
export function createMemoryDb(): Database {
  return openDatabase(":memory:");
}

/**
 * A temp-file test database. `register` receives the cleanup (close + remove
 * the dir) so each suite drains it through its own afterEach registry.
 */
export function createTempFileDb(
  prefix: string,
  register: (cleanup: () => void) => void,
): Database {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  const db = openDatabase(join(dir, "muzzle.db"));
  register(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return db;
}

export interface LocalLoginOptions {
  /** Login payload. `password` is required by the login DTO. */
  password: string;
  /** Omitted when undefined — some suites assert the absence of a username. */
  username?: string;
  totp?: string | null;
  /** Mode flags; default: browser-only opt-in. */
  modes?: SecretModes;
  /** Omitted keeps the create-DTO default (true, the 0.10.8 T22 fail-closed default). */
  requireApproval?: boolean;
  /** Domain policy; default [FIXTURE_HOST]. */
  allowedDomains?: string[];
  /**
   * How the domain policy is written: "dto" passes it through validateSecretCreate,
   * "update" (default) overwrites the column with a post-insert UPDATE.
   */
  allowedDomainsVia?: "dto" | "update";
  /** Exclave ACL scope; default "all" (legacy-style access). */
  exclaveScope?: SecretExclaveScope;
}

/** Inserts a local-vault login secret; returns the full row. */
export function insertLocalLogin(db: Database, key: string, opts: LocalLoginOptions): SecretRow {
  const row = insertSecretRow(db, {
    ...validateSecretCreate({
      key,
      type: "login",
      data: {
        type: "login",
        ...(opts.username !== undefined ? { username: opts.username } : {}),
        password: opts.password,
        ...(opts.totp !== undefined ? { totp: opts.totp } : {}),
      },
      modes: opts.modes ?? BROWSER_ONLY_MODES,
      ...(opts.requireApproval !== undefined ? { requireApproval: opts.requireApproval } : {}),
      ...(opts.allowedDomainsVia === "dto"
        ? { allowedDomains: opts.allowedDomains ?? [FIXTURE_HOST] }
        : {}),
    }),
    exclaveScope: opts.exclaveScope ?? "all",
  });
  if (opts.allowedDomainsVia !== "dto") {
    // 0.10.8 T22: an empty allowed_domains is deny-all, so the default opts
    // into the test host explicitly; tests that exercise the empty/corrupt
    // policy overwrite the column directly.
    db.query("UPDATE secrets SET allowed_domains = ? WHERE id = ?").run(
      JSON.stringify(opts.allowedDomains ?? [FIXTURE_HOST]),
      row.id,
    );
  }
  return row;
}

export interface ExternalLoginOptions {
  /** Binding presence map; default { username: true, password: true }. */
  presence?: Record<string, boolean>;
  /** Binding item type; default "login". */
  itemType?: string;
  /** Source name; default "vw" (some suites derive it from the secret key). */
  sourceName?: string;
  /** Source row state overrides (fail-closed mapping tests). */
  sourceEnabled?: boolean;
  sourceDecryptable?: boolean;
  refreshMode?: "op" | "cache";
  /** Binding decryptable flag; default true. */
  bindingDecryptable?: boolean;
  /** Binding revision; default "rev-1" (an explicit null passes through). */
  revision?: string | null;
  /** Mark the binding deleted upstream / missing since. */
  deleted?: boolean;
  missing?: boolean;
  /**
   * Store a source kind no driver claims, so the registry answers
   * RegistryError("disabled") (the kind is registered in the reference table
   * first, like a restored DB row).
   */
  breakDriver?: boolean;
  /**
   * Placeholder local payload — a pure external secret carries no local value
   * payload, so the values row is deleted right after the insert.
   */
  username?: string;
  password?: string;
  /** Mode flags; default: browser-only opt-in. */
  modes?: SecretModes;
  /** Omitted keeps the create-DTO default (true, the 0.10.8 T22 fail-closed default). */
  requireApproval?: boolean;
  /** Domain policy; default [FIXTURE_HOST]. */
  allowedDomains?: string[];
  /**
   * How the domain policy is written: "dto" passes it through validateSecretCreate,
   * "update" (default) overwrites the column with a post-insert UPDATE.
   */
  allowedDomainsVia?: "dto" | "update";
  /** Exclave ACL scope; default "all" (legacy-style access). */
  exclaveScope?: SecretExclaveScope;
}

/**
 * Inserts a source + provider-bound (external) login secret + binding.
 * Returns the secret row, its id and the source id.
 */
export function insertExternalLogin(
  db: Database,
  key: string,
  opts: ExternalLoginOptions = {},
): { row: SecretRow; secretId: string; sourceId: string } {
  const source = insertSourceRow(
    db,
    validateSourceCreate({
      name: opts.sourceName ?? "vw",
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
  if (opts.refreshMode !== undefined) {
    db.query("UPDATE secret_sources SET refresh_mode = ? WHERE id = ?").run(
      opts.refreshMode,
      source.id,
    );
  }
  if (opts.breakDriver === true) {
    db.query("INSERT OR IGNORE INTO source_kinds (kind) VALUES (?)").run("no-such-driver");
    db.query("UPDATE secret_sources SET kind = ? WHERE id = ?").run("no-such-driver", source.id);
  }
  const row = insertSecretRow(db, {
    ...validateSecretCreate({
      key,
      type: "login",
      data: {
        type: "login",
        username: opts.username ?? "alice",
        password: opts.password ?? "local-placeholder",
      },
      modes: opts.modes ?? BROWSER_ONLY_MODES,
      ...(opts.requireApproval !== undefined ? { requireApproval: opts.requireApproval } : {}),
      ...(opts.allowedDomainsVia === "dto"
        ? { allowedDomains: opts.allowedDomains ?? [FIXTURE_HOST] }
        : {}),
    }),
    exclaveScope: opts.exclaveScope ?? "all",
  });
  // A pure external secret carries no local value payload.
  db.query("DELETE FROM secret_values WHERE secret_id = ?").run(row.id);
  if (opts.allowedDomainsVia !== "dto") {
    // 0.10.8 T22: an empty allowed_domains is deny-all, so the default opts
    // into the test host explicitly; tests that exercise the empty/corrupt
    // policy overwrite the column directly.
    db.query("UPDATE secrets SET allowed_domains = ? WHERE id = ?").run(
      JSON.stringify(opts.allowedDomains ?? [FIXTURE_HOST]),
      row.id,
    );
  }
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
  if (opts.deleted === true) {
    db.query("UPDATE secret_bindings SET external_deleted_at = ? WHERE secret_id = ?").run(
      new Date().toISOString(),
      row.id,
    );
  }
  if (opts.missing === true) {
    db.query("UPDATE secret_bindings SET missing_since = ? WHERE secret_id = ?").run(
      new Date().toISOString(),
      row.id,
    );
  }
  return { row, secretId: row.id, sourceId: source.id };
}

export interface MockProvider {
  provider: SecretProvider;
  calls: ExternalRef[];
}

/** A mock provider whose reveal answer is swappable per test. */
export function mockProvider(answer: () => ProviderReveal | Promise<ProviderReveal>): MockProvider {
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
export function mockRegistry(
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

/** A spy registry around the mock provider that counts every withProvider call. */
export function spyRegistry(
  mock: MockProvider,
  counter: { calls: number },
  opts: { registryError?: RegistryError } = {},
): ProviderRegistry {
  return {
    async withProvider<T>(
      _sourceId: string,
      fn: (provider: SecretProvider) => Promise<T>,
    ): Promise<T> {
      counter.calls += 1;
      if (opts.registryError) throw opts.registryError;
      return fn(mock.provider);
    },
    invalidate: () => {},
    dispose: () => {},
  };
}

/** The well-formed provider reveal answer. */
export const okReveal = (fields: Record<string, string>): ProviderReveal => ({
  fields,
  freshness: "op",
});
