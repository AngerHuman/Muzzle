import type { Database } from "bun:sqlite";
import { randomHex } from "../../core/crypto";
import { decryptSecretFromStorage, encryptSecretForStorage } from "../../core/secret-crypto";
import { specFor } from "./specs";
import type { SourceRow, ValidatedSourceCreate } from "./types";

const SOURCE_SELECT = `
  SELECT id, name, kind, base_url, config_json, credential_ref, refresh_mode,
         refresh_ttl_ms, max_concurrent, default_plain, default_inject,
         default_browser, enabled, decryptable, last_sync_at, last_error,
         created_at, updated_at
  FROM secret_sources
`;

/**
 * Decrypts `config_json` of a source row (0.10.9 T23) — the Vaultwarden
 * masterPassword/clientSecret live there, so it is envelope-encrypted at rest
 * like `secret_values.data`. Decryption happens HERE in JS, never in SQL:
 * plaintext rows pass through (legacy databases), encrypted rows decrypt
 * through the database's registered KEK ring and throw fail-closed when the
 * key is missing or wrong. The service layer only ever sees plaintext JSON.
 */
function decryptSourceRow(db: Database, row: SourceRow): SourceRow {
  return { ...row, config_json: decryptSecretFromStorage(db, row.config_json) };
}

export function listSourceRows(db: Database): SourceRow[] {
  const rows = db.query(`${SOURCE_SELECT} ORDER BY created_at ASC`).all() as SourceRow[];
  return rows.map((row) => decryptSourceRow(db, row));
}

export function listEnabledSourceRows(db: Database): SourceRow[] {
  const rows = db
    .query(`${SOURCE_SELECT} WHERE enabled = 1 ORDER BY created_at ASC`)
    .all() as SourceRow[];
  return rows.map((row) => decryptSourceRow(db, row));
}

export function getSourceRow(db: Database, id: string): SourceRow | undefined {
  const row = (db.query(`${SOURCE_SELECT} WHERE id = ?`).get(id) as SourceRow | null) ?? undefined;
  return row ? decryptSourceRow(db, row) : undefined;
}

export function getSourceRowByName(db: Database, name: string): SourceRow | undefined {
  const row =
    (db.query(`${SOURCE_SELECT} WHERE name = ?`).get(name) as SourceRow | null) ?? undefined;
  return row ? decryptSourceRow(db, row) : undefined;
}

export function listCredentialRefs(db: Database): string[] {
  const names = new Set<string>();
  const rows = db
    .query("SELECT kind, credential_ref, config_json FROM secret_sources")
    .all() as Array<{
    kind: string;
    credential_ref: string | null;
    config_json: string;
  }>;
  for (const row of rows) {
    if (row.credential_ref) names.add(row.credential_ref);
    const envKeys = specFor(row.kind)?.envConfigKeys;
    if (!envKeys) continue;
    // 0.10.9 T23: config_json may be encrypted at rest — decrypt in JS (the
    // KEK ring is registered on the database handle), never in SQL. A decrypt
    // failure propagates (fail-closed); only unreadable JSON is tolerated,
    // as before.
    const configJson = decryptSecretFromStorage(db, row.config_json);
    try {
      const cfg = JSON.parse(configJson) as Record<string, unknown>;
      for (const field of envKeys) {
        if (typeof cfg[field] === "string" && cfg[field] !== "") {
          names.add(cfg[field] as string);
        }
      }
    } catch {
      // ignore unreadable config
    }
  }
  return [...names];
}

export function insertSourceRow(db: Database, input: ValidatedSourceCreate): SourceRow {
  const now = new Date().toISOString();
  const id = `src_${randomHex(4)}`;

  // The reference table keeps the foreign key honest without a schema change
  // per provider; registering on write means no boot ordering to get wrong.
  db.query("INSERT OR IGNORE INTO source_kinds (kind) VALUES (?)").run(input.kind);
  db.query(
    `INSERT INTO secret_sources
      (id, name, kind, base_url, config_json, credential_ref, refresh_mode,
       refresh_ttl_ms, max_concurrent, default_plain, default_inject,
       default_browser, enabled, decryptable, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
  ).run(
    id,
    input.name,
    input.kind,
    input.baseUrl,
    // 0.10.9 T23: config_json carries provider credentials — encrypt at rest.
    encryptSecretForStorage(db, JSON.stringify(input.config)),
    input.credentialRef,
    input.refreshMode,
    input.refreshTtlMs,
    input.maxConcurrent,
    input.defaultModes.plain ? 1 : 0,
    input.defaultModes.inject ? 1 : 0,
    input.defaultModes.browser ? 1 : 0,
    input.enabled ? 1 : 0,
    now,
    now,
  );

  const row = getSourceRow(db, id);
  if (!row) throw new Error("Source row disappeared after insert");
  return row;
}

export interface SourceColumnUpdate {
  name?: string;
  base_url?: string | null;
  config_json?: string;
  credential_ref?: string | null;
  refresh_mode?: string;
  refresh_ttl_ms?: number | null;
  max_concurrent?: number;
  default_plain?: number;
  default_inject?: number;
  default_browser?: number;
  enabled?: number;
  decryptable?: number;
  last_sync_at?: string | null;
  last_error?: string | null;
}

export function updateSourceRow(
  db: Database,
  row: SourceRow,
  patch: SourceColumnUpdate,
): SourceRow {
  const columns: string[] = [];
  const values: Array<string | number | null> = [];

  for (const [key, value] of Object.entries(patch)) {
    if (value !== undefined) {
      columns.push(`${key} = ?`);
      // 0.10.9 T23: a config_json patch arrives as plaintext JSON from the
      // service layer and is encrypted here, so every writer of the column
      // goes through the same helper.
      values.push(
        key === "config_json" && typeof value === "string"
          ? encryptSecretForStorage(db, value)
          : value,
      );
    }
  }

  if (columns.length > 0) {
    columns.push("updated_at = ?");
    values.push(new Date().toISOString(), row.id);
    db.query(`UPDATE secret_sources SET ${columns.join(", ")} WHERE id = ?`).run(...values);
  }

  const updated = getSourceRow(db, row.id);
  if (!updated) throw new Error("Source row disappeared after update");
  return updated;
}

export function recordSourceHealth(
  db: Database,
  row: SourceRow,
  health: { decryptable: boolean; syncedAt: string | null; lastError: string | null },
): SourceRow {
  return updateSourceRow(db, row, {
    decryptable: health.decryptable ? 1 : 0,
    last_sync_at: health.syncedAt,
    last_error: health.lastError,
  });
}

export function deleteSourceRow(db: Database, id: string): void {
  db.query("DELETE FROM secret_sources WHERE id = ?").run(id);
}
