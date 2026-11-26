import type { Database } from "bun:sqlite";
import { randomHex } from "../../core/crypto";
import type { SecretRow } from "./types";
import { parseSecretData, primaryFieldValue, type SecretData } from "./types";
import type { ResolvedSecretPatch, ValidatedSecretCreate } from "./validation";

const SECRET_SELECT = `
  SELECT id, key, value, type, data, plain, inject, rest, allowed_domains, allowed_bins,
         created_at, updated_at
  FROM secrets
`;

export function listSecretRows(db: Database): SecretRow[] {
  return db.query(`${SECRET_SELECT} ORDER BY created_at ASC`).all() as SecretRow[];
}

export interface SecretSummaryRow {
  key: string;
  type: string;
  plain: number;
  inject: number;
  rest: number;
  value_bytes: number;
  fields_json: string;
  uris_json: string;
}

/**
 * Projection used by `secrets.list`: deliberately never selects `value` or
 * `data` as text — lengths are computed inside SQLite (`length(CAST(... AS
 * BLOB))` for bytes, `json_array_length` for arrays), so plaintext cannot
 * leak into the ops response by construction.
 */
export function listSecretSummaryRows(db: Database, limit: number): SecretSummaryRow[] {
  return db
    .query(
      `SELECT key, type, plain, inject, rest,
              length(CAST(value AS BLOB)) AS value_bytes,
              COALESCE((SELECT json_group_object(j.key,
                        CASE
                          WHEN j.type = 'array' THEN json_array_length(j.value)
                          WHEN j.type = 'text' THEN length(CAST(j.value AS BLOB))
                          ELSE 0
                        END)
                        FROM json_each(secrets.data) j WHERE j.key <> 'type'), '{}') AS fields_json,
              -- URIs are not secret (Bitwarden shows them on the item), so the
              -- raw [{uri, match}] array is projected verbatim for agents.
              COALESCE((SELECT j.value FROM json_each(secrets.data) j
                        WHERE j.key = 'uris' AND j.type = 'array'), '[]') AS uris_json
       FROM secrets ORDER BY key LIMIT ?`,
    )
    .all(limit) as SecretSummaryRow[];
}

export function getSecretRow(db: Database, id: string): SecretRow | undefined {
  return (db.query(`${SECRET_SELECT} WHERE id = ?`).get(id) as SecretRow | null) ?? undefined;
}

export function getSecretRowByKey(db: Database, key: string): SecretRow | undefined {
  return (db.query(`${SECRET_SELECT} WHERE key = ?`).get(key) as SecretRow | null) ?? undefined;
}

export function countSecrets(db: Database): number {
  const row = db.query("SELECT COUNT(*) AS count FROM secrets").get() as { count: number } | null;
  return row?.count ?? 0;
}

/** Row `data` parsed against the row's stored type, degrading to legacy text. */
export function rowSecretData(row: SecretRow): SecretData {
  return parseSecretData(row.type, row.data, row.value);
}

export function insertSecretRow(db: Database, input: ValidatedSecretCreate): SecretRow {
  const now = new Date().toISOString();
  const id = `sec_${randomHex(4)}`;

  db.query(
    `INSERT INTO secrets
      (id, key, value, type, data, plain, inject, rest, allowed_domains, allowed_bins, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    input.key,
    primaryFieldValue(input.data),
    input.type,
    JSON.stringify(input.data),
    input.modes.plain ? 1 : 0,
    input.modes.inject ? 1 : 0,
    input.modes.rest ? 1 : 0,
    JSON.stringify(input.allowedDomains),
    JSON.stringify(input.allowedBins),
    now,
    now,
  );

  const row = getSecretRow(db, id);
  if (!row) throw new Error("Secret row disappeared after insert");
  return row;
}

export function updateSecretRow(
  db: Database,
  row: SecretRow,
  patch: ResolvedSecretPatch,
): SecretRow {
  const columns: string[] = [];
  const values: Array<string | number> = [];

  if (patch.key !== undefined) {
    columns.push("key = ?");
    values.push(patch.key);
  }

  // `type`/`data` arrive fully resolved (merged + validated by the service), so
  // the `value` column always mirrors the primary field of the final payload.
  columns.push("value = ?", "type = ?", "data = ?");
  values.push(primaryFieldValue(patch.data), patch.type, JSON.stringify(patch.data));

  if (patch.modes !== undefined) {
    columns.push("plain = ?", "inject = ?", "rest = ?");
    values.push(
      (patch.modes.plain ?? row.plain === 1) ? 1 : 0,
      (patch.modes.inject ?? row.inject === 1) ? 1 : 0,
      (patch.modes.rest ?? row.rest === 1) ? 1 : 0,
    );
  }
  if (patch.allowedDomains !== undefined) {
    columns.push("allowed_domains = ?");
    values.push(JSON.stringify(patch.allowedDomains));
  }
  if (patch.allowedBins !== undefined) {
    columns.push("allowed_bins = ?");
    values.push(JSON.stringify(patch.allowedBins));
  }

  if (columns.length === 0) return row;

  columns.push("updated_at = ?");
  values.push(new Date().toISOString());
  values.push(row.id);
  db.query(`UPDATE secrets SET ${columns.join(", ")} WHERE id = ?`).run(...values);

  const updated = getSecretRow(db, row.id);
  if (!updated) throw new Error("Secret row disappeared after update");
  return updated;
}

export function deleteSecretRow(db: Database, id: string): void {
  db.query("DELETE FROM secrets WHERE id = ?").run(id);
}

/** Bulk insert used by the legacy flat seed file. */
export function insertSeedSecretRows(
  db: Database,
  entries: Array<[string, string]>,
  now: string,
): void {
  const insert = db.prepare(
    `INSERT INTO secrets
      (id, key, value, type, data, plain, inject, rest, allowed_domains, allowed_bins, created_at, updated_at)
     VALUES (?, ?, ?, 'text', ?, 0, 1, 1, '[]', '[]', ?, ?)`,
  );

  db.transaction(() => {
    for (const [key, value] of entries) {
      insert.run(
        `sec_${randomHex(4)}`,
        key,
        value,
        JSON.stringify({ type: "text", value }),
        now,
        now,
      );
    }
  })();
}
