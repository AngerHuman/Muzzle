import type { Database } from "bun:sqlite";
import { randomHex } from "../../core/crypto";
import type { SecretRow } from "./types";
import type { ResolvedSecretPatch, ValidatedSecretCreate } from "./validation";

const SECRET_SELECT = `
  SELECT id, key, type, data, plain, inject, rest, allowed_domains, allowed_bins, note,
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
  data_corrupt: number;
  fields_json: string;
  uris_json: string;
  /** Non-secret annotation, projected verbatim (never a payload field). */
  note: string;
}

/**
 * Projection used by `secrets.list`: deliberately never selects `data` as
 * text — string fields collapse to a presence flag (1 = non-empty, 0 =
 * empty/absent) computed inside SQLite, and the `uris` array (not secret;
 * Bitwarden shows URIs on the item too) is the only payload projected
 * verbatim, so plaintext cannot leak into the ops response by construction.
 * Rows whose blob is unreadable or type-mismatched are flagged
 * (`data_corrupt`) instead of failing the whole listing — the predicate
 * mirrors `parseStoredData` in types.ts.
 */
export function listSecretSummaryRows(db: Database, limit: number, offset = 0): SecretSummaryRow[] {
  return db
    .query(
      `SELECT key, type, plain, inject, rest, note,
              CASE
                WHEN json_valid(secrets.data)
                     AND json_extract(secrets.data, '$.type') = secrets.type
                     AND secrets.type IN ('text', 'login', 'card', 'note')
                THEN 0 ELSE 1
              END AS data_corrupt,
              COALESCE((SELECT json_group_object(j.key,
                        CASE
                          WHEN j.type = 'text' AND j.value <> '' THEN 1
                          ELSE 0
                        END)
                        FROM json_each(CASE WHEN json_valid(secrets.data)
                                            THEN secrets.data ELSE '{}' END) j
                        WHERE j.key <> 'type'), '{}') AS fields_json,
              COALESCE((SELECT j.value FROM json_each(CASE WHEN json_valid(secrets.data)
                                                           THEN secrets.data ELSE '{}' END) j
                        WHERE j.key = 'uris' AND j.type = 'array'), '[]') AS uris_json
       FROM secrets ORDER BY key LIMIT ? OFFSET ?`,
    )
    .all(limit, offset) as SecretSummaryRow[];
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

export function insertSecretRow(db: Database, input: ValidatedSecretCreate): SecretRow {
  const now = new Date().toISOString();
  const id = `sec_${randomHex(4)}`;

  db.query(
    `INSERT INTO secrets
      (id, key, type, data, plain, inject, rest, allowed_domains, allowed_bins, note, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    input.key,
    input.type,
    JSON.stringify(input.data),
    input.modes.plain ? 1 : 0,
    input.modes.inject ? 1 : 0,
    input.modes.rest ? 1 : 0,
    JSON.stringify(input.allowedDomains),
    JSON.stringify(input.allowedBins),
    input.note,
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

  // `type`/`data` arrive fully resolved (merged + validated by the service):
  // `data` is the single source of truth for the payload.
  columns.push("type = ?", "data = ?");
  values.push(patch.type, JSON.stringify(patch.data));

  if (patch.modes !== undefined) {
    // An omitted flag keeps the stored value; an explicit one replaces it.
    // Spreading over the stored flags is exactly that fallback (readModesPatch
    // never emits explicit undefineds) — no ??/=== precedence questions for
    // the reader or the formatter to trip over.
    const modes = {
      plain: row.plain === 1,
      inject: row.inject === 1,
      rest: row.rest === 1,
      ...patch.modes,
    };
    columns.push("plain = ?", "inject = ?", "rest = ?");
    values.push(Number(modes.plain), Number(modes.inject), Number(modes.rest));
  }
  if (patch.allowedDomains !== undefined) {
    columns.push("allowed_domains = ?");
    values.push(JSON.stringify(patch.allowedDomains));
  }
  if (patch.allowedBins !== undefined) {
    columns.push("allowed_bins = ?");
    values.push(JSON.stringify(patch.allowedBins));
  }
  if (patch.note !== undefined) {
    columns.push("note = ?");
    values.push(patch.note);
  }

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
      (id, key, type, data, plain, inject, rest, allowed_domains, allowed_bins, note, created_at, updated_at)
     VALUES (?, ?, 'text', ?, 0, 1, 1, '[]', '[]', '', ?, ?)`,
  );

  db.transaction(() => {
    for (const [key, value] of entries) {
      insert.run(`sec_${randomHex(4)}`, key, JSON.stringify({ type: "text", value }), now, now);
    }
  })();
}
