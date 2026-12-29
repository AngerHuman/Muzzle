import type { Database } from "bun:sqlite";
import { secretModesFromFlags } from "@muzzle/protocol";
import { randomHex } from "../../core/crypto";
import type {
  ResolvedSecretPatch,
  SecretModes,
  SecretRow,
  SecretType,
  ValidatedSecretCreate,
} from "./types";

const SECRET_SELECT = `
  SELECT s.id, s.key, s.type, sv.data AS data, s.plain, s.inject, s.browser,
         s.require_approval, s.allowed_domains, s.allowed_bins, s.note, s.created_at, s.updated_at
  FROM secrets s
  LEFT JOIN secret_values sv ON sv.secret_id = s.id
`;

export function listSecretRows(db: Database): SecretRow[] {
  return db.query(`${SECRET_SELECT} ORDER BY s.created_at ASC`).all() as SecretRow[];
}

export interface SecretSummaryRow {
  id: string;
  key: string;
  type: string;
  plain: number;
  inject: number;
  browser: number;
  has_local_value: number;
  data_corrupt: number;
  fields_json: string;
  uris_json: string;
  /** Non-secret annotation, projected verbatim (never a payload field). */
  note: string;
}

/**
 * Projection used by `secrets.list`: deliberately never selects `secret_values.data`
 * as text — string fields collapse to a presence flag (1 = non-empty, 0 = empty/absent)
 * computed inside SQLite. Rows without a `secret_values` entry (external secrets)
 * have `has_local_value = 0` and `data_corrupt = 0` — never flagged corrupt.
 */
export function listSecretSummaryRows(db: Database, limit: number, offset = 0): SecretSummaryRow[] {
  return db
    .query(
      `SELECT s.id, s.key, s.type, s.plain, s.inject, s.browser, s.note,
              CASE WHEN sv.secret_id IS NOT NULL THEN 1 ELSE 0 END AS has_local_value,
              CASE
                WHEN sv.secret_id IS NULL THEN 0
                WHEN json_valid(sv.data)
                     AND json_extract(sv.data, '$.type') = s.type
                     AND s.type IN ('text', 'login', 'card', 'note')
                THEN 0 ELSE 1
              END AS data_corrupt,
              COALESCE((SELECT json_group_object(j.key,
                        CASE
                          WHEN j.type = 'text' AND j.value <> '' THEN 1
                          ELSE 0
                        END)
                        FROM json_each(CASE WHEN sv.secret_id IS NOT NULL AND json_valid(sv.data)
                                            THEN sv.data ELSE '{}' END) j
                        WHERE j.key <> 'type'), '{}') AS fields_json,
              COALESCE((SELECT j.value FROM json_each(CASE WHEN sv.secret_id IS NOT NULL AND json_valid(sv.data)
                                                           THEN sv.data ELSE '{}' END) j
                        WHERE j.key = 'uris' AND j.type = 'array'), '[]') AS uris_json
       FROM secrets s
       LEFT JOIN secret_values sv ON sv.secret_id = s.id
       ORDER BY s.key LIMIT ? OFFSET ?`,
    )
    .all(limit, offset) as SecretSummaryRow[];
}

export function getSecretRow(db: Database, id: string): SecretRow | undefined {
  return (db.query(`${SECRET_SELECT} WHERE s.id = ?`).get(id) as SecretRow | null) ?? undefined;
}

export function getSecretRowByKey(db: Database, key: string): SecretRow | undefined {
  return (db.query(`${SECRET_SELECT} WHERE s.key = ?`).get(key) as SecretRow | null) ?? undefined;
}

export function countSecrets(db: Database): number {
  const row = db.query("SELECT COUNT(*) AS count FROM secrets").get() as { count: number } | null;
  return row?.count ?? 0;
}

export interface PolicyCreateInput {
  key: string;
  type: SecretType;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
  note: string;
  /**
   * Approval gating for plain/inject/browser access (PR 2; browser since PR 3).
   * Optional so existing
   * callers (external-source imports, seeds) keep the default: absent means
   * false, the column default.
   */
  requireApproval?: boolean;
}

export interface PolicyPatchInput {
  key?: string;
  modes?: Partial<SecretModes>;
  allowedDomains?: string[];
  allowedBins?: string[];
  note?: string;
  requireApproval?: boolean;
}

/**
 * The shared policy-column assignments both update paths build (key, modes
 * merged over the row's current flags, allowed_domains, allowed_bins, note,
 * require_approval) — ONE builder so the two UPDATE statements cannot drift. Returns the
 * `col = ?` fragments and their values in order; the caller appends its own
 * columns (type, updated_at) and the `WHERE id = ?`.
 */
function policyAssignments(
  row: SecretRow,
  patch: PolicyPatchInput,
): { columns: string[]; values: Array<string | number> } {
  const columns: string[] = [];
  const values: Array<string | number> = [];

  if (patch.key !== undefined) {
    columns.push("key = ?");
    values.push(patch.key);
  }
  if (patch.modes !== undefined) {
    const modes = { ...secretModesFromFlags(row.plain, row.inject, row.browser), ...patch.modes };
    columns.push("plain = ?", "inject = ?", "browser = ?");
    values.push(Number(modes.plain), Number(modes.inject), Number(modes.browser));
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
  if (patch.requireApproval !== undefined) {
    columns.push("require_approval = ?");
    values.push(patch.requireApproval ? 1 : 0);
  }
  return { columns, values };
}

/** Inserts a policy-only row into `secrets` (no local value in `secret_values`). */
export function insertPolicyRow(db: Database, input: PolicyCreateInput): SecretRow {
  const now = new Date().toISOString();
  const id = `sec_${randomHex(4)}`;

  db.query(
    `INSERT INTO secrets
      (id, key, type, plain, inject, browser, require_approval, allowed_domains, allowed_bins, note, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    input.key,
    input.type,
    input.modes.plain ? 1 : 0,
    input.modes.inject ? 1 : 0,
    input.modes.browser ? 1 : 0,
    input.requireApproval === true ? 1 : 0,
    JSON.stringify(input.allowedDomains),
    JSON.stringify(input.allowedBins),
    input.note,
    now,
    now,
  );

  const row = getSecretRow(db, id);
  if (!row) throw new Error("Secret policy row disappeared after insert");
  return row;
}

/** Updates policy columns on `secrets` without touching `secret_values`. */
export function updatePolicyRow(db: Database, row: SecretRow, patch: PolicyPatchInput): SecretRow {
  const { columns, values } = policyAssignments(row, patch);

  if (columns.length > 0) {
    columns.push("updated_at = ?");
    values.push(new Date().toISOString(), row.id);
    db.query(`UPDATE secrets SET ${columns.join(", ")} WHERE id = ?`).run(...values);
  }

  const updated = getSecretRow(db, row.id);
  if (!updated) throw new Error("Secret row disappeared after policy update");
  return updated;
}

/**
 * Updates only the declared type of a policy row. Used by import
 * reconciliation when the upstream type became mappable; key, modes, scopes
 * and note are operator-owned and are never touched here.
 */
export function updatePolicyType(
  db: Database,
  id: string,
  type: SecretType,
  updatedAt: string,
): void {
  db.query("UPDATE secrets SET type = ?, updated_at = ? WHERE id = ?").run(type, updatedAt, id);
}

/** Inserts a local secret: policy row in `secrets` + payload row in `secret_values`. */
export function insertSecretRow(db: Database, input: ValidatedSecretCreate): SecretRow {
  const now = new Date().toISOString();
  const id = `sec_${randomHex(4)}`;

  db.transaction(() => {
    db.query(
      `INSERT INTO secrets
        (id, key, type, plain, inject, browser, require_approval, allowed_domains, allowed_bins, note, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      id,
      input.key,
      input.type,
      input.modes.plain ? 1 : 0,
      input.modes.inject ? 1 : 0,
      input.modes.browser ? 1 : 0,
      input.requireApproval ? 1 : 0,
      JSON.stringify(input.allowedDomains),
      JSON.stringify(input.allowedBins),
      input.note,
      now,
      now,
    );
    db.query(`INSERT INTO secret_values (secret_id, data, updated_at) VALUES (?, ?, ?)`).run(
      id,
      JSON.stringify(input.data),
      now,
    );
  })();

  const row = getSecretRow(db, id);
  if (!row) throw new Error("Secret row disappeared after insert");
  return row;
}

/** Updates a local secret's policy and local payload atomically. */
export function updateSecretRow(
  db: Database,
  row: SecretRow,
  patch: ResolvedSecretPatch,
): SecretRow {
  const now = new Date().toISOString();
  const { columns, values } = policyAssignments(row, patch);

  columns.push("type = ?");
  values.push(patch.type);

  columns.push("updated_at = ?");
  values.push(now, row.id);

  db.transaction(() => {
    db.query(`UPDATE secrets SET ${columns.join(", ")} WHERE id = ?`).run(...values);
    db.query(
      `INSERT INTO secret_values (secret_id, data, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(secret_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`,
    ).run(row.id, JSON.stringify(patch.data), now);
  })();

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
  const insertPolicy = db.prepare(
    `INSERT INTO secrets
      (id, key, type, plain, inject, browser, allowed_domains, allowed_bins, note, created_at, updated_at)
     VALUES (?, ?, 'text', 0, 1, 1, '[]', '[]', '', ?, ?)`,
  );
  const insertValue = db.prepare(
    `INSERT INTO secret_values (secret_id, data, updated_at) VALUES (?, ?, ?)`,
  );

  db.transaction(() => {
    for (const [key, value] of entries) {
      const id = `sec_${randomHex(4)}`;
      insertPolicy.run(id, key, now, now);
      insertValue.run(id, JSON.stringify({ type: "text", value }), now);
    }
  })();
}
