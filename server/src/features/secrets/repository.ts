import type { Database } from "bun:sqlite";
import {
  DEFAULT_SECRET_EXCLAVE_SCOPE,
  type SecretExclaveScope,
  secretModesFromFlags,
} from "@muzzle/protocol";
import { randomHex } from "../../core/crypto";
import {
  decryptSecretFromStorage,
  encryptSecretForStorage,
  projectSecretSummary,
} from "../../core/secret-crypto";
import type {
  ResolvedSecretPatch,
  SecretModes,
  SecretRow,
  SecretType,
  ValidatedSecretCreate,
} from "./types";

const SECRET_SELECT = `
  SELECT s.id, s.key, s.type, sv.data AS data, s.plain, s.inject, s.browser,
         s.require_approval, s.allowed_domains, s.allowed_bins,
         s.exclave_scope,
         COALESCE((SELECT json_group_array(g.exclave_id) FROM secret_exclave_grants g
                   WHERE g.secret_id = s.id), '[]') AS exclave_grants_json,
         s.note, s.created_at, s.updated_at
  FROM secrets s
  LEFT JOIN secret_values sv ON sv.secret_id = s.id
`;

/**
 * Decrypts the local payload of a joined row (0.10.9 T23). Plaintext rows
 * pass through (legacy databases); encrypted rows decrypt through the
 * database's registered KEK ring and throw fail-closed when the key is
 * missing or wrong — the service layer only ever sees plaintext JSON, exactly
 * as before encryption existed.
 */
function decryptSecretRowData(db: Database, row: SecretRow): SecretRow {
  if (row.data === null) return row;
  return { ...row, data: decryptSecretFromStorage(db, row.data) };
}

/**
 * The stored form of a local payload (0.10.9 T23): `data` encrypted under the
 * database's current KEK when one is configured (plaintext otherwise), plus
 * the non-secret summary projection the listing reads without decrypting.
 * ONE builder so every write path (insert, update, seed) stores the same
 * shape and cannot drift.
 */
function storedValueColumns(db: Database, plaintextJson: string) {
  const projection = projectSecretSummary(plaintextJson);
  return {
    data: encryptSecretForStorage(db, plaintextJson),
    presenceJson: projection.presenceJson,
    urisJson: projection.urisJson,
  };
}

export function listSecretRows(db: Database): SecretRow[] {
  const rows = db.query(`${SECRET_SELECT} ORDER BY s.created_at ASC`).all() as SecretRow[];
  return rows.map((row) => decryptSecretRowData(db, row));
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
 * Projection used by `secrets.list`: deliberately never selects or decrypts
 * `secret_values.data` — the NON-SECRET summary columns (`presence_json`,
 * `uris_json`, 0.10.9 T23) carry everything the listing needs, projected at
 * write time, so the endpoint works without a KEK and without touching
 * ciphertext. Rows without a `secret_values` entry (external secrets) have
 * `has_local_value = 0` and `data_corrupt = 0` — never flagged corrupt.
 *
 * `data_corrupt` keeps the pre-T23 semantics exactly: the payload's own type
 * discriminator (stored in presence_json) must match the declared column type,
 * which must be one of the typed vocabulary ('custom' payloads have no fixed
 * shape and always list as corrupt, as before). An unreadable blob projects
 * as `type: null`, which never matches — fail-closed, never a guess.
 */
export function listSecretSummaryRows(db: Database, limit: number, offset = 0): SecretSummaryRow[] {
  return db
    .query(
      `SELECT s.id, s.key, s.type, s.plain, s.inject, s.browser, s.note,
              CASE WHEN sv.secret_id IS NOT NULL THEN 1 ELSE 0 END AS has_local_value,
              CASE
                WHEN sv.secret_id IS NULL THEN 0
                WHEN json_extract(sv.presence_json, '$.type') = s.type
                     AND s.type IN ('text', 'login', 'card', 'note')
                THEN 0 ELSE 1
              END AS data_corrupt,
              COALESCE(json_extract(sv.presence_json, '$.fields'), '{}') AS fields_json,
              COALESCE(sv.uris_json, '[]') AS uris_json
       FROM secrets s
       LEFT JOIN secret_values sv ON sv.secret_id = s.id
       ORDER BY s.key LIMIT ? OFFSET ?`,
    )
    .all(limit, offset) as SecretSummaryRow[];
}

export function getSecretRow(db: Database, id: string): SecretRow | undefined {
  const row =
    (db.query(`${SECRET_SELECT} WHERE s.id = ?`).get(id) as SecretRow | null) ?? undefined;
  return row ? decryptSecretRowData(db, row) : undefined;
}

export function getSecretRowByKey(db: Database, key: string): SecretRow | undefined {
  const row =
    (db.query(`${SECRET_SELECT} WHERE s.key = ?`).get(key) as SecretRow | null) ?? undefined;
  return row ? decryptSecretRowData(db, row) : undefined;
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
   * Optional so existing callers (external-source imports, seeds) keep working:
   * absent means TRUE (0.10.8 T22 fail-closed default) — a new secret routes
   * through the approval queue until an admin explicitly turns it off.
   */
  requireApproval?: boolean;
  /**
   * Per-exclave access scope (0.10.8 T22). Absent means 'none' (deny-all):
   * a new policy row is unreachable by every exclave until an admin grants
   * access through the ACL route.
   */
  exclaveScope?: SecretExclaveScope;
}

export interface PolicyPatchInput {
  key?: string;
  modes?: Partial<SecretModes>;
  allowedDomains?: string[];
  allowedBins?: string[];
  note?: string;
  requireApproval?: boolean;
  /** Per-exclave access scope (0.10.8 T22); set through the admin ACL route. */
  exclaveScope?: SecretExclaveScope;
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
  if (patch.exclaveScope !== undefined) {
    columns.push("exclave_scope = ?");
    values.push(patch.exclaveScope);
  }
  return { columns, values };
}

/** Inserts a policy-only row into `secrets` (no local value in `secret_values`). */
export function insertPolicyRow(db: Database, input: PolicyCreateInput): SecretRow {
  const now = new Date().toISOString();
  const id = `sec_${randomHex(4)}`;

  db.query(
    `INSERT INTO secrets
      (id, key, type, plain, inject, browser, require_approval, allowed_domains, allowed_bins, exclave_scope, note, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    input.key,
    input.type,
    input.modes.plain ? 1 : 0,
    input.modes.inject ? 1 : 0,
    input.modes.browser ? 1 : 0,
    // Fail-closed (0.10.8 T22): an absent requireApproval means ON.
    input.requireApproval === false ? 0 : 1,
    JSON.stringify(input.allowedDomains),
    JSON.stringify(input.allowedBins),
    input.exclaveScope ?? DEFAULT_SECRET_EXCLAVE_SCOPE,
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
        (id, key, type, plain, inject, browser, require_approval, allowed_domains, allowed_bins, exclave_scope, note, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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
      // Fail-closed (0.10.8 T22): a new secret is deny-all for every exclave
      // unless the (internal) caller explicitly opted into a scope.
      input.exclaveScope ?? DEFAULT_SECRET_EXCLAVE_SCOPE,
      input.note,
      now,
      now,
    );
    const stored = storedValueColumns(db, JSON.stringify(input.data));
    db.query(
      `INSERT INTO secret_values (secret_id, data, presence_json, uris_json, updated_at)
       VALUES (?, ?, ?, ?, ?)`,
    ).run(id, stored.data, stored.presenceJson, stored.urisJson, now);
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
    const stored = storedValueColumns(db, JSON.stringify(patch.data));
    db.query(
      `INSERT INTO secret_values (secret_id, data, presence_json, uris_json, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(secret_id) DO UPDATE SET data = excluded.data,
         presence_json = excluded.presence_json, uris_json = excluded.uris_json,
         updated_at = excluded.updated_at`,
    ).run(row.id, stored.data, stored.presenceJson, stored.urisJson, now);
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
  // 0.10.8 T22 fail-closed defaults: seeded rows are NEW secrets, so every
  // mode is off, approval is required and the exclave scope is deny-all
  // ('none') until an admin explicitly opens access.
  const insertPolicy = db.prepare(
    `INSERT INTO secrets
      (id, key, type, plain, inject, browser, require_approval, allowed_domains, allowed_bins, exclave_scope, note, created_at, updated_at)
     VALUES (?, ?, 'text', 0, 0, 0, 1, '[]', '[]', 'none', '', ?, ?)`,
  );
  const insertValue = db.prepare(
    `INSERT INTO secret_values (secret_id, data, presence_json, uris_json, updated_at)
     VALUES (?, ?, ?, ?, ?)`,
  );

  db.transaction(() => {
    for (const [key, value] of entries) {
      const id = `sec_${randomHex(4)}`;
      insertPolicy.run(id, key, now, now);
      const stored = storedValueColumns(db, JSON.stringify({ type: "text", value }));
      insertValue.run(id, stored.data, stored.presenceJson, stored.urisJson, now);
    }
  })();
}

// --- per-exclave ACL (0.10.8 T22) ----------------------------------------------------------

/** The exclave ids holding an explicit grant for one secret (stable order). */
export function listSecretExclaveGrants(db: Database, secretId: string): string[] {
  const rows = db
    .query("SELECT exclave_id FROM secret_exclave_grants WHERE secret_id = ? ORDER BY exclave_id")
    .all(secretId) as { exclave_id: string }[];
  return rows.map((row) => row.exclave_id);
}

/** True when the exclave holds an explicit grant row for the secret. */
export function hasSecretExclaveGrant(db: Database, secretId: string, exclaveId: string): boolean {
  return (
    db
      .query(
        "SELECT 1 AS granted FROM secret_exclave_grants WHERE secret_id = ? AND exclave_id = ?",
      )
      .get(secretId, exclaveId) !== null
  );
}

/**
 * Sets the per-exclave scope and replaces the whole grant set of one secret
 * in ONE transaction (0.10.8 T22). Grants are stored verbatim; enforcement
 * reads them only when the scope is 'granted'. An empty `exclaveIds` clears
 * every grant.
 */
export function updateSecretExclaveAclRow(
  db: Database,
  secretId: string,
  scope: SecretExclaveScope,
  exclaveIds: readonly string[],
): void {
  const now = new Date().toISOString();
  db.transaction(() => {
    db.query("UPDATE secrets SET exclave_scope = ?, updated_at = ? WHERE id = ?").run(
      scope,
      now,
      secretId,
    );
    db.query("DELETE FROM secret_exclave_grants WHERE secret_id = ?").run(secretId);
    const insert = db.prepare(
      "INSERT INTO secret_exclave_grants (secret_id, exclave_id, created_at) VALUES (?, ?, ?)",
    );
    for (const exclaveId of new Set(exclaveIds)) {
      insert.run(secretId, exclaveId, now);
    }
  })();
}

/** The subset of `ids` that exists in `exclaves` (grant targets must exist). */
export function existingExclaveIds(db: Database, ids: readonly string[]): Set<string> {
  if (ids.length === 0) return new Set();
  const placeholders = ids.map(() => "?").join(",");
  const rows = db.query(`SELECT id FROM exclaves WHERE id IN (${placeholders})`).all(...ids) as {
    id: string;
  }[];
  return new Set(rows.map((row) => row.id));
}
