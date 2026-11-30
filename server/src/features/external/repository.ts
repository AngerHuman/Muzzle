import type { Database } from "bun:sqlite";
import type { FreshnessMode } from "../../core/providers/port";
import {
  type LoginUri,
  SECRET_TYPES,
  type SecretType,
  URI_MATCHES,
  type UriMatch,
} from "../secrets";

export interface BindingRow {
  secret_id: string;
  source_id: string;
  external_ref: string;
  item_type: string;
  provider_item_type: string | null;
  presence_json: string;
  uris_json: string;
  revision: string | null;
  external_updated_at: string | null;
  external_deleted_at: string | null;
  last_check_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface BindingView {
  secretId: string;
  sourceId: string;
  sourceName: string;
  sourceEnabled: boolean;
  decryptable: boolean;
  refreshMode: FreshnessMode;
  syncedAt: string | null;
  externalRef: string;
  itemType: SecretType;
  /** What the provider called it; `itemType` may be the `custom` projection. */
  providerItemType: string | null;
  presence: Record<string, boolean>;
  uris: LoginUri[];
  revision: string | null;
  updatedAt: string | null;
  deletedAt: string | null;
  lastCheckAt: string | null;
}

export interface PresenceSyncReport {
  sourceId: string;
  checked: number;
  applied: number;
  missing: string[];
}

interface JoinedBindingRow {
  secret_id: string;
  source_id: string;
  source_name: string;
  source_enabled: number;
  source_decryptable: number;
  source_refresh_mode: string;
  source_last_sync_at: string | null;
  external_ref: string;
  item_type: string;
  provider_item_type: string | null;
  presence_json: string;
  uris_json: string;
  revision: string | null;
  external_updated_at: string | null;
  external_deleted_at: string | null;
  last_check_at: string | null;
}

const BINDING_VIEW_SELECT = `
  SELECT b.secret_id, b.source_id, b.external_ref, b.item_type,
         b.provider_item_type, b.presence_json, b.uris_json, b.revision, b.external_updated_at,
         b.external_deleted_at, b.last_check_at,
         src.name AS source_name, src.enabled AS source_enabled,
         src.decryptable AS source_decryptable, src.refresh_mode AS source_refresh_mode,
         src.last_sync_at AS source_last_sync_at
  FROM secret_bindings b
  JOIN secret_sources src ON src.id = b.source_id
`;

function parsePresence(raw: string): Record<string, boolean> {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const out: Record<string, boolean> = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      out[k] = v === true;
    }
    return out;
  } catch {
    return {};
  }
}

function parseUris(raw: string): Array<{ uri: string; match: UriMatch }> {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const out: Array<{ uri: string; match: UriMatch }> = [];
    for (const entry of parsed) {
      if (entry === null || typeof entry !== "object" || Array.isArray(entry)) continue;
      const rec = entry as Record<string, unknown>;
      if (typeof rec.uri !== "string" || rec.uri === "") continue;
      const match =
        typeof rec.match === "string" && (URI_MATCHES as readonly string[]).includes(rec.match)
          ? (rec.match as UriMatch)
          : "default";
      out.push({ uri: rec.uri, match });
    }
    return out;
  } catch {
    return [];
  }
}

function toBindingView(row: JoinedBindingRow): BindingView {
  const itemType = (SECRET_TYPES as readonly string[]).includes(row.item_type)
    ? (row.item_type as SecretType)
    : "text";
  return {
    secretId: row.secret_id,
    sourceId: row.source_id,
    sourceName: row.source_name,
    sourceEnabled: row.source_enabled === 1,
    decryptable: row.source_decryptable === 1,
    refreshMode: (row.source_refresh_mode === "op" ? "op" : "cache") as FreshnessMode,
    syncedAt: row.source_last_sync_at,
    externalRef: row.external_ref,
    itemType,
    providerItemType: row.provider_item_type,
    presence: parsePresence(row.presence_json),
    uris: parseUris(row.uris_json),
    revision: row.revision,
    updatedAt: row.external_updated_at,
    deletedAt: row.external_deleted_at,
    lastCheckAt: row.last_check_at,
  };
}

export function getBindingView(db: Database, secretId: string): BindingView | undefined {
  const row = db
    .query(`${BINDING_VIEW_SELECT} WHERE b.secret_id = ?`)
    .get(secretId) as JoinedBindingRow | null;
  return row ? toBindingView(row) : undefined;
}

export function isBound(db: Database, secretId: string): boolean {
  const row = db.query("SELECT 1 AS ok FROM secret_bindings WHERE secret_id = ?").get(secretId) as {
    ok: number;
  } | null;
  return row !== null;
}

export function bindingsForSecrets(db: Database, secretIds: string[]): Map<string, BindingView> {
  const map = new Map<string, BindingView>();
  if (secretIds.length === 0) return map;
  const placeholders = secretIds.map(() => "?").join(",");
  const rows = db
    .query(`${BINDING_VIEW_SELECT} WHERE b.secret_id IN (${placeholders})`)
    .all(...secretIds) as JoinedBindingRow[];
  for (const row of rows) {
    map.set(row.secret_id, toBindingView(row));
  }
  return map;
}

export function listBindingsBySource(
  db: Database,
  sourceId: string,
): Array<{ secretId: string; externalRef: string }> {
  const rows = db
    .query("SELECT secret_id, external_ref FROM secret_bindings WHERE source_id = ?")
    .all(sourceId) as Array<{ secret_id: string; external_ref: string }>;
  return rows.map((r) => ({ secretId: r.secret_id, externalRef: r.external_ref }));
}

export function listBindingViewsBySource(db: Database, sourceId: string): BindingView[] {
  const rows = db
    .query(`${BINDING_VIEW_SELECT} WHERE b.source_id = ? ORDER BY b.created_at ASC`)
    .all(sourceId) as JoinedBindingRow[];
  return rows.map(toBindingView);
}

export function bindingCountsBySource(db: Database): Map<string, number> {
  const rows = db
    .query("SELECT source_id, COUNT(*) AS count FROM secret_bindings GROUP BY source_id")
    .all() as Array<{ source_id: string; count: number }>;
  const map = new Map<string, number>();
  for (const row of rows) map.set(row.source_id, row.count);
  return map;
}

export interface InsertBindingInput {
  secretId: string;
  sourceId: string;
  externalRef: string;
  itemType: SecretType;
  providerItemType: string | null;
  presenceJson: string;
  urisJson: string;
  revision: string | null;
  updatedAt: string | null;
}

export function insertBindingRow(db: Database, input: InsertBindingInput): void {
  const now = new Date().toISOString();
  db.query(
    `INSERT INTO secret_bindings
      (secret_id, source_id, external_ref, item_type, provider_item_type,
       presence_json, uris_json, revision, external_updated_at, external_deleted_at,
       last_check_at, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)`,
  ).run(
    input.secretId,
    input.sourceId,
    input.externalRef,
    input.itemType,
    input.providerItemType,
    input.presenceJson,
    input.urisJson,
    input.revision,
    input.updatedAt,
    now,
    now,
    now,
  );
}

export interface PresenceUpdate {
  externalRef: string;
  presenceJson: string;
  urisJson: string;
  revision: string | null;
  updatedAt: string | null;
  deletedAt: string | null;
  /** False when the driver could not read the item, so `deletedAt: null` proves nothing. */
  decryptable: boolean;
  checkedAt: string;
}

export function updateBindingPresenceBatch(
  db: Database,
  sourceId: string,
  updates: PresenceUpdate[],
): number {
  // `external_deleted_at` is evidence, not a mirror of the last read. A trash
  // timestamp survives until the same item is read back *cleanly*, so an item
  // the driver could not decrypt (`deletedAt: null` by ignorance, not by fact)
  // cannot erase it. An item the source stopped reporting entirely is not a
  // deletion either: it is left untouched here and counted as `missing`.
  const stmt = db.prepare(
    `UPDATE secret_bindings
        SET presence_json = ?,
            uris_json = ?,
            revision = ?,
            external_updated_at = ?,
            external_deleted_at = CASE
                WHEN ? IS NOT NULL THEN ?
                WHEN ? = 1 THEN NULL
                ELSE external_deleted_at
              END,
            last_check_at = ?,
            updated_at = ?
      WHERE source_id = ? AND external_ref = ?`,
  );
  let applied = 0;
  db.transaction(() => {
    for (const u of updates) {
      const res = stmt.run(
        u.presenceJson,
        u.urisJson,
        u.revision,
        u.updatedAt,
        u.deletedAt,
        u.deletedAt,
        u.decryptable ? 1 : 0,
        u.checkedAt,
        u.checkedAt,
        sourceId,
        u.externalRef,
      );
      applied += res.changes;
    }
  })();
  return applied;
}
