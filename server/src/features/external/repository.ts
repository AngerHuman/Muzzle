import type { Database } from "bun:sqlite";
import type { PresenceSyncReport } from "@muzzle/protocol";
import type { FreshnessMode } from "../../core/providers/port";

export type { PresenceSyncReport };

import {
  asSecretType,
  type LoginUri,
  type SecretType,
  URI_MATCHES,
  type UriMatch,
} from "../secrets";
import { derivePendingReason, type PendingReason } from "./state";

export interface BindingRow {
  secret_id: string;
  source_id: string;
  external_ref: string;
  item_type: string;
  provider_item_type: string | null;
  decryptable: number;
  presence_json: string;
  uris_json: string;
  revision: string | null;
  external_updated_at: string | null;
  external_deleted_at: string | null;
  missing_since: string | null;
  last_check_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface BindingView {
  secretId: string;
  sourceId: string;
  sourceName: string;
  sourceEnabled: boolean;
  /** True when both the source and this item could be read. */
  decryptable: boolean;
  /** The item's own last read, independent of the source's health. */
  itemDecryptable: boolean;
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
  /** True when the source stopped reporting the item; policy is preserved. */
  missing: boolean;
  missingSince: string | null;
  pending: boolean;
  pendingReason: PendingReason | null;
  lastCheckAt: string | null;
}

/**
 * A binding as the reconcile loop compares against the upstream report.
 * Deliberately raw: the decision what changed belongs to the service, which
 * knows what the provider said this pass.
 */
export interface BindingSnapshot {
  secretId: string;
  externalRef: string;
  itemType: SecretType;
  providerItemType: string | null;
  decryptable: number;
  presenceJson: string;
  urisJson: string;
  revision: string | null;
  externalUpdatedAt: string | null;
  externalDeletedAt: string | null;
  missingSince: string | null;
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
  binding_decryptable: number;
  presence_json: string;
  uris_json: string;
  revision: string | null;
  external_updated_at: string | null;
  external_deleted_at: string | null;
  missing_since: string | null;
  last_check_at: string | null;
}

const BINDING_VIEW_SELECT = `
  SELECT b.secret_id, b.source_id, b.external_ref, b.item_type,
         b.provider_item_type, b.decryptable AS binding_decryptable,
         b.presence_json, b.uris_json, b.revision, b.external_updated_at,
         b.external_deleted_at, b.missing_since, b.last_check_at,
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
  const itemType = asSecretType(row.item_type, "text");
  const presence = parsePresence(row.presence_json);
  const decryptable = row.source_decryptable === 1 && row.binding_decryptable === 1;
  const pendingReason = derivePendingReason({ decryptable, itemType, presence });
  return {
    secretId: row.secret_id,
    sourceId: row.source_id,
    sourceName: row.source_name,
    sourceEnabled: row.source_enabled === 1,
    decryptable,
    itemDecryptable: row.binding_decryptable === 1,
    refreshMode: (row.source_refresh_mode === "op" ? "op" : "cache") as FreshnessMode,
    syncedAt: row.source_last_sync_at,
    externalRef: row.external_ref,
    itemType,
    providerItemType: row.provider_item_type,
    presence,
    uris: parseUris(row.uris_json),
    revision: row.revision,
    updatedAt: row.external_updated_at,
    deletedAt: row.external_deleted_at,
    missing: row.missing_since !== null,
    missingSince: row.missing_since,
    pending: pendingReason !== null,
    pendingReason,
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

/**
 * Raw per-binding facts for the reconcile loop, keyed by `external_ref`.
 * This is the "what we already know" side of the comparison.
 */
export function listBindingSnapshotsBySource(
  db: Database,
  sourceId: string,
): Map<string, BindingSnapshot> {
  const rows = db
    .query(
      `SELECT secret_id, external_ref, item_type, provider_item_type, decryptable,
              presence_json, uris_json, revision, external_updated_at,
              external_deleted_at, missing_since
       FROM secret_bindings WHERE source_id = ?`,
    )
    .all(sourceId) as Array<{
    secret_id: string;
    external_ref: string;
    item_type: string;
    provider_item_type: string | null;
    decryptable: number;
    presence_json: string;
    uris_json: string;
    revision: string | null;
    external_updated_at: string | null;
    external_deleted_at: string | null;
    missing_since: string | null;
  }>;
  const out = new Map<string, BindingSnapshot>();
  for (const row of rows) {
    out.set(row.external_ref, {
      secretId: row.secret_id,
      externalRef: row.external_ref,
      itemType: asSecretType(row.item_type, "text"),
      providerItemType: row.provider_item_type,
      decryptable: row.decryptable,
      presenceJson: row.presence_json,
      urisJson: row.uris_json,
      revision: row.revision,
      externalUpdatedAt: row.external_updated_at,
      externalDeletedAt: row.external_deleted_at,
      missingSince: row.missing_since,
    });
  }
  return out;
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

/**
 * The secret KEYS bound to one external source (the source cascade's first
 * hop: source → its secrets' keys → the profiles that filled from them).
 * Key names only — never values. Callers that delete the source must
 * snapshot this BEFORE the delete removes the secret_bindings rows.
 */
export function secretKeysForSource(db: Database, sourceId: string): string[] {
  const rows = db
    .query(
      "SELECT s.key AS key FROM secrets s JOIN secret_bindings b ON b.secret_id = s.id WHERE b.source_id = ?",
    )
    .all(sourceId) as Array<{ key: string }>;
  return rows.map((row) => row.key);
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
  /** Defaults to 1: a binding created without a read assumes a readable item. */
  decryptable?: number;
  /** Defaults to now: the pass that creates the row is a check by definition. */
  checkedAt?: string;
}

export function insertBindingRow(db: Database, input: InsertBindingInput): void {
  const now = new Date().toISOString();
  db.query(
    `INSERT INTO secret_bindings
      (secret_id, source_id, external_ref, item_type, provider_item_type, decryptable,
       presence_json, uris_json, revision, external_updated_at, external_deleted_at,
       missing_since, last_check_at, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?)`,
  ).run(
    input.secretId,
    input.sourceId,
    input.externalRef,
    input.itemType,
    input.providerItemType,
    input.decryptable ?? 1,
    input.presenceJson,
    input.urisJson,
    input.revision,
    input.updatedAt,
    input.checkedAt ?? now,
    now,
    now,
  );
}

/** One binding's next observation, already serialized and diffed by the caller. */
export interface BindingReconciliationWrite {
  secretId: string;
  externalRef: string;
  itemType: SecretType;
  providerItemType: string | null;
  presenceJson: string;
  urisJson: string;
  revision: string | null;
  updatedAt: string | null;
  deletedAt: string | null;
}

/**
 * Replaces what the source last said about one binding, including the derived
 * bookkeeping: a reported item is present (`missing_since` clears) and was
 * read (`decryptable` set). The caller only passes complete reads — the
 * undecryptable case has its own narrower write.
 */
export function writeBindingReconciliation(
  db: Database,
  sourceId: string,
  write: BindingReconciliationWrite,
  checkedAt: string,
): void {
  db.query(
    `UPDATE secret_bindings
        SET item_type = ?, provider_item_type = ?, decryptable = 1,
            presence_json = ?, uris_json = ?, revision = ?,
            external_updated_at = ?, external_deleted_at = ?,
            missing_since = NULL, last_check_at = ?, updated_at = ?
      WHERE source_id = ? AND external_ref = ?`,
  ).run(
    write.itemType,
    write.providerItemType,
    write.presenceJson,
    write.urisJson,
    write.revision,
    write.updatedAt,
    write.deletedAt,
    checkedAt,
    checkedAt,
    sourceId,
    write.externalRef,
  );
}

/**
 * A reported-but-undecryptable item: the last known observation is preserved
 * (nothing here blanks a column), only the readability flag and the clocks
 * move. `bumpUpdatedAt` marks the readability change as a real update.
 */
export function writeBindingUndecryptable(
  db: Database,
  sourceId: string,
  externalRef: string,
  checkedAt: string,
  bumpUpdatedAt: boolean,
): void {
  db.query(
    `UPDATE secret_bindings
        SET decryptable = 0, missing_since = NULL, last_check_at = ?${
          bumpUpdatedAt ? ", updated_at = ?" : ""
        }
      WHERE source_id = ? AND external_ref = ?`,
  ).run(
    ...(bumpUpdatedAt
      ? [checkedAt, checkedAt, sourceId, externalRef]
      : [checkedAt, sourceId, externalRef]),
  );
}

/**
 * Records that this pass asked about one binding and the answer changed
 * nothing. The only clock that keeps running for an untouched item.
 */
export function touchBindingCheck(
  db: Database,
  sourceId: string,
  externalRef: string,
  checkedAt: string,
): void {
  db.query(
    "UPDATE secret_bindings SET last_check_at = ? WHERE source_id = ? AND external_ref = ?",
  ).run(checkedAt, sourceId, externalRef);
}

/**
 * Marks the bindings whose items the source stopped reporting. `missing_since`
 * is written once (COALESCE) so the first absence stays dated; `updated_at`
 * moves only on that first marking, when the row's meaning changed. Nothing is
 * deleted: the policy row and the binding survive for the operator.
 */
export function markMissingBindings(
  db: Database,
  sourceId: string,
  externalRefs: string[],
  checkedAt: string,
): void {
  if (externalRefs.length === 0) return;
  const stmt = db.prepare(
    `UPDATE secret_bindings
        SET missing_since = COALESCE(missing_since, ?),
            last_check_at = ?,
            updated_at = CASE WHEN missing_since IS NULL THEN ? ELSE updated_at END
      WHERE source_id = ? AND external_ref = ?`,
  );
  for (const ref of externalRefs) {
    stmt.run(checkedAt, checkedAt, checkedAt, sourceId, ref);
  }
}
