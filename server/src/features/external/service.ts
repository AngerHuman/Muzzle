import type { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { HttpError } from "../../core/errors";
import { httpStatusForProvider } from "../../core/providers/http-status";
import {
  type ProviderRegistry,
  type ProviderSecretMeta,
  type ProviderUri,
  RegistryError,
  type SourceDirectory,
} from "../../core/providers/port";
import {
  deleteSecretRow,
  getSecretRow,
  getSecretRowByKey,
  insertPolicyRow,
  isSafeFieldName,
  SECRET_TYPES,
  type SecretRecord,
  type SecretType,
  toSecretRecord,
  URI_MATCHES,
  type UriMatch,
  validateBindPolicy,
} from "../secrets";
import {
  type BindingView,
  bindingCountsBySource,
  bindingsForSecrets,
  getBindingView,
  insertBindingRow,
  isBound,
  listBindingsBySource,
  listBindingViewsBySource,
  type PresenceSyncReport,
  type PresenceUpdate,
  updateBindingPresenceBatch,
} from "./repository";

const MAX_SYNC_URIS = 16;

function slugify(label: string): string {
  const slug = label
    .toLowerCase()
    .replace(/[^a-z0-9]+/gu, "_")
    .replace(/^_+|_+$/gu, "")
    .slice(0, 40);
  return slug || "item";
}

function deriveExternalKey(sourceName: string, label: string | undefined, ref: string): string {
  const base = `ext_${sourceName.replace(/-/gu, "_")}_${slugify(label ?? ref)}`;
  return base.slice(0, 64);
}

function collisionTag(key: string, ref: string): string {
  const tag = createHash("sha256").update(ref).digest("hex").slice(0, 6);
  return `${key.slice(0, 57)}_${tag}`;
}

function normalizeUris(uris: ProviderUri[]): Array<{ uri: string; match: UriMatch }> {
  const out: Array<{ uri: string; match: UriMatch }> = [];
  for (const entry of uris) {
    if (typeof entry.uri !== "string" || entry.uri === "") continue;
    const match =
      typeof entry.match === "string" && (URI_MATCHES as readonly string[]).includes(entry.match)
        ? (entry.match as UriMatch)
        : "default";
    out.push({ uri: entry.uri, match });
    if (out.length >= MAX_SYNC_URIS) break;
  }
  return out;
}

function normalizePresence(meta: ProviderSecretMeta): Record<string, boolean> {
  const out: Record<string, boolean> = {};
  for (const [k, v] of Object.entries(meta.fieldPresence ?? {})) {
    if (!isSafeFieldName(k)) continue;
    out[k] = v === true;
  }
  return out;
}

/**
 * Atomically binds an upstream item to a new Muzzle policy row in `secrets` +
 * a pointer row in `secret_bindings` (never creates a `secret_values` row).
 */
export async function bindExternalItem(
  db: Database,
  sources: SourceDirectory,
  sourceId: string,
  body: Record<string, unknown>,
  registry: ProviderRegistry,
): Promise<{ secret: SecretRecord; binding: BindingView }> {
  const source = sources.get(sourceId);
  if (!source) throw new HttpError(404, "Source not found.");

  const ref = typeof body.externalRef === "string" ? body.externalRef.trim() : "";
  if (ref === "") throw new HttpError(422, 'Field "externalRef" is required.');

  let items: ProviderSecretMeta[];
  try {
    const res = await registry.withProvider(sourceId, (provider) => provider.list());
    if ("error" in res) {
      throw new HttpError(httpStatusForProvider(res.error), res.detail ?? res.error);
    }
    items = res.items;
  } catch (error) {
    if (error instanceof RegistryError) {
      throw new HttpError(httpStatusForProvider(error.code), error.message);
    }
    throw error;
  }

  const meta = items.find((item) => item.externalRef === ref);
  if (!meta) throw new HttpError(404, `Item "${ref}" was not reported by source "${source.name}".`);
  if (meta.deletedAt) throw new HttpError(409, `Item "${ref}" is in the source's trash.`);

  // The provider's type survives in `provider_item_type`; policy gets `custom`
  // when the type is outside this vocabulary, so the coercion stays reversible
  // instead of destroying the only record of what the item is.
  const itemType = (SECRET_TYPES as readonly string[]).includes(meta.type)
    ? (meta.type as SecretType)
    : "custom";

  const policy = validateBindPolicy(body);

  let key = policy.key ?? deriveExternalKey(source.name, meta.label, ref);

  if (getSecretRowByKey(db, key)) {
    key = collisionTag(key, ref);
    if (getSecretRowByKey(db, key)) {
      throw new HttpError(409, `A secret with key "${key}" already exists.`);
    }
  }

  const { modes, allowedDomains, allowedBins, note } = policy;

  try {
    const created = db.transaction(() => {
      const policyRow = insertPolicyRow(db, {
        key,
        type: itemType,
        modes,
        allowedDomains,
        allowedBins,
        note,
      });
      insertBindingRow(db, {
        secretId: policyRow.id,
        sourceId: source.id,
        externalRef: ref,
        itemType,
        providerItemType: meta.type,
        presenceJson: JSON.stringify(normalizePresence(meta)),
        urisJson: JSON.stringify(normalizeUris(meta.uris ?? [])),
        revision: meta.revision ?? null,
        updatedAt: meta.updatedAt ?? null,
      });
      return policyRow;
    })();

    const binding = getBindingView(db, created.id);
    if (!binding) throw new Error("Binding disappeared after insert");
    return { secret: toSecretRecord(created), binding };
  } catch (error) {
    if (error instanceof Error && error.message.includes("UNIQUE constraint failed")) {
      throw new HttpError(409, `Item "${ref}" or key "${key}" is already bound.`);
    }
    throw error;
  }
}

export function unbindSecret(
  db: Database,
  secretId: string,
): { secretId: string; secret: SecretRecord } {
  if (!isBound(db, secretId)) {
    throw new HttpError(404, "Binding not found.");
  }
  const row = getSecretRow(db, secretId);
  if (!row) throw new HttpError(404, "Secret not found.");
  const secret = toSecretRecord(row);
  // Deleting the policy row cascades to `secret_bindings`.
  deleteSecretRow(db, secretId);
  return { secretId, secret };
}

export function unbindAllForSource(db: Database, sourceId: string): number {
  const bindings = listBindingsBySource(db, sourceId);
  db.transaction(() => {
    for (const b of bindings) deleteSecretRow(db, b.secretId);
  })();
  return bindings.length;
}

export async function syncSourcePresence(
  db: Database,
  sources: SourceDirectory,
  sourceId: string,
  registry: ProviderRegistry,
): Promise<PresenceSyncReport> {
  if (!sources.get(sourceId)) {
    throw new HttpError(404, "Source not found.");
  }
  let items: ProviderSecretMeta[];
  try {
    const res = await registry.withProvider(sourceId, (provider) => provider.list());
    if ("error" in res) {
      throw new HttpError(httpStatusForProvider(res.error), res.detail ?? res.error);
    }
    items = res.items;
  } catch (error) {
    if (error instanceof RegistryError) {
      throw new HttpError(httpStatusForProvider(error.code), error.message);
    }
    throw error;
  }

  const checkedAt = new Date().toISOString();
  const updates: PresenceUpdate[] = items.map((meta) => ({
    externalRef: meta.externalRef,
    presenceJson: JSON.stringify(normalizePresence(meta)),
    urisJson: JSON.stringify(normalizeUris(meta.uris ?? [])),
    revision: meta.revision ?? null,
    updatedAt: meta.updatedAt ?? null,
    deletedAt: meta.deletedAt ?? null,
    decryptable: meta.decryptable,
    checkedAt,
  }));

  const applied = updateBindingPresenceBatch(db, sourceId, updates);
  const reported = new Set(items.map((m) => m.externalRef));
  // Reported, never applied: a binding the source stops listing has no explicit
  // deletion behind it (permissions, an unlocked org key, a rebuild of the
  // source's view are all indistinguishable from a purge). Callers surface it;
  // only `deletedAt` may change what the operator is told about an item.
  const missing = listBindingsBySource(db, sourceId)
    .map((b) => b.externalRef)
    .filter((ref) => !reported.has(ref));

  return { sourceId, checked: items.length, applied, missing };
}

export async function syncAllSourcesPresence(
  db: Database,
  sources: SourceDirectory,
  registry: ProviderRegistry,
): Promise<{ checked: number; failed: number; missing: number }> {
  let checked = 0;
  let failed = 0;
  let missing = 0;
  for (const source of sources.listEnabled()) {
    if (listBindingsBySource(db, source.id).length === 0) continue;
    try {
      const report = await syncSourcePresence(db, sources, source.id, registry);
      checked += report.applied;
      missing += report.missing.length;
    } catch {
      failed += 1;
    }
  }
  return { checked, failed, missing };
}

export {
  bindingCountsBySource,
  bindingsForSecrets,
  getBindingView,
  isBound,
  listBindingViewsBySource,
};
