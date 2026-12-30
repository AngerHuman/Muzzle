import type { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import type { BrowserPolicyChangedCallback } from "../../core/browser-policy";
import { HttpError } from "../../core/errors";
import { policyEpoch } from "../../core/policy-epoch";
import { httpStatusForProvider } from "../../core/providers/http-status";
import {
  type ProviderError,
  type ProviderRegistry,
  type ProviderSecretMeta,
  RegistryError,
  type RegistryErrorCode,
  type SourceDirectory,
} from "../../core/providers/port";
import { truncate } from "../../core/text";
import {
  deleteSecretRow,
  getSecretRow,
  getSecretRowByKey,
  insertPolicyRow,
  type SecretRecord,
  type SecretType,
  toSecretRecord,
  updatePolicyType,
} from "../secrets";
import {
  bindingCountsBySource,
  bindingsForSecrets,
  getBindingView,
  insertBindingRow,
  isBound,
  listBindingSnapshotsBySource,
  listBindingsBySource,
  listBindingViewsBySource,
  markMissingBindings,
  type PresenceSyncReport,
  secretKeysForSource,
  touchBindingCheck,
  writeBindingReconciliation,
  writeBindingUndecryptable,
} from "./repository";
import { KNOWN_EXTERNAL_ITEM_TYPES, toBindingObservation } from "./state";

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

function refHash(ref: string): string {
  return createHash("sha256").update(ref).digest("hex");
}

/**
 * Deterministic, collision-free key for an imported item: the readable base,
 * then hash-tagged fallbacks so two upstream items sharing a label both
 * import cleanly in one pass instead of aborting it.
 */
function allocateExternalKey(
  db: Database,
  sourceName: string,
  label: string | undefined,
  ref: string,
): string {
  const base = deriveExternalKey(sourceName, label, ref);
  if (!getSecretRowByKey(db, base)) return base;
  const hash = refHash(ref);
  const tagged = `${base.slice(0, 57)}_${hash.slice(0, 6)}`;
  if (!getSecretRowByKey(db, tagged)) return tagged;
  const wide = `${base.slice(0, 51)}_${hash.slice(0, 12)}`;
  if (!getSecretRowByKey(db, wide)) return wide;
  for (let n = 2; ; n += 1) {
    const numbered = `${base.slice(0, 50)}_${hash.slice(0, 8)}_${n}`;
    if (!getSecretRowByKey(db, numbered)) return numbered;
  }
}

/** Failures that mean the source's key material is unavailable right now. */
function isLockOrAuthFailure(code: ProviderError | RegistryErrorCode): boolean {
  return code === "locked" || code === "not_decryptable" || code === "upstream_auth";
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

/**
 * One full reconcile pass between the source's report and Muzzle's rows.
 *
 * Everything the source reports is imported as a policy row (metadata and
 * presence only — upstream values never leave the provider, and no
 * `secret_values` row is ever created). Existing rows are reconciled, never
 * overwritten: key, modes, scopes and note are operator-owned, so only the
 * observation columns (type projection, presence, revision, trash, missing)
 * move. Items the source stops reporting are marked missing and kept.
 *
 * A failed listing touches nothing but the source's own health: an outage or a
 * locked vault must never mark healthy bindings missing or blank metadata.
 *
 * T16: a pass that actually changed bindings (created / updated / newly
 * missing) is a policy mutation — it bumps the policy epoch (so in-flight
 * reveals, fills and claims re-validate fail-closed) and notifies the
 * browser-policy hook the composition root injects (session termination +
 * the persistent-profile cascade). A pass that changed nothing moves
 * neither. Hook failures are logged, never thrown into the sync path.
 */
export async function syncSourcePresence(
  db: Database,
  sources: SourceDirectory,
  sourceId: string,
  registry: ProviderRegistry,
  onBrowserPolicyChanged?: BrowserPolicyChangedCallback,
): Promise<PresenceSyncReport> {
  const source = sources.get(sourceId);
  if (!source) throw new HttpError(404, "Source not found.");

  let items: ProviderSecretMeta[] | null = null;
  let failure: { code: ProviderError | RegistryErrorCode; detail: string } | null = null;
  try {
    const res = await registry.withProvider(sourceId, (provider) => provider.list());
    if ("error" in res) {
      failure = { code: res.error, detail: res.detail ?? res.error };
    } else {
      items = res.items;
    }
  } catch (error) {
    if (error instanceof RegistryError) {
      failure = { code: error.code, detail: error.message };
    } else {
      throw error;
    }
  }

  if (items === null) {
    const { code, detail } = failure as { code: ProviderError | RegistryErrorCode; detail: string };
    // A disabled source's row already says so; any other failure is a health
    // fact of the source itself. Bindings are deliberately untouched.
    if (source.enabled && code !== "disabled") {
      sources.recordHealth(sourceId, {
        decryptable: isLockOrAuthFailure(code) ? false : source.decryptable,
        syncedAt: source.syncedAt,
        lastError: truncate(detail),
      });
    }
    throw new HttpError(httpStatusForProvider(code), detail);
  }

  // First reported occurrence of a trimmed ref wins; providers should not emit
  // duplicates, but a bulk import must not abort on one.
  const reported: ProviderSecretMeta[] = [];
  const seenRefs = new Set<string>();
  for (const meta of items) {
    const ref = meta.externalRef.trim();
    if (ref === "" || seenRefs.has(ref)) continue;
    seenRefs.add(ref);
    reported.push(ref === meta.externalRef ? meta : { ...meta, externalRef: ref });
  }
  const checkedAt = new Date().toISOString();

  const report: PresenceSyncReport = {
    sourceId,
    checked: reported.length,
    created: 0,
    updated: 0,
    unchanged: 0,
    applied: 0,
    missing: [],
  };

  db.transaction(() => {
    // The listing was in flight; the source may have been force-deleted since.
    const liveSource = sources.get(sourceId);
    if (!liveSource) throw new HttpError(404, "Source not found.");

    const existingByRef = listBindingSnapshotsBySource(db, sourceId);

    for (const meta of reported) {
      // The provider's type survives in `provider_item_type`; policy gets
      // `custom` when the type is outside this vocabulary, so the coercion
      // stays reversible instead of destroying the only record of the item.
      const itemType: SecretType = (KNOWN_EXTERNAL_ITEM_TYPES as readonly string[]).includes(
        meta.type,
      )
        ? (meta.type as SecretType)
        : "custom";
      const providerItemType = meta.type || null;
      const observation = toBindingObservation(meta);
      const existing = existingByRef.get(meta.externalRef);

      if (!existing) {
        // Connecting an old vault must not import its historical trash: only
        // items the source still lists as live become rows on first contact.
        if (meta.deletedAt) continue;
        const key = allocateExternalKey(db, liveSource.name, meta.label, meta.externalRef);
        const policyRow = insertPolicyRow(db, {
          key,
          type: itemType,
          // The source's defaults, never the local-secret defaults: plain and
          // browser stay opt-in per source or per secret.
          modes: liveSource.defaultModes,
          allowedDomains: [],
          allowedBins: [],
          note: "",
        });
        insertBindingRow(db, {
          secretId: policyRow.id,
          sourceId,
          externalRef: meta.externalRef,
          itemType,
          providerItemType,
          decryptable: meta.decryptable ? 1 : 0,
          presenceJson: JSON.stringify(observation?.presence ?? {}),
          urisJson: JSON.stringify(observation?.uris ?? []),
          revision: observation?.revision ?? meta.revision ?? null,
          updatedAt: observation?.updatedAt ?? meta.updatedAt ?? null,
          checkedAt,
        });
        report.created += 1;
        report.applied += 1;
        continue;
      }

      if (observation) {
        // A complete read may replace the whole observation — and clears both
        // derived flags, because the source just reported the item as present
        // and readable.
        const presenceJson = JSON.stringify(observation.presence);
        const urisJson = JSON.stringify(observation.uris);
        const changed =
          itemType !== existing.itemType ||
          providerItemType !== existing.providerItemType ||
          presenceJson !== existing.presenceJson ||
          urisJson !== existing.urisJson ||
          observation.revision !== existing.revision ||
          observation.updatedAt !== existing.externalUpdatedAt ||
          observation.deletedAt !== existing.externalDeletedAt ||
          existing.decryptable !== 1 ||
          existing.missingSince !== null;
        if (changed) {
          writeBindingReconciliation(
            db,
            sourceId,
            {
              secretId: existing.secretId,
              externalRef: meta.externalRef,
              itemType,
              providerItemType,
              presenceJson,
              urisJson,
              revision: observation.revision,
              updatedAt: observation.updatedAt,
              deletedAt: observation.deletedAt,
            },
            checkedAt,
          );
          if (itemType !== existing.itemType) {
            updatePolicyType(db, existing.secretId, itemType, checkedAt);
          }
          report.updated += 1;
          report.applied += 1;
        } else {
          touchBindingCheck(db, sourceId, meta.externalRef, checkedAt);
          report.unchanged += 1;
        }
      } else {
        // An unreadable item is not an observation of anything: its field map,
        // revision and trash flag must survive this pass untouched. Only the
        // readability flag and the clocks move.
        const bump = existing.decryptable !== 0 || existing.missingSince !== null;
        writeBindingUndecryptable(db, sourceId, meta.externalRef, checkedAt, bump);
        if (bump) {
          report.updated += 1;
          report.applied += 1;
        } else {
          report.unchanged += 1;
        }
      }
    }

    // Bindings the source no longer reports are marked and kept — never
    // auto-deleted, because the operator's policy outlives an upstream purge.
    const missingRefs = [...existingByRef.keys()].filter((ref) => !seenRefs.has(ref));
    if (missingRefs.length > 0) {
      markMissingBindings(db, sourceId, missingRefs, checkedAt);
      report.missing = missingRefs;
    }

    // Health moves with the bindings, inside the same transaction: a reader
    // must never observe the import applied while the source still reports
    // the previous sync (or the reverse).
    sources.recordHealth(sourceId, { decryptable: true, syncedAt: checkedAt, lastError: null });
  })();

  // T16: the mutation committed — move the epoch and notify the browser-policy
  // hook, but only when this pass actually changed bindings.
  if (report.applied > 0 || report.missing.length > 0) {
    policyEpoch.bump("source");
    if (onBrowserPolicyChanged !== undefined) {
      try {
        await onBrowserPolicyChanged({ sourceId }, "source presence synced");
      } catch (error) {
        console.warn(
          `[external] browser policy notification failed after presence sync of ${sourceId}: ` +
            (error instanceof Error ? error.message : String(error)),
        );
      }
    }
  }

  return report;
}

export async function syncAllSourcesPresence(
  db: Database,
  sources: SourceDirectory,
  registry: ProviderRegistry,
  onBrowserPolicyChanged?: BrowserPolicyChangedCallback,
): Promise<{ checked: number; failed: number; missing: number }> {
  let checked = 0;
  let failed = 0;
  let missing = 0;
  for (const source of sources.listEnabled()) {
    // The periodic pass runs right after a probe set `decryptable`; a source
    // that just answered "locked" gets no second timeout on the same tick. The
    // next pass reconciles as soon as a probe succeeds again.
    if (!source.decryptable) continue;
    try {
      const report = await syncSourcePresence(
        db,
        sources,
        source.id,
        registry,
        onBrowserPolicyChanged,
      );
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
  secretKeysForSource,
};
