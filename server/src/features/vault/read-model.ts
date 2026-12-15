import type { Database } from "bun:sqlite";
import {
  type ProviderError,
  type ProviderRegistry,
  type ProviderReveal,
  RegistryError,
} from "../../core/providers/port";
import type { SingleFlight } from "../../core/providers/singleflight";
import { bindingsForSecrets, getBindingView } from "../external";
import {
  asSecretType,
  authorizePolicyAccess,
  authorizePolicyField,
  FIELD_EMPTY,
  FIELD_PRESENT,
  getSecretRowByKey,
  isProviderFieldName,
  isSafeFieldName,
  listSecretSummaries,
  revealSecret,
  revealSecretFields,
  SECRET_FIELD_NAMES,
  type SecretListQuery,
  type SecretRevealResult,
  type SecretSummaryList,
  type SecretType,
  sensitiveFieldsForType,
  stripUriForAgents,
} from "../secrets";

/**
 * Vault read-model: the single composition point of Policy (`features/secrets`),
 * Local Value Store (`secret_values`), and External Value Store (`features/external`
 * + `ProviderRegistry`).
 *
 * Policy ALWAYS runs first (`authorizePolicy`) before any external provider is
 * touched: a forbidden mode or binary never spawns a subprocess or pulls plaintext.
 */

export interface VaultValue {
  value: string;
  sourceId?: string;
}

/** The multi-field reveal payload: one value per requested field of ONE secret. */
export interface VaultFieldsValue {
  values: Record<string, string>;
  type: SecretType;
  sensitiveFields: string[];
  sourceId?: string;
}

export interface ExternalFailure {
  error: "external_error";
  code: ProviderError | "inflight_overflow";
  detail?: string;
  sourceId: string;
}

/** An imported item whose metadata is insufficient to serve a value. */
export interface PendingFailure {
  error: "secret_pending";
  reason: "unknown_type" | "empty_fields";
  sourceId: string;
  providerType?: string;
}

export type VaultFailure =
  | Exclude<SecretRevealResult, { value: string }>
  | ExternalFailure
  | PendingFailure;
export type VaultRevealResult = VaultValue | VaultFailure;
export type VaultFieldsRevealResult = VaultFieldsValue | VaultFailure;

export async function revealFromVault(
  db: Database,
  registry: ProviderRegistry | undefined,
  key: string,
  mode: "plain" | "inject",
  command?: string,
  field?: string,
  flight?: SingleFlight,
): Promise<VaultRevealResult> {
  const row = getSecretRowByKey(db, key);
  if (!row) return { error: "not_found" };

  const binding = getBindingView(db, row.id);

  // Local value store path — pass the row we already fetched.
  if (!binding) return revealSecret(db, key, mode, command, field, row);

  // 1. Policy access gate FIRST — pure, local, zero subprocesses. Mode and
  // binary allow-list run before anything about the source is even read.
  const access = authorizePolicyAccess(row, mode, command);
  if ("error" in access) return access;

  const sourceId = binding.sourceId;
  const fail = (code: ProviderError | "inflight_overflow", detail?: string): ExternalFailure => ({
    error: "external_error",
    code,
    ...(detail ? { detail } : {}),
    sourceId,
  });

  // 2. Cheap binding/source checks — still zero subprocesses.
  if (!binding.sourceEnabled) return fail("disabled", "source is disabled");
  if (binding.deletedAt) return fail("deleted", "item is in the upstream trash");
  if (binding.missing) return fail("missing", "item is no longer reported by source");
  if (!binding.decryptable) return fail("not_decryptable", "source cannot decrypt items");
  if (binding.pendingReason && binding.pendingReason !== "not_decryptable") {
    // Unknown provider type or zero revealable fields: there is nothing to
    // ask the provider for, so the request fails closed with the reason.
    return {
      error: "secret_pending",
      reason: binding.pendingReason,
      sourceId,
      ...(binding.itemType === "custom" && binding.providerItemType
        ? { providerType: binding.providerItemType }
        : {}),
    };
  }
  if (!registry) return fail("disabled", "sources are disabled");

  // 3. Field resolution — local, against the binding's own presence map.
  const resolved = authorizePolicyField(row, field, binding.presence);
  if ("error" in resolved) return resolved;
  if (binding.presence[resolved.target] !== true) {
    return { error: "field_not_found", field: resolved.target };
  }

  // 4. External value resolution (single-flight deduped + registry concurrency gated).
  let revealed: ProviderReveal;
  try {
    const call = (): Promise<ProviderReveal> =>
      registry.withProvider(sourceId, (provider) =>
        provider.reveal({
          sourceId,
          ref: binding.externalRef,
          // A revision guards a *cached* copy against going stale. An `op` read
          // is fresh by definition, so demanding a token there would turn every
          // upstream edit into an unreadable secret until the next sync pass.
          ...(binding.refreshMode === "cache" && binding.revision
            ? { revision: binding.revision }
            : {}),
        }),
      );
    revealed = flight ? await flight.run(`${sourceId} ${binding.externalRef}`, call) : await call();
  } catch (error) {
    if (error instanceof RegistryError) return fail(error.code, error.message);
    return fail("upstream_unavailable", "driver failed");
  }

  if ("error" in revealed) {
    if (revealed.error === "field_missing")
      return { error: "field_not_found", field: resolved.target };
    return fail(revealed.error, revealed.detail);
  }

  const value = revealed.fields[resolved.target];
  if (typeof value !== "string" || value === "") {
    return { error: "field_not_found", field: resolved.target };
  }

  return { value, sourceId };
}

/**
 * Atomic multi-field reveal of ONE secret: the row is looked up once, policy
 * (mode + binary) runs once, and every requested field is authorized against
 * the same snapshot (the row plus the binding's presence map). For an external
 * source a single `provider.reveal` call serves all fields; any failure — a
 * missing, denied or empty field, upstream or corrupt — returns the error with
 * no values at all, so a child is never spawned with a partial injection.
 */
export async function revealFieldsFromVault(
  db: Database,
  registry: ProviderRegistry | undefined,
  key: string,
  mode: "plain" | "inject",
  command: string | undefined,
  fields: readonly string[],
  flight?: SingleFlight,
): Promise<VaultFieldsRevealResult> {
  const row = getSecretRowByKey(db, key);
  if (!row) return { error: "not_found" };

  const binding = getBindingView(db, row.id);

  // Local value store path — pass the row we already fetched.
  if (!binding) return revealSecretFields(db, key, mode, command, fields, row);

  // 1. Policy access gate FIRST — pure, local, zero subprocesses.
  const access = authorizePolicyAccess(row, mode, command);
  if ("error" in access) return access;

  const sourceId = binding.sourceId;
  const fail = (code: ProviderError | "inflight_overflow", detail?: string): ExternalFailure => ({
    error: "external_error",
    code,
    ...(detail ? { detail } : {}),
    sourceId,
  });

  // 2. Cheap binding/source checks — still zero subprocesses.
  if (!binding.sourceEnabled) return fail("disabled", "source is disabled");
  if (binding.deletedAt) return fail("deleted", "item is in the upstream trash");
  if (binding.missing) return fail("missing", "item is no longer reported by source");
  if (!binding.decryptable) return fail("not_decryptable", "source cannot decrypt items");
  if (binding.pendingReason && binding.pendingReason !== "not_decryptable") {
    return {
      error: "secret_pending",
      reason: binding.pendingReason,
      sourceId,
      ...(binding.itemType === "custom" && binding.providerItemType
        ? { providerType: binding.providerItemType }
        : {}),
    };
  }
  if (!registry) return fail("disabled", "sources are disabled");

  // 3. Field resolution for EVERY requested field, against the same snapshot:
  // the first failure aborts the whole op before any provider call.
  const type = asSecretType(row.type, "text");
  const targets: string[] = [];
  for (const field of fields) {
    const resolved = authorizePolicyField(row, field, binding.presence);
    if ("error" in resolved) return resolved;
    if (binding.presence[resolved.target] !== true) {
      return { error: "field_not_found", field: resolved.target };
    }
    targets.push(resolved.target);
  }
  const firstTarget = targets[0];
  if (firstTarget === undefined) return { error: "field_required", type };

  // 4. External value resolution: ONE reveal call serves every field.
  let revealed: ProviderReveal;
  try {
    const call = (): Promise<ProviderReveal> =>
      registry.withProvider(sourceId, (provider) =>
        provider.reveal({
          sourceId,
          ref: binding.externalRef,
          // A revision guards a *cached* copy against going stale. An `op` read
          // is fresh by definition, so demanding a token there would turn every
          // upstream edit into an unreadable secret until the next sync pass.
          ...(binding.refreshMode === "cache" && binding.revision
            ? { revision: binding.revision }
            : {}),
        }),
      );
    revealed = flight ? await flight.run(`${sourceId} ${binding.externalRef}`, call) : await call();
  } catch (error) {
    if (error instanceof RegistryError) return fail(error.code, error.message);
    return fail("upstream_unavailable", "driver failed");
  }

  if ("error" in revealed) {
    if (revealed.error === "field_missing") {
      // Presence was validated above, so the provider's word is the only
      // signal about which field went missing upstream; name the first one.
      return { error: "field_not_found", field: firstTarget };
    }
    return fail(revealed.error, revealed.detail);
  }

  // 5. Validate every value BEFORE returning any of them: one bad field
  // fails the whole reveal with zero values.
  const values: Record<string, string> = {};
  for (const target of targets) {
    const value = revealed.fields[target];
    if (typeof value !== "string" || value === "") {
      return { error: "field_not_found", field: target };
    }
    values[target] = value;
  }

  return { values, type, sensitiveFields: sensitiveFieldsForType(type, targets), sourceId };
}

function presenceProjection(
  type: SecretType,
  presence: Record<string, boolean>,
): Record<string, string> {
  const fields: Record<string, string> = Object.create(null);
  // The type vocabulary plus whatever the binding's provider declared. Listing
  // only the type's names would answer `value: EMPTY` for an item the reveal
  // path serves happily — the operator would see an empty secret.
  const names = new Set<string>(SECRET_FIELD_NAMES[type]);
  const accepts = type === "custom" ? isSafeFieldName : isProviderFieldName;
  for (const name of Object.keys(presence)) {
    if (accepts(name)) names.add(name);
  }
  for (const name of names) {
    if (name === "uris") continue;
    fields[name] = presence[name] ? FIELD_PRESENT : FIELD_EMPTY;
  }
  return fields;
}

export function provenanceForSecrets(
  db: Database,
  ids: string[],
): Map<string, Record<string, unknown>> {
  const out = new Map<string, Record<string, unknown>>();
  for (const id of ids) out.set(id, { origin: "local", freshness: { mode: "local" } });
  if (ids.length === 0) return out;

  for (const [secretId, binding] of bindingsForSecrets(db, ids)) {
    const fields = presenceProjection(binding.itemType, binding.presence);
    const uris = binding.uris.map((u) => ({
      uri: stripUriForAgents(u.uri),
      match: u.match,
    }));
    out.set(secretId, {
      origin: "external",
      source: binding.sourceName,
      externalRef: binding.externalRef,
      freshness: { mode: binding.refreshMode, syncedAt: binding.syncedAt },
      sourceEnabled: binding.sourceEnabled,
      decryptable: binding.decryptable,
      pending: binding.pending,
      ...(binding.pendingReason ? { pendingReason: binding.pendingReason } : {}),
      ...(binding.itemType === "custom" && binding.providerItemType
        ? { providerItemType: binding.providerItemType }
        : {}),
      missing: binding.missing,
      ...(binding.missingSince ? { missingSince: binding.missingSince } : {}),
      ...(binding.deletedAt ? { externalDeletedAt: binding.deletedAt } : {}),
      fields,
      ...(uris.length > 0 ? { uris } : {}),
    });
  }
  return out;
}

export function listVault(
  db: Database,
  query: SecretListQuery = {},
  maxFrameBytes?: number,
): SecretSummaryList {
  return listSecretSummaries(db, query, maxFrameBytes, (ids) => provenanceForSecrets(db, ids));
}
