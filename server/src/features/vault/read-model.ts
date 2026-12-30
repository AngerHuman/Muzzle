import type { Database } from "bun:sqlite";
import { openRevalidateGate, PolicyChangedError } from "../../core/policy-epoch";
import type { ProviderError, ProviderRegistry } from "../../core/providers/port";
import type { SingleFlight } from "../../core/providers/singleflight";
import { bindingsForSecrets, getBindingView, revealExternalBinding } from "../external";
import {
  asSecretType,
  authorizeExclaveAccess,
  authorizePolicyAccess,
  authorizePolicyField,
  FIELD_EMPTY,
  FIELD_PRESENT,
  getSecretRowByKey,
  isProviderFieldName,
  isSafeFieldName,
  listSecretSummaries,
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

/** The multi-field reveal payload: one value per requested field of ONE secret. */
export interface VaultFieldsValue {
  values: Record<string, string>;
  sensitiveFields: string[];
  sourceId?: string;
}

export type VaultFieldsRevealResult = VaultFieldsValue | VaultFailure;

/**
 * The reveal core for ONE secret: the row is looked up once, policy (mode +
 * binary) runs once, and every requested field is authorized against the same
 * snapshot — the row plus the binding's presence map. For an external source a
 * single `provider.reveal` call serves all fields.
 *
 * Any failure — a missing, denied or empty field, upstream or corrupt — returns
 * the error with no values at all, so a child is never spawned with a partial
 * injection. An entry of `fields` that is `undefined` means "the type's default
 * field", the form `secrets.get` without an explicit `field` uses.
 *
 * `signal` (T21) is the calling op's Hub-internal cancellation signal, threaded
 * into the external reveal so an aborted op stops the upstream fetch.
 *
 * `exclaveId` (0.10.8 T22) is the CALLER exclave: the per-exclave ACL gate
 * runs immediately after the row lookup, before any policy or provider work,
 * so an exclave without a grant never reaches a value store.
 *
 * T16: a RevalidateGate is opened synchronously at entry and checked after
 * the external reveal await — a policy mutation (secret/source/exclave edit,
 * a presence sync that changed bindings) that landed during the provider
 * round-trip refuses the reveal fail-closed instead of answering values
 * resolved under stale policy.
 */
export async function revealFieldsFromVault(
  db: Database,
  registry: ProviderRegistry | undefined,
  key: string,
  exclaveId: string,
  mode: "plain" | "inject",
  command: string | undefined,
  fields: readonly (string | undefined)[],
  flight?: SingleFlight,
  signal?: AbortSignal,
): Promise<VaultFieldsRevealResult> {
  // T16: opened before the first await; the snapshot covers the whole op.
  const gate = openRevalidateGate();
  const row = getSecretRowByKey(db, key);
  if (!row) return { error: "not_found" };

  // 0.10.8 T22: the per-exclave ACL gate — fail-closed, before any policy,
  // binding or provider work.
  const acl = authorizeExclaveAccess(db, row, exclaveId);
  if ("error" in acl) return acl;

  const binding = getBindingView(db, row.id);

  // Local value store path — pass the row we already fetched.
  if (!binding) return revealSecretFields(db, key, mode, command, fields, row);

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
  // Nothing to reveal: the wire never sends an empty map, so this is a guard.
  if (firstTarget === undefined) return { error: "field_required", type };

  // 4. External value resolution: ONE reveal call serves every field — the
  // shared neutral core (features/external revealExternalBinding): single-flight
  // deduped, registry concurrency gated, cache-revision guarded, and
  // validate-before-return over every requested target.
  const revealed = await revealExternalBinding(registry, flight, binding, targets, signal);
  // T16 post-await revalidation: the provider round-trip can span a policy
  // mutation. Refuse fail-closed, mapped onto the revision_mismatch
  // vocabulary (the agent re-requests under the current policy) — never
  // answer values resolved under a stale policy.
  try {
    gate.check();
  } catch (error) {
    if (error instanceof PolicyChangedError) return fail("revision_mismatch");
    throw error;
  }
  if (!revealed.ok) {
    const failure = revealed.failure;
    switch (failure.kind) {
      case "registry":
        return fail(failure.code, failure.message);
      case "driver":
        return fail("upstream_unavailable", "driver failed");
      case "provider":
        // Presence was validated above, so the provider's word is the only
        // signal about which field went missing upstream; name the first one.
        if (failure.code === "field_missing") {
          return { error: "field_not_found", field: firstTarget };
        }
        return fail(failure.code, failure.detail);
      case "field_invalid":
        return { error: "field_not_found", field: failure.field };
    }
  }

  return {
    values: revealed.values,
    sensitiveFields: sensitiveFieldsForType(type, targets),
    sourceId,
  };
}

/**
 * Single-field reveal: the shared core with one field, in the `{ value }` shape
 * `secrets.get` uses.
 *
 * T16: this delegation await needs no gate of its own — the core above opens
 * its gate before the only real I/O boundary (the provider round-trip, which
 * yields to macrotasks where policy mutations live) and re-checks it after.
 * The window between the core's answer and this continuation is microtask-only
 * (no I/O, no timers, no request handlers can interleave), so no policy
 * mutation can land there.
 */
export async function revealFromVault(
  db: Database,
  registry: ProviderRegistry | undefined,
  key: string,
  exclaveId: string,
  mode: "plain" | "inject",
  command?: string,
  field?: string,
  flight?: SingleFlight,
  signal?: AbortSignal,
): Promise<VaultRevealResult> {
  const result = await revealFieldsFromVault(
    db,
    registry,
    key,
    exclaveId,
    mode,
    command,
    [field],
    flight,
    signal,
  );
  if ("error" in result) return result;

  const value = Object.values(result.values)[0];
  // Unreachable — the core rejects a missing, denied or empty field — but
  // indexing needs the guard under `noUncheckedIndexedAccess`.
  if (value === undefined) return { error: "field_not_found", field: field ?? "" };
  return result.sourceId === undefined ? { value } : { value, sourceId: result.sourceId };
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
