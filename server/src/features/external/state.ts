import type { ProviderSecretMeta, ProviderUri } from "../../core/providers/port";
import {
  isSafeFieldName,
  type LoginUri,
  type SecretType,
  URI_MATCHES,
  type UriMatch,
} from "../secrets";

const MAX_SYNC_URIS = 16;

/**
 * The canonical external vocabulary: item types Muzzle can map fields for.
 * Anything else imports as `custom` and is pending until a type mapping
 * exists (the provider's own name survives in `provider_item_type`).
 */
export const KNOWN_EXTERNAL_ITEM_TYPES = ["text", "login", "card", "note"] as const;

/** Why an imported item cannot be served yet; `null` means it can. */
export type PendingReason = "not_decryptable" | "unknown_type" | "empty_fields";

/**
 * Pure derivation of the pending state from the facts a sync maintains.
 * There is no `pending` column on purpose: the state can never go stale, and
 * it clears itself the moment a later sync brings the missing fact.
 */
export function derivePendingReason(input: {
  /** True only when both the source and this item were readable. */
  decryptable: boolean;
  itemType: SecretType;
  presence: Record<string, boolean>;
}): PendingReason | null {
  if (!input.decryptable) return "not_decryptable";
  if (input.itemType === "custom") return "unknown_type";
  if (!Object.values(input.presence).some(Boolean)) return "empty_fields";
  return null;
}

function normalizeUris(uris: ProviderUri[]): LoginUri[] {
  const out: LoginUri[] = [];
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
 * Everything a single read of one item is allowed to replace on a binding.
 *
 * A binding keeps two separate facts: what the source last *said* about the
 * item (this) and when we last *asked* (`last_check_at`). Only a complete
 * answer may overwrite the first — see `toBindingObservation`.
 */
export interface BindingObservation {
  presence: Record<string, boolean>;
  uris: LoginUri[];
  revision: string | null;
  updatedAt: string | null;
  deletedAt: string | null;
}

/**
 * The observation a listing entry carries, or `null` when it carries none.
 *
 * An item the driver could not read is not an observation of anything: its
 * `deletedAt: null` means "unknown", not "not deleted", and its empty field map
 * would erase a policy the operator still relies on. Returning `null` rather
 * than a blank observation is what keeps a lost org key from rewriting a
 * binding, and it is the only reason a trash flag survives one.
 */
export function toBindingObservation(meta: ProviderSecretMeta): BindingObservation | null {
  if (!meta.decryptable) return null;
  return {
    presence: normalizePresence(meta),
    uris: normalizeUris(meta.uris ?? []),
    revision: meta.revision ?? null,
    updatedAt: meta.updatedAt ?? null,
    deletedAt: meta.deletedAt ?? null,
  };
}
