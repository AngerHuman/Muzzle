export interface SecretModes {
  plain: boolean;
  inject: boolean;
  rest: boolean;
}

/**
 * Vaultwarden-style typed payloads (Bitwarden cipher types). Every secret
 * carries exactly one `type` and one `data` object shaped by that type — the
 * single source of truth for the payload. There is no "primary" field: only
 * the single-field types (text, note) have an implicit `value` field; multi-
 * field types (login, card) require the caller to name the field explicitly.
 */
export const SECRET_TYPES = ["text", "login", "card", "note", "custom"] as const;
export type SecretType = (typeof SECRET_TYPES)[number];

/** Row values may predate the enum or come from outside: keep known types, fall back otherwise. */
export function asSecretType(value: string, fallback: SecretType): SecretType {
  return (SECRET_TYPES as readonly string[]).includes(value) ? (value as SecretType) : fallback;
}

/** Bitwarden UriMatchType strategies for login entries (0=default … 5=never). */
export const URI_MATCHES = ["default", "host", "startsWith", "exact", "regex", "never"] as const;
export type UriMatch = (typeof URI_MATCHES)[number];

export interface LoginUri {
  uri: string;
  match: UriMatch;
}

export type SecretData =
  | { type: "text"; value: string }
  | { type: "note"; value: string }
  | {
      type: "login";
      password: string;
      username?: string;
      totp?: string;
      uris?: LoginUri[];
    }
  | {
      type: "card";
      number: string;
      cardholderName?: string;
      brand?: string;
      expMonth?: string;
      expYear?: string;
      code?: string;
    };

/** Every field a type can carry, in stable order — drives `secrets.list` metadata. */
export const SECRET_FIELD_NAMES: Record<SecretType, readonly string[]> = {
  text: ["value"],
  note: ["value"],
  // A bound item whose provider type is not in this vocabulary: its readable
  // fields come from the binding's presence map, never from a local list.
  custom: [],
  login: ["username", "password", "totp", "uris"],
  card: ["cardholderName", "brand", "number", "expMonth", "expYear", "code"],
};

/** Every field name any type may carry — the closed vocabulary. */
export const ALL_SECRET_FIELD_NAMES: ReadonlySet<string> = new Set(
  Object.values(SECRET_FIELD_NAMES).flat(),
);

/**
 * A field name that may be stored in a binding's presence map at all: a plain
 * identifier, never `uris` (listing metadata) and never an Object prototype
 * member (an upstream must not be able to shape the ops response).
 */
export function isSafeFieldName(name: string): boolean {
  if (name === "uris") return false;
  if (!/^[A-Za-z0-9_.-]{1,64}$/u.test(name)) return false;
  return !(name in Object.prototype);
}

/**
 * A provider-declared field name that the type vocabulary does not own, and so
 * the only kind of name a provider may open by itself: foreign names are
 * allowed — a key-value item's payload keys are its own — but a name the
 * vocabulary already governs cannot be reopened (a `totp` field on a `text`
 * secret stays unreadable, whatever upstream claims).
 */
export function isProviderFieldName(name: string): boolean {
  return isSafeFieldName(name) && !ALL_SECRET_FIELD_NAMES.has(name);
}

/**
 * The field addressed when no explicit `field` is requested. Only the
 * single-field types (text, note) have one — multi-field types (login, card)
 * require the caller to name the field; there is no "primary" field.
 */
export function defaultFieldFor(type: SecretType): string | undefined {
  return type === "text" || type === "note" ? "value" : undefined;
}

/**
 * Lenient read of the stored `data` blob. `corrupt` marks a blob that is
 * unreadable or does not match the row's declared type — callers fail closed
 * on it (reveal answers `data_corrupt`, listing flags the row) instead of
 * guessing what the payload might have been. The placeholder data is an
 * empty text secret, only good for display defaults.
 */
export function parseStoredData(row: Pick<SecretRow, "type" | "data">): {
  data: SecretData;
  corrupt: boolean;
} {
  if (row.data === null) {
    return { data: { type: "text", value: "" }, corrupt: false };
  }
  try {
    const parsed: unknown = JSON.parse(row.data);
    if (
      typeof parsed === "object" &&
      parsed !== null &&
      !Array.isArray(parsed) &&
      (parsed as Record<string, unknown>).type === row.type &&
      (SECRET_TYPES as readonly string[]).includes(row.type)
    ) {
      return { data: parsed as SecretData, corrupt: false };
    }
  } catch {
    // fall through to the corrupt branch
  }
  return { data: { type: "text", value: "" }, corrupt: true };
}

export interface SecretRecord {
  id: string;
  key: string;
  type: SecretType;
  /** Set only when the stored `data` blob is unreadable or type-mismatched. */
  corrupt?: boolean;
  /** Per-field view of `data`: sensitive fields masked, the rest verbatim. */
  maskedFields: Record<string, unknown>;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
  /**
   * Non-secret annotation stored in plaintext (e.g. the host an API key
   * belongs to, `http://192.0.2.10:8096`). Never masked, shown in REST
   * records and in `secrets.list` summaries when non-empty.
   */
  note: string;
  updatedAt: string;
}

/** Policy row from `secrets` — never carries a value payload. */
export interface SecretPolicyRow {
  id: string;
  key: string;
  type: string;
  plain: number;
  inject: number;
  rest: number;
  allowed_domains: string;
  allowed_bins: string;
  note: string;
  created_at: string;
  updated_at: string;
}

/** Policy row joined with its optional local payload from `secret_values`. */
export interface SecretRow extends SecretPolicyRow {
  /** Local JSON payload, or `null` when the value lives in an external store. */
  data: string | null;
}
