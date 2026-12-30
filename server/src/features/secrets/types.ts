import {
  ALL_SECRET_FIELD_NAMES,
  FIELD_RE,
  type LoginUri,
  SECRET_EXCLAVE_SCOPES,
  SECRET_FIELD_NAMES_BY_TYPE,
  SECRET_TYPES,
  type SecretExclaveScope,
  type SecretModes,
  type SecretType,
} from "@muzzle/protocol";

export type {
  LoginUri,
  SecretExclaveScope,
  SecretModes,
  SecretRecord,
  SecretType,
  UriMatch,
} from "@muzzle/protocol";
export { ALL_SECRET_FIELD_NAMES, SECRET_TYPES, URI_MATCHES } from "@muzzle/protocol";

/**
 * The create body after validation: every field final. Lives in `types.ts`
 * (not `validation.ts`) so the repository layer can take it without
 * importing the validation layer.
 */
export interface ValidatedSecretCreate {
  key: string;
  type: SecretType;
  data: SecretData;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
  note: string;
  /** Route plain/inject/browser access through the operations approval queue (PR 2; browser since PR 3). */
  requireApproval: boolean;
  /**
   * Per-exclave access scope (0.10.8 T22). INTERNAL ONLY: the create wire DTO
   * never sets it — new secrets are deny-all ('none') until an admin grants
   * access through the ACL route. Optional so internal callers (tests, seeds)
   * can opt in explicitly.
   */
  exclaveScope?: SecretExclaveScope;
}

/** Resolved patch handed to the repository: type and data are final. */
export interface ResolvedSecretPatch {
  key?: string;
  type: SecretType;
  data: SecretData;
  modes?: Partial<SecretModes>;
  allowedDomains?: string[];
  allowedBins?: string[];
  note?: string;
  requireApproval?: boolean;
}

/** Row values may predate the enum or come from outside: keep known types, fall back otherwise. */
export function asSecretType(value: string, fallback: SecretType): SecretType {
  return (SECRET_TYPES as readonly string[]).includes(value) ? (value as SecretType) : fallback;
}

/**
 * Lenient read of the stored `exclave_scope` (0.10.8 T22): known values only,
 * anything else — an unknown or hand-edited value — reads as 'none', the
 * deny-all fallback (fail-closed).
 */
export function asSecretExclaveScope(value: string): SecretExclaveScope {
  return (SECRET_EXCLAVE_SCOPES as readonly string[]).includes(value)
    ? (value as SecretExclaveScope)
    : "none";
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
export const SECRET_FIELD_NAMES: Record<SecretType, readonly string[]> = SECRET_FIELD_NAMES_BY_TYPE;

/**
 * A field name that may be stored in a binding's presence map at all: a plain
 * identifier, never `uris` (listing metadata) and never an Object prototype
 * member (an upstream must not be able to shape the ops response).
 */
export function isSafeFieldName(name: string): boolean {
  if (name === "uris") return false;
  if (!FIELD_RE.test(name)) return false;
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

/** Policy row from `secrets` — never carries a value payload. */
export interface SecretPolicyRow {
  id: string;
  key: string;
  type: string;
  plain: number;
  inject: number;
  browser: number;
  /** 1 routes plain/inject/browser access through the operations approval queue (PR 2; browser since PR 3). */
  require_approval: number;
  allowed_domains: string;
  allowed_bins: string;
  /** Per-exclave access scope ('all' | 'granted' | 'none'); unknown values read as deny. */
  exclave_scope: string;
  /** JSON array of exclave ids holding an explicit grant (projected by the repository SELECT). */
  exclave_grants_json: string;
  note: string;
  created_at: string;
  updated_at: string;
}

/** Policy row joined with its optional local payload from `secret_values`. */
export interface SecretRow extends SecretPolicyRow {
  /** Local JSON payload, or `null` when the value lives in an external store. */
  data: string | null;
}
