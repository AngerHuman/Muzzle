export interface SecretModes {
  plain: boolean;
  inject: boolean;
  rest: boolean;
}

/**
 * Vaultwarden-style typed payloads (Bitwarden cipher types). Every secret
 * carries exactly one `type` and one `data` object shaped by that type — the
 * single source of truth for the payload; the legacy flat `value` column was
 * dropped (the REST `value` parameter is only a shorthand for the primary
 * field).
 */
export const SECRET_TYPES = ["text", "login", "card", "identity", "note"] as const;
export type SecretType = (typeof SECRET_TYPES)[number];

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
    }
  | {
      type: "identity";
      title?: string;
      firstName?: string;
      middleName?: string;
      lastName?: string;
      address1?: string;
      address2?: string;
      address3?: string;
      city?: string;
      state?: string;
      postalCode?: string;
      country?: string;
      company?: string;
      email?: string;
      phone?: string;
      ssn?: string;
      username?: string;
      passportNumber?: string;
      licenseNumber?: string;
    };

/** Every field a type can carry, in stable order — drives `secrets.list` metadata. */
export const SECRET_FIELD_NAMES: Record<SecretType, readonly string[]> = {
  text: ["value"],
  note: ["value"],
  login: ["username", "password", "totp", "uris"],
  card: ["cardholderName", "brand", "number", "expMonth", "expYear", "code"],
  identity: [
    "title",
    "firstName",
    "middleName",
    "lastName",
    "address1",
    "address2",
    "address3",
    "city",
    "state",
    "postalCode",
    "country",
    "company",
    "email",
    "phone",
    "ssn",
    "username",
    "passportNumber",
    "licenseNumber",
  ],
};

/** The field revealed by default (and targeted by the REST `value` shorthand). */
export function primaryFieldFor(type: SecretType): string {
  switch (type) {
    case "login":
      return "password";
    case "card":
      return "number";
    case "identity":
      return "username";
    default:
      return "value";
  }
}

export function primaryFieldValue(data: SecretData): string {
  const field = primaryFieldFor(data.type);
  const value = (data as Record<string, unknown>)[field];
  return typeof value === "string" ? value : "";
}

/**
 * Lenient parser for the stored `data` JSON: internal reads never throw on a
 * malformed blob, they degrade to an empty text placeholder so a corrupt row
 * can not take down listing; the reveal path reports corruption explicitly.
 */
export function parseSecretData(type: string, raw: string): SecretData {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      const record = parsed as Record<string, unknown>;
      if (record.type === type) return parsed as SecretData;
    }
  } catch {
    // fall through to the placeholder
  }
  return { type: "text", value: "" };
}

export interface SecretRecord {
  id: string;
  key: string;
  type: SecretType;
  maskedValue: string;
  /** Per-field view of `data`: sensitive fields masked, the rest verbatim. */
  maskedFields: Record<string, unknown>;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
  updatedAt: string;
}

export interface SecretRow {
  id: string;
  key: string;
  type: string;
  data: string;
  plain: number;
  inject: number;
  rest: number;
  allowed_domains: string;
  allowed_bins: string;
  created_at: string;
  updated_at: string;
}
