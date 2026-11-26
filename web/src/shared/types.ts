export type ClientStatus = "active" | "revoked";

export interface ClientRecord {
  id: string;
  name: string;
  token: string;
  baseUrl: string;
  target: BuildTarget;
  createdAt: string;
  status: ClientStatus;
  sizeBytes: number;
  downloads: number;
  revokedAt?: string;
}

export interface BuildClientInput {
  name: string;
  baseUrl: string;
  port: number;
  target: BuildTarget;
}

export interface BuildClientResponse {
  client: ClientRecord;
  fileName: string;
}

export interface SecretModes {
  plain: boolean;
  inject: boolean;
  rest: boolean;
}

export const SECRET_TYPES = ["text", "login", "card", "identity", "note"] as const;
export type SecretType = (typeof SECRET_TYPES)[number];

export const SECRET_TYPE_LABELS: Record<SecretType, string> = {
  text: "Text",
  login: "Login",
  card: "Card",
  identity: "Identity",
  note: "Note",
};

export interface SecretFieldDef {
  name: string;
  label: string;
  /** Masked in API responses and rendered as a password input. */
  secret?: boolean;
  /** The field revealed by default to agents; required on create. */
  primary?: boolean;
  placeholder?: string;
  mono?: boolean;
}

export const SECRET_FIELDS: Record<SecretType, SecretFieldDef[]> = {
  text: [{ name: "value", label: "Value", secret: true, primary: true, placeholder: "sk-…" }],
  note: [{ name: "value", label: "Note", secret: true, primary: true }],
  login: [
    { name: "username", label: "Username", placeholder: "alice@example.com", mono: true },
    { name: "password", label: "Password", secret: true, primary: true },
    { name: "totp", label: "TOTP secret", secret: true, mono: true },
  ],
  card: [
    { name: "number", label: "Card number", secret: true, primary: true, mono: true },
    { name: "cardholderName", label: "Cardholder" },
    { name: "brand", label: "Brand", placeholder: "visa" },
    { name: "expMonth", label: "Exp. month", placeholder: "08" },
    { name: "expYear", label: "Exp. year", placeholder: "2030" },
    { name: "code", label: "Security code", secret: true, mono: true },
  ],
  identity: [
    { name: "title", label: "Title" },
    { name: "firstName", label: "First name" },
    { name: "middleName", label: "Middle name" },
    { name: "lastName", label: "Last name" },
    { name: "username", label: "Username", mono: true },
    { name: "company", label: "Company" },
    { name: "email", label: "Email", mono: true },
    { name: "phone", label: "Phone" },
    { name: "address1", label: "Address" },
    { name: "address2", label: "Address 2" },
    { name: "address3", label: "Address 3" },
    { name: "city", label: "City" },
    { name: "state", label: "State / region" },
    { name: "postalCode", label: "Postal code" },
    { name: "country", label: "Country" },
    { name: "ssn", label: "SSN", secret: true, mono: true },
    { name: "passportNumber", label: "Passport no.", secret: true, mono: true },
    { name: "licenseNumber", label: "License no.", secret: true, mono: true },
  ],
};

/** Primary field per type: what `secrets.get` reveals when no `field` is given. */
export function primaryFieldFor(type: SecretType): string {
  return SECRET_FIELDS[type].find((field) => field.primary)?.name ?? "value";
}

export interface SecretRecord {
  id: string;
  key: string;
  type: SecretType;
  maskedValue: string;
  /** Per-field view of the payload: sensitive fields masked, the rest verbatim. */
  maskedFields: Record<string, unknown>;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
  updatedAt: string;
}

export interface SecretDraft {
  key: string;
  type: SecretType;
  /** Field name → raw value; on edit an empty string means "keep the stored one". */
  fields: Record<string, string>;
  /** Newline- or comma-separated URIs (login secrets only). */
  uris: string;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
}

export interface SecretCreateBody {
  key: string;
  type: SecretType;
  data: Record<string, unknown>;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
}

export interface SecretPatchBody {
  key?: string;
  type?: SecretType;
  data?: Record<string, unknown>;
  modes?: SecretModes;
  allowedDomains?: string[];
  allowedBins?: string[];
}

function parseUris(raw: string): { uri: string; match: "default" }[] {
  return raw
    .split(/[,\n]/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0)
    .map((uri) => ({ uri, match: "default" as const }));
}

/** Collects the non-empty draft fields into a `data` payload. */
function draftFields(draft: SecretDraft): Record<string, unknown> {
  const data: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(draft.fields)) {
    const trimmed = value.trim();
    if (trimmed !== "") data[name] = trimmed;
  }
  if (draft.type === "login") {
    const uris = parseUris(draft.uris);
    if (uris.length > 0) data.uris = uris;
  }
  return data;
}

export function draftToCreateBody(draft: SecretDraft): SecretCreateBody {
  return {
    key: draft.key,
    type: draft.type,
    data: draftFields(draft),
    modes: draft.modes,
    allowedDomains: draft.allowedDomains,
    allowedBins: draft.allowedBins,
  };
}

/**
 * Edit payload: only filled-in fields are sent, so untouched fields keep their
 * stored values (the server merges `data`); an entirely empty payload leaves
 * the secret's data as is.
 */
export function draftToPatchBody(draft: SecretDraft): SecretPatchBody {
  const data = draftFields(draft);
  return {
    key: draft.key,
    type: draft.type,
    ...(Object.keys(data).length > 0 ? { data } : {}),
    modes: draft.modes,
    allowedDomains: draft.allowedDomains,
    allowedBins: draft.allowedBins,
  };
}

export interface SessionUser {
  name: string;
  role: string;
}

export interface LoginResponse {
  user: SessionUser;
  expiresAt: string;
}

export const BUILD_TARGETS = [
  { value: "bun-linux-x64", label: "Linux x64", os: "Linux" },
  { value: "bun-linux-arm64", label: "Linux arm64", os: "Linux" },
  { value: "bun-darwin-arm64", label: "macOS arm64", os: "macOS" },
  { value: "bun-darwin-x64", label: "macOS x64", os: "macOS" },
  { value: "bun-windows-x64", label: "Windows x64", os: "Windows" },
] as const;

export type BuildTarget = (typeof BUILD_TARGETS)[number]["value"];

export function getTargetLabel(target: string): string {
  return BUILD_TARGETS.find((item) => item.value === target)?.label ?? target;
}

export function isBuildTarget(value: string): value is BuildTarget {
  return BUILD_TARGETS.some((item) => item.value === value);
}
