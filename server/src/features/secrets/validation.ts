import { invalid, isRecord } from "../../core/validation";
import type { SecretModes } from "./types";
import {
  SECRET_TYPES,
  type SecretData,
  type SecretType,
  URI_MATCHES,
  type UriMatch,
} from "./types";

export interface ValidatedSecretCreate {
  key: string;
  type: SecretType;
  data: SecretData;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
  note: string;
}

export interface ValidatedSecretPatch {
  key?: string;
  type?: SecretType;
  /**
   * Partial payload: only the present fields are checked here; the service
   * merges them with the stored `data` and validates the result as a whole.
   */
  data?: Record<string, unknown>;
  /** Shorthand for the single `value` field of text/note secrets; merged by the service. */
  value?: string;
  modes?: Partial<SecretModes>;
  allowedDomains?: string[];
  allowedBins?: string[];
  /** Non-secret annotation; an explicit `null` clears it to "". */
  note?: string;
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
}

const KEY_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const MAX_VALUE_BYTES = 64 * 1024;
const MAX_FIELD_BYTES = 64 * 1024;
const MAX_DATA_BYTES = 256 * 1024;
const MAX_URIS = 16;
const MAX_URI_BYTES = 2048;
const MAX_SCOPE_ITEMS = 32;
const MAX_SCOPE_LENGTH = 255;
/** Cap for the non-secret `note` annotation (host, URL, a short remark). */
export const MAX_NOTE_BYTES = 4 * 1024;

export const DEFAULT_SECRET_MODES: SecretModes = { plain: false, inject: true, rest: true };

/**
 * Trimmed key used by both the REST validator and the ops envelope; null means
 * "invalid", so callers can fail closed without throwing.
 */
export function parseSecretKey(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const key = value.trim();
  return KEY_RE.test(key) ? key : null;
}

export function validateSecretKey(value: unknown): string {
  const key = parseSecretKey(value);
  if (key === null) {
    invalid(
      "Key must be 1–128 characters and use only letters, numbers, dots, dashes or underscores.",
    );
  }
  return key;
}

export function validateSecretValue(value: unknown): string {
  if (typeof value !== "string" || value.length === 0) {
    invalid("Secret value is required.");
  }

  if (Buffer.byteLength(value, "utf8") > MAX_VALUE_BYTES) {
    invalid("Secret value must be at most 64 KiB.");
  }

  return value;
}

export function parseSecretType(value: unknown): SecretType | null {
  return typeof value === "string" && (SECRET_TYPES as readonly string[]).includes(value)
    ? (value as SecretType)
    : null;
}

function readStringField(
  record: Record<string, unknown>,
  name: string,
  required: boolean,
): string | undefined {
  const value = record[name];
  if (value === undefined) {
    if (required) invalid(`Field "${name}" is required for this secret type.`);
    return undefined;
  }
  if (typeof value !== "string" || value.length === 0) {
    invalid(`Field "${name}" must be a non-empty string.`);
  }
  if (Buffer.byteLength(value, "utf8") > MAX_FIELD_BYTES) {
    invalid(`Field "${name}" must be at most 64 KiB.`);
  }
  return value;
}

function readUris(value: unknown): { uri: string; match: UriMatch }[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > MAX_URIS) {
    invalid(`Field "uris" must be an array of at most ${MAX_URIS} entries.`);
  }
  return value.map((entry) => {
    if (!isRecord(entry)) invalid('Each "uris" entry must be an object with "uri".');
    const uri = entry.uri;
    if (
      typeof uri !== "string" ||
      uri.length === 0 ||
      Buffer.byteLength(uri, "utf8") > MAX_URI_BYTES
    ) {
      invalid(`Each "uris" entry must have a "uri" of at most ${MAX_URI_BYTES} bytes.`);
    }
    // Only an absent `match` defaults; an explicit `null` is rejected, not
    // silently read as "default".
    const match = entry.match === undefined ? "default" : entry.match;
    if (typeof match !== "string" || !(URI_MATCHES as readonly string[]).includes(match)) {
      invalid(`"uris" match must be one of: ${URI_MATCHES.join(", ")}.`);
    }
    return { uri, match: match as UriMatch };
  });
}

/** Validates a `data` payload against its secret type; throws 422 on any violation. */
export function validateSecretData(type: SecretType, raw: unknown): SecretData {
  if (!isRecord(raw)) invalid("Secret data must be an object.");

  let data: SecretData;
  switch (type) {
    case "text":
    case "note": {
      const value = readStringField(raw, "value", true);
      data = { type, value: value as string };
      break;
    }
    case "login": {
      const uris = readUris(raw.uris);
      data = {
        type,
        password: readStringField(raw, "password", true) as string,
        username: readStringField(raw, "username", false),
        totp: readStringField(raw, "totp", false),
        ...(uris.length > 0 ? { uris } : {}),
      };
      break;
    }
    case "card": {
      data = {
        type,
        number: readStringField(raw, "number", true) as string,
        cardholderName: readStringField(raw, "cardholderName", false),
        brand: readStringField(raw, "brand", false),
        expMonth: readStringField(raw, "expMonth", false),
        expYear: readStringField(raw, "expYear", false),
        code: readStringField(raw, "code", false),
      };
      break;
    }
    case "custom":
      // A custom secret is a pointer at a provider item whose type is not in
      // this vocabulary: the value lives upstream, never in `secret_values`.
      return invalid("A custom secret is bound to a source and has no locally stored value.");
    default: {
      const never: never = type;
      void never;
      invalid("Unknown secret type.");
    }
  }

  if (Buffer.byteLength(JSON.stringify(data), "utf8") > MAX_DATA_BYTES) {
    invalid("Secret data must be at most 256 KiB in total.");
  }
  return data;
}

/**
 * Lenient per-field check for PATCH payloads: every present field must be a
 * valid value — or `null`, the explicit "delete this field" marker (the merge
 * drops it and whole-payload validation guards the required fields) — but
 * required fields may be absent: they are inherited from the stored payload.
 */
export function validateSecretDataPatch(raw: unknown): Record<string, unknown> {
  if (!isRecord(raw)) invalid("Secret data must be an object.");

  for (const [name, value] of Object.entries(raw)) {
    if (value === null) continue;
    if (name === "uris") {
      readUris(value);
      continue;
    }
    if (typeof value !== "string" || value.length === 0) {
      invalid(`Field "${name}" must be a non-empty string or null.`);
    }
    if (Buffer.byteLength(value, "utf8") > MAX_FIELD_BYTES) {
      invalid(`Field "${name}" must be at most 64 KiB.`);
    }
  }
  return raw;
}

function readModes(value: unknown, defaults: SecretModes): SecretModes {
  if (value === undefined) return { ...defaults };
  return { ...defaults, ...readModesPatch(value) };
}

function readModesPatch(value: unknown): Partial<SecretModes> {
  if (!isRecord(value)) {
    invalid("Modes must be an object with boolean plain, inject and rest values.");
  }

  const modes: Partial<SecretModes> = {};

  for (const key of ["plain", "inject", "rest"] as const) {
    const candidate = value[key];
    if (candidate === undefined) continue;
    if (typeof candidate !== "boolean") {
      invalid("Modes must be an object with boolean plain, inject and rest values.");
    }
    modes[key] = candidate;
  }

  return modes;
}

/**
 * The `note` annotation: a non-secret, plaintext remark (e.g. the host an API
 * key belongs to). Absent = "" on create; on patch an explicit `null` also
 * clears it. Trimmed like keys and scopes — it is human metadata, not a payload.
 */
function readNote(value: unknown, allowNull: boolean): string {
  if (value === undefined) return "";
  if (value === null) {
    if (!allowNull) invalid('Field "note" must be a string.');
    return "";
  }
  if (typeof value !== "string") invalid('Field "note" must be a string or null.');
  const trimmed = value.trim();
  if (Buffer.byteLength(trimmed, "utf8") > MAX_NOTE_BYTES) {
    invalid(`Field "note" must be at most ${MAX_NOTE_BYTES} bytes.`);
  }
  return trimmed;
}

function readScope(value: unknown, label: string): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    invalid(`${label} must be an array of non-empty strings.`);
  }
  if (value.length > MAX_SCOPE_ITEMS) {
    invalid(`${label} must contain at most ${MAX_SCOPE_ITEMS} items.`);
  }

  return value.map((item) => {
    if (typeof item !== "string" || item.trim() === "") {
      invalid(`${label} must be an array of non-empty strings.`);
    }
    const trimmed = item.trim();
    if (trimmed.length > MAX_SCOPE_LENGTH) {
      invalid(`${label} items must be at most ${MAX_SCOPE_LENGTH} characters.`);
    }
    return trimmed;
  });
}

export function validateSecretCreate(body: Record<string, unknown>): ValidatedSecretCreate {
  const key = validateSecretKey(body.key);
  if (key.startsWith("ext_")) {
    invalid('Keys starting with "ext_" are reserved for externally bound secrets.');
  }
  const type = body.type === undefined ? "text" : parseSecretType(body.type);
  if (type === null) invalid(`Type must be one of: ${SECRET_TYPES.join(", ")}.`);

  let data: SecretData;
  if (body.data !== undefined) {
    if (body.value !== undefined) {
      invalid('Provide either "value" or "data", not both.');
    }
    data = validateSecretData(type, body.data);
  } else {
    // Legacy shorthand: a flat value is the single `value` field — only
    // text/note have one; login/card answer with their missing required field.
    const value = validateSecretValue(body.value);
    data = validateSecretData(type, { type, value });
  }

  return {
    key,
    type,
    data,
    modes: readModes(body.modes, DEFAULT_SECRET_MODES),
    allowedDomains: readScope(body.allowedDomains, "Allowed domains"),
    allowedBins: readScope(body.allowedBins, "Allowed binaries"),
    note: readNote(body.note, false),
  };
}

export function validateSecretPatch(
  body: Record<string, unknown>,
  // Required on purpose: the `value` shorthand and the type-change rule both
  // depend on the row's current type, and guessing "text" would silently
  // accept a shorthand that the real type forbids.
  currentType: SecretType,
  options: { external?: boolean } = {},
): ValidatedSecretPatch {
  const patch: ValidatedSecretPatch = {};

  if ("key" in body) {
    const key = validateSecretKey(body.key);
    if (!options.external && key.startsWith("ext_")) {
      invalid('Keys starting with "ext_" are reserved for externally bound secrets.');
    }
    if (options.external && !key.startsWith("ext_")) {
      invalid('Externally bound secret keys must keep the "ext_" prefix.');
    }
    patch.key = key;
  }
  // Same rule as create: the shorthand and a `data` payload are mutually
  // exclusive, so the merge has a single unambiguous source per field.
  if ("value" in body && "data" in body) {
    invalid('Provide either "value" or "data", not both.');
  }
  if ("value" in body) {
    if (currentType === "login" || currentType === "card") {
      invalid('The "value" shorthand only applies to text/note secrets; use "data".');
    }
    patch.value = validateSecretValue(body.value);
  }
  if ("modes" in body) patch.modes = readModesPatch(body.modes);
  if ("allowedDomains" in body) {
    patch.allowedDomains = readScope(body.allowedDomains, "Allowed domains");
  }
  if ("allowedBins" in body) patch.allowedBins = readScope(body.allowedBins, "Allowed binaries");
  if ("note" in body) patch.note = readNote(body.note, true);

  if ("type" in body) {
    const type = parseSecretType(body.type);
    if (type === null) invalid(`Type must be one of: ${SECRET_TYPES.join(", ")}.`);
    patch.type = type;
    if (type !== currentType && body.data === undefined) {
      invalid('Changing the secret type requires a matching "data" payload.');
    }
  }
  if ("data" in body) {
    patch.data = validateSecretDataPatch(body.data);
  }

  return patch;
}

/** Validates policy fields for an externally bound secret. */
export function validateBindPolicy(body: Record<string, unknown>): {
  key?: string;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
  note: string;
} {
  let key: string | undefined;
  if (body.key !== undefined && body.key !== null && body.key !== "") {
    key = validateSecretKey(body.key);
    if (!key.startsWith("ext_")) {
      invalid('Externally bound secret keys must start with "ext_".');
    }
  }
  return {
    ...(key !== undefined ? { key } : {}),
    modes: readModes(body.modes, { plain: false, inject: true, rest: false }),
    allowedDomains: readScope(body.allowedDomains, "Allowed domains"),
    allowedBins: readScope(body.allowedBins, "Allowed binaries"),
    note: readNote(body.note, false),
  };
}
