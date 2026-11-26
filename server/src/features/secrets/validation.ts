import { invalid, isRecord } from "../../core/validation";
import type { SecretModes } from "./types";
import {
  primaryFieldFor,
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
}

export interface ValidatedSecretPatch {
  key?: string;
  type?: SecretType;
  /**
   * Partial payload: only the present fields are checked here; the service
   * merges them with the stored `data` and validates the result as a whole.
   */
  data?: Record<string, unknown>;
  /** Shorthand for the primary field of the target type; merged by the service. */
  value?: string;
  modes?: Partial<SecretModes>;
  allowedDomains?: string[];
  allowedBins?: string[];
}

/** Resolved patch handed to the repository: type and data are final. */
export interface ResolvedSecretPatch {
  key?: string;
  type: SecretType;
  data: SecretData;
  modes?: Partial<SecretModes>;
  allowedDomains?: string[];
  allowedBins?: string[];
}

const KEY_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const MAX_VALUE_BYTES = 64 * 1024;
const MAX_FIELD_BYTES = 64 * 1024;
const MAX_DATA_BYTES = 256 * 1024;
const MAX_URIS = 16;
const MAX_URI_BYTES = 2048;
const MAX_SCOPE_ITEMS = 32;
const MAX_SCOPE_LENGTH = 255;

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
    const match = entry.match ?? "default";
    if (typeof match !== "string" || !(URI_MATCHES as readonly string[]).includes(match)) {
      invalid(`"uris" match must be one of: ${URI_MATCHES.join(", ")}.`);
    }
    return { uri, match: match as UriMatch };
  });
}

const IDENTITY_FIELDS = [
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
] as const;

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
    case "identity": {
      const record: Record<string, string> = { type };
      let filled = 0;
      for (const name of IDENTITY_FIELDS) {
        const value = readStringField(raw, name, false);
        if (value !== undefined) {
          record[name] = value;
          filled += 1;
        }
      }
      if (filled === 0) invalid("Identity secrets need at least one non-empty field.");
      data = record as SecretData;
      break;
    }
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
 * valid value, but required fields may be absent — they are inherited from the
 * stored payload during the merge and the merged result is fully validated.
 */
export function validateSecretDataPatch(raw: unknown): Record<string, unknown> {
  if (!isRecord(raw)) invalid("Secret data must be an object.");

  for (const [name, value] of Object.entries(raw)) {
    if (name === "uris") {
      readUris(value);
      continue;
    }
    if (typeof value !== "string" || value.length === 0) {
      invalid(`Field "${name}" must be a non-empty string.`);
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
  const type = body.type === undefined ? "text" : parseSecretType(body.type);
  if (type === null) invalid(`Type must be one of: ${SECRET_TYPES.join(", ")}.`);

  let data: SecretData;
  if (body.data !== undefined) {
    if (body.value !== undefined) {
      invalid('Provide either "value" or "data", not both.');
    }
    data = validateSecretData(type, body.data);
  } else {
    // Legacy shorthand: a flat value maps onto the type's primary field.
    const value = validateSecretValue(body.value);
    data = { type, [primaryFieldFor(type)]: value } as SecretData;
  }

  return {
    key,
    type,
    data,
    modes: readModes(body.modes, DEFAULT_SECRET_MODES),
    allowedDomains: readScope(body.allowedDomains, "Allowed domains"),
    allowedBins: readScope(body.allowedBins, "Allowed binaries"),
  };
}

export function validateSecretPatch(
  body: Record<string, unknown>,
  currentType: SecretType = "text",
): ValidatedSecretPatch {
  const patch: ValidatedSecretPatch = {};

  if ("key" in body) patch.key = validateSecretKey(body.key);
  if ("value" in body) patch.value = validateSecretValue(body.value);
  if ("modes" in body) patch.modes = readModesPatch(body.modes);
  if ("allowedDomains" in body) {
    patch.allowedDomains = readScope(body.allowedDomains, "Allowed domains");
  }
  if ("allowedBins" in body) patch.allowedBins = readScope(body.allowedBins, "Allowed binaries");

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
