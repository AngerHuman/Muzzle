import { invalid, isRecord } from "../../core/validation";
import type { SecretModes } from "./types";

export interface ValidatedSecretCreate {
  key: string;
  value: string;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
}

export interface ValidatedSecretPatch {
  key?: string;
  value?: string;
  modes?: Partial<SecretModes>;
  allowedDomains?: string[];
  allowedBins?: string[];
}

const KEY_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const MAX_VALUE_BYTES = 64 * 1024;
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
  return {
    key: validateSecretKey(body.key),
    value: validateSecretValue(body.value),
    modes: readModes(body.modes, DEFAULT_SECRET_MODES),
    allowedDomains: readScope(body.allowedDomains, "Allowed domains"),
    allowedBins: readScope(body.allowedBins, "Allowed binaries"),
  };
}

export function validateSecretPatch(body: Record<string, unknown>): ValidatedSecretPatch {
  const patch: ValidatedSecretPatch = {};

  if ("key" in body) patch.key = validateSecretKey(body.key);
  if ("value" in body) patch.value = validateSecretValue(body.value);
  if ("modes" in body) patch.modes = readModesPatch(body.modes);
  if ("allowedDomains" in body) {
    patch.allowedDomains = readScope(body.allowedDomains, "Allowed domains");
  }
  if ("allowedBins" in body) patch.allowedBins = readScope(body.allowedBins, "Allowed binaries");

  return patch;
}
