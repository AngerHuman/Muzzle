import { HttpError } from "../errors";
import { type BuildTarget, isBuildTarget, type SecretModes } from "../types";

export interface ValidatedBuildInput {
  name: string;
  baseUrl: string;
  target: BuildTarget;
}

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

const NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}$/;
const KEY_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const MAX_VALUE_BYTES = 64 * 1024;
const MAX_SCOPE_ITEMS = 32;
const MAX_SCOPE_LENGTH = 255;

export const DEFAULT_SECRET_MODES: SecretModes = { plain: false, inject: true, rest: true };

function invalid(message: string): never {
  throw new HttpError(422, message);
}

export function validateBuildInput(body: Record<string, unknown>): ValidatedBuildInput {
  const name = typeof body.name === "string" ? body.name.trim() : "";

  if (!NAME_RE.test(name)) {
    invalid("Name must be 2–32 characters and use only letters, numbers, dashes or underscores.");
  }

  const port = Number(body.port);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    invalid("Port must be a whole number between 1 and 65535.");
  }

  if (typeof body.baseUrl !== "string" || body.baseUrl.trim() === "") {
    invalid("Server URL is required.");
  }

  if (!isBuildTarget(body.target)) {
    invalid("Choose a supported build target.");
  }

  return {
    name,
    baseUrl: normalizeBaseUrl(body.baseUrl.trim(), port),
    target: body.target,
  };
}

export function normalizeBaseUrl(raw: string, port: number): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    invalid("Server URL must be a valid http(s) URL.");
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    invalid("Server URL must use http or https.");
  }

  if (url.username || url.password) {
    invalid("Server URL must not include credentials.");
  }

  if ((url.pathname !== "" && url.pathname !== "/") || url.search || url.hash) {
    invalid("Server URL must not include a path, query or hash.");
  }

  url.port = String(port);
  return url.origin;
}

export function validateSecretKey(value: unknown): string {
  const key = typeof value === "string" ? value.trim() : "";
  if (!KEY_RE.test(key)) {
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
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    invalid("Modes must be an object with boolean plain, inject and rest values.");
  }

  const record = value as Record<string, unknown>;
  const modes: Partial<SecretModes> = {};

  for (const key of ["plain", "inject", "rest"] as const) {
    const candidate = record[key];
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
