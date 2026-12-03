import type { FreshnessMode, ProviderDefaultModes } from "../../core/providers/port";
import { invalid, isRecord } from "../../core/validation";
import { SOURCE_SPECS, specFor } from "./specs";
import {
  KNOWN_SOURCE_KINDS,
  SOURCE_KINDS,
  type SourceKind,
  type ValidatedSourceCreate,
  type ValidatedSourcePatch,
} from "./types";

export const NAME_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const MAX_URL_BYTES = 2048;

export const DEFAULT_SOURCE_MAX_CONCURRENT = 4;
export const MIN_REFRESH_TTL_MS = 1_000;
export const MAX_REFRESH_TTL_MS = 24 * 60 * 60 * 1_000;

/**
 * Modes a newly imported item receives. Mirrors the pre-import bind default:
 * inject only, plain and rest stay opt-in per source or per secret.
 */
export const DEFAULT_SOURCE_MODES: ProviderDefaultModes = {
  plain: false,
  inject: true,
  rest: false,
};

const MODE_KEYS = ["plain", "inject", "rest"] as const;

function readModeValue(value: unknown): boolean {
  if (typeof value !== "boolean") {
    invalid('"defaultModes" must be an object with boolean plain, inject and rest values.');
  }
  return value;
}

/** Full default-modes object for create; absent keys inherit the defaults. */
export function parseDefaultModes(value: unknown): ProviderDefaultModes {
  if (value === undefined) return { ...DEFAULT_SOURCE_MODES };
  if (!isRecord(value)) {
    invalid('"defaultModes" must be an object with boolean plain, inject and rest values.');
  }
  for (const key of Object.keys(value)) {
    if (!(MODE_KEYS as readonly string[]).includes(key)) {
      invalid(`Unknown "defaultModes" key "${key}".`);
    }
  }
  return {
    plain: value.plain === undefined ? DEFAULT_SOURCE_MODES.plain : readModeValue(value.plain),
    inject: value.inject === undefined ? DEFAULT_SOURCE_MODES.inject : readModeValue(value.inject),
    rest: value.rest === undefined ? DEFAULT_SOURCE_MODES.rest : readModeValue(value.rest),
  };
}
/** Partial default-modes object for patch; absent keys keep their stored value. */
export function parseDefaultModesPatch(value: unknown): Partial<ProviderDefaultModes> {
  if (!isRecord(value)) {
    invalid('"defaultModes" must be an object with boolean plain, inject and rest values.');
  }
  for (const key of Object.keys(value)) {
    if (!(MODE_KEYS as readonly string[]).includes(key)) {
      invalid(`Unknown "defaultModes" key "${key}".`);
    }
  }
  const modes: Partial<ProviderDefaultModes> = {};
  for (const key of MODE_KEYS) {
    const candidate = value[key];
    if (candidate === undefined) continue;
    modes[key] = readModeValue(candidate);
  }
  return modes;
}

export function parseBaseUrl(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string" || Buffer.byteLength(value, "utf8") > MAX_URL_BYTES) {
    invalid('"baseUrl" must be a string of at most 2048 bytes.');
  }
  let url: URL;
  try {
    url = new URL(value as string);
  } catch {
    invalid('"baseUrl" must be an absolute URL.');
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    invalid('"baseUrl" must use http or https.');
  }
  if (url.username !== "" || url.password !== "") {
    invalid('"baseUrl" must not carry userinfo.');
  }
  if (url.search !== "" || url.hash !== "") {
    invalid('"baseUrl" must not carry a query or fragment.');
  }
  return url.toString();
}

export function parseRefresh(value: unknown): { mode: FreshnessMode; ttlMs: number | null } {
  if (value === undefined) return { mode: "op", ttlMs: null };
  if (!isRecord(value)) invalid('"refresh" must be an object like {"mode":"op","ttlMs":60000}.');
  const mode = value.mode;
  if (mode !== "cache" && mode !== "op") {
    invalid('"refresh.mode" must be "cache" or "op".');
  }
  const ttl = value.ttlMs;
  if (ttl === undefined || ttl === null) return { mode, ttlMs: null };
  if (
    typeof ttl !== "number" ||
    !Number.isSafeInteger(ttl) ||
    ttl < MIN_REFRESH_TTL_MS ||
    ttl > MAX_REFRESH_TTL_MS
  ) {
    invalid(
      `"refresh.ttlMs" must be an integer between ${MIN_REFRESH_TTL_MS} and ${MAX_REFRESH_TTL_MS}.`,
    );
  }
  return { mode, ttlMs: ttl };
}

export function parseMaxConcurrent(value: unknown): number {
  if (value === undefined) return DEFAULT_SOURCE_MAX_CONCURRENT;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1 || value > 32) {
    invalid('"maxConcurrent" must be an integer between 1 and 32.');
  }
  return value;
}

function parseKind(value: unknown): SourceKind {
  if (typeof value !== "string" || !(SOURCE_KINDS as readonly string[]).includes(value)) {
    if (typeof value === "string" && (KNOWN_SOURCE_KINDS as readonly string[]).includes(value)) {
      invalid(`Kind "${value}" is reserved and has no driver in this build.`);
    }
    invalid(`Kind must be one of: ${SOURCE_KINDS.join(", ")}.`);
  }
  return value as SourceKind;
}

export function validateSourceCreate(body: Record<string, unknown>): ValidatedSourceCreate {
  if (typeof body.name !== "string" || !NAME_RE.test(body.name)) {
    invalid('Field "name" must be 1-32 lowercase letters, digits or dashes.');
  }
  const kind = parseKind(body.kind);
  const spec = SOURCE_SPECS[kind];

  const baseUrl = parseBaseUrl(body.baseUrl);
  if (spec.requiresBaseUrl && !baseUrl) {
    invalid(`"baseUrl" is required for a ${kind} source.`);
  }
  const unknown = spec.unknownKeys(body.config);
  if (unknown.length > 0) {
    invalid(`Unknown config field(s) for a ${kind} source: ${unknown.join(", ")}.`);
  }
  const config = spec.parseConfig(body.config);
  const refresh = parseRefresh(body.refresh);

  let enabled = true;
  if ("enabled" in body && body.enabled !== undefined) {
    if (typeof body.enabled !== "boolean") invalid('"enabled" must be a boolean.');
    enabled = body.enabled;
  }

  return {
    name: body.name as string,
    kind,
    baseUrl,
    config,
    credentialRef: spec.credentialRef(config),
    refreshMode: refresh.mode,
    refreshTtlMs: refresh.ttlMs,
    maxConcurrent: parseMaxConcurrent(body.maxConcurrent),
    defaultModes: parseDefaultModes(body.defaultModes),
    enabled,
  };
}

export function validateSourcePatch(
  kind: string,
  body: Record<string, unknown>,
): ValidatedSourcePatch {
  const patch: ValidatedSourcePatch = {};
  if ("name" in body) {
    if (typeof body.name !== "string" || !NAME_RE.test(body.name)) {
      invalid('Field "name" must be 1-32 lowercase letters, digits or dashes.');
    }
    patch.name = body.name;
  }
  if ("kind" in body) invalid('Field "kind" is immutable: create a new source instead.');

  // A row whose kind this build cannot drive is still an operator's row: it can
  // be disabled, retimed or rate-limited. Only the fields that need a config
  // schema require a spec.
  const spec = specFor(kind);
  const touchesSchema = "baseUrl" in body || "config" in body;
  if (touchesSchema && !spec) {
    invalid(
      `Kind "${kind}" has no driver in this build: only "enabled", "refresh" and "maxConcurrent" can be patched.`,
    );
  }

  if ("baseUrl" in body) {
    const baseUrl = parseBaseUrl(body.baseUrl);
    if (spec?.requiresBaseUrl && !baseUrl) {
      invalid(`"baseUrl" is required for a ${kind} source.`);
    }
    patch.baseUrl = baseUrl;
  }
  if ("config" in body && spec) {
    const unknown = spec.unknownKeys(body.config);
    if (unknown.length > 0) {
      invalid(`Unknown config field(s) for a ${kind} source: ${unknown.join(", ")}.`);
    }
    const config = spec.parseConfig(body.config);
    patch.config = config;
    // Derived from the parsed config, so `credential_ref` and the driver cannot
    // disagree about which variable holds the secret.
    patch.credentialRef = spec.credentialRef(config);
  }
  if ("refresh" in body) {
    const refresh = parseRefresh(body.refresh);
    patch.refreshMode = refresh.mode;
    patch.refreshTtlMs = refresh.ttlMs;
  }
  if ("maxConcurrent" in body) patch.maxConcurrent = parseMaxConcurrent(body.maxConcurrent);
  // Like `name` and `enabled`: a default-modes update needs no config schema,
  // so a row whose kind this build cannot drive stays patchable.
  if ("defaultModes" in body) patch.defaultModes = parseDefaultModesPatch(body.defaultModes);
  if ("enabled" in body) {
    if (typeof body.enabled !== "boolean") invalid('"enabled" must be a boolean.');
    patch.enabled = body.enabled;
  }
  return patch;
}
