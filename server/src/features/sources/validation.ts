import type { FreshnessMode } from "../../core/providers/port";
import { invalid, isRecord } from "../../core/validation";
import {
  type BitwardenCliConfig,
  KNOWN_SOURCE_KINDS,
  SOURCE_KINDS,
  type SourceDriverConfig,
  type SourceKind,
  type ValidatedSourceCreate,
  type ValidatedSourcePatch,
  type VaultwardenConfig,
} from "./types";

const NAME_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const MAX_PATH_BYTES = 512;
const MAX_ENV_ITEMS = 16;
const MAX_URL_BYTES = 2048;

export const DEFAULT_SOURCE_MAX_CONCURRENT = 4;
export const MIN_REFRESH_TTL_MS = 1_000;
export const MAX_REFRESH_TTL_MS = 24 * 60 * 60 * 1_000;

function hasControlChar(text: string): boolean {
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

function parseAbsolutePath(value: unknown, field: string): string {
  if (
    typeof value !== "string" ||
    !value.startsWith("/") ||
    Buffer.byteLength(value, "utf8") > MAX_PATH_BYTES ||
    hasControlChar(value)
  ) {
    invalid(`Field "${field}" must be an absolute path of at most ${MAX_PATH_BYTES} bytes.`);
  }
  return value as string;
}

const FORBIDDEN_ENV_NAMES = new Set([
  "PATH",
  "HOME",
  "NO_COLOR",
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "NODE_OPTIONS",
  "BUN_OPTIONS",
  "NODE_TLS_REJECT_UNAUTHORIZED",
  "BITWARDENCLI_APPDATA_DIR",
]);

function readEnvMap(value: unknown): Record<string, string> {
  if (value === undefined) return {};
  if (!isRecord(value)) invalid('Field "config.env" must be an object of string values.');
  const entries = Object.entries(value);
  if (entries.length > MAX_ENV_ITEMS) {
    invalid(`Field "config.env" must hold at most ${MAX_ENV_ITEMS} variables.`);
  }
  const env: Record<string, string> = {};
  for (const [name, raw] of entries) {
    if (!ENV_NAME_RE.test(name)) invalid(`Field "config.env" has an invalid name "${name}".`);
    if (FORBIDDEN_ENV_NAMES.has(name.toUpperCase())) {
      invalid(`Field "config.env.${name}" is reserved and cannot be overridden.`);
    }
    if (typeof raw !== "string" || Buffer.byteLength(raw, "utf8") > MAX_PATH_BYTES) {
      invalid(`Field "config.env.${name}" must be a string of at most ${MAX_PATH_BYTES} bytes.`);
    }
    if (/session|token|secret|password|apikey|api_key/iu.test(name)) {
      invalid(
        `Field "config.env.${name}" looks like a credential: reference it by name in "credentialRef" instead.`,
      );
    }
    env[name] = raw as string;
  }
  return env;
}

function parseBaseUrl(value: unknown): string | null {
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

function parseCredentialRef(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string" || !ENV_NAME_RE.test(value)) {
    invalid('"credentialRef" must be an environment variable name or null.');
  }
  return value as string;
}

function parseRefresh(value: unknown): { mode: FreshnessMode; ttlMs: number | null } {
  if (value === undefined) return { mode: "cache", ttlMs: null };
  if (!isRecord(value)) invalid('"refresh" must be an object like {"mode":"cache","ttlMs":60000}.');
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
    invalid(`"refresh.ttlMs" must be an integer between ${MIN_REFRESH_TTL_MS} and ${MAX_REFRESH_TTL_MS}.`);
  }
  return { mode, ttlMs: ttl };
}

function parseMaxConcurrent(value: unknown): number {
  if (value === undefined) return DEFAULT_SOURCE_MAX_CONCURRENT;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1 || value > 32) {
    invalid('"maxConcurrent" must be an integer between 1 and 32.');
  }
  return value;
}

export function validateBitwardenCliConfig(raw: unknown): BitwardenCliConfig {
  if (!isRecord(raw)) invalid('Field "config" must be an object.');
  const config = raw as Record<string, unknown>;
  const cliPath = parseAbsolutePath(config.cliPath, "config.cliPath");
  const appDataDir = parseAbsolutePath(config.appDataDir, "config.appDataDir");
  const env = readEnvMap(config.env);

  let timeoutMs: number | undefined;
  if (config.timeoutMs !== undefined) {
    if (
      typeof config.timeoutMs !== "number" ||
      !Number.isSafeInteger(config.timeoutMs) ||
      config.timeoutMs < 100 ||
      config.timeoutMs > 120_000
    ) {
      invalid('Field "config.timeoutMs" must be an integer between 100 and 120000.');
    }
    timeoutMs = config.timeoutMs;
  }

  let outputCapBytes: number | undefined;
  if (config.outputCapBytes !== undefined) {
    if (
      typeof config.outputCapBytes !== "number" ||
      !Number.isSafeInteger(config.outputCapBytes) ||
      config.outputCapBytes < 1024 ||
      config.outputCapBytes > 16_777_216
    ) {
      invalid('Field "config.outputCapBytes" must be an integer between 1024 and 16777216.');
    }
    outputCapBytes = config.outputCapBytes;
  }

  return {
    cliPath,
    appDataDir,
    env,
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    ...(outputCapBytes !== undefined ? { outputCapBytes } : {}),
  };
}

export function validateVaultwardenConfig(raw: unknown): VaultwardenConfig {
  if (!isRecord(raw)) invalid('Field "config" must be an object.');
  const config = raw as Record<string, unknown>;
  if (typeof config.email !== "string" || !config.email.includes("@") || config.email.length > 255) {
    invalid('Field "config.email" must be a valid email address.');
  }
  const reqEnv = (field: string): string => {
    const val = config[field];
    if (typeof val !== "string" || !ENV_NAME_RE.test(val)) {
      invalid(`Field "config.${field}" must be an environment variable name.`);
    }
    return val as string;
  };
  const optEnv = (field: string): string | undefined => {
    const val = config[field];
    if (val === undefined || val === null || val === "") return undefined;
    if (typeof val !== "string" || !ENV_NAME_RE.test(val)) {
      invalid(`Field "config.${field}" must be an environment variable name.`);
    }
    return val as string;
  };
  const clientIdEnv = optEnv("clientIdEnv");
  const clientSecretEnv = optEnv("clientSecretEnv");
  if ((clientIdEnv && !clientSecretEnv) || (!clientIdEnv && clientSecretEnv)) {
    invalid('Provide both "config.clientIdEnv" and "config.clientSecretEnv", or neither.');
  }
  const masterPasswordEnv = reqEnv("masterPasswordEnv");

  let timeoutMs: number | undefined;
  if (config.timeoutMs !== undefined) {
    if (
      typeof config.timeoutMs !== "number" ||
      !Number.isSafeInteger(config.timeoutMs) ||
      config.timeoutMs < 100 ||
      config.timeoutMs > 120_000
    ) {
      invalid('Field "config.timeoutMs" must be an integer between 100 and 120000.');
    }
    timeoutMs = config.timeoutMs;
  }

  let outputCapBytes: number | undefined;
  if (config.outputCapBytes !== undefined) {
    if (
      typeof config.outputCapBytes !== "number" ||
      !Number.isSafeInteger(config.outputCapBytes) ||
      config.outputCapBytes < 1024 ||
      config.outputCapBytes > 16_777_216
    ) {
      invalid('Field "config.outputCapBytes" must be an integer between 1024 and 16777216.');
    }
    outputCapBytes = config.outputCapBytes;
  }

  return {
    email: (config.email as string).trim(),
    ...(clientIdEnv ? { clientIdEnv } : {}),
    ...(clientSecretEnv ? { clientSecretEnv } : {}),
    masterPasswordEnv,
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    ...(outputCapBytes !== undefined ? { outputCapBytes } : {}),
  };
}

export function validateSourceCreate(body: Record<string, unknown>): ValidatedSourceCreate {
  if (typeof body.name !== "string" || !NAME_RE.test(body.name)) {
    invalid('Field "name" must be 1-32 lowercase letters, digits or dashes.');
  }
  const kindRaw = body.kind;
  if (typeof kindRaw !== "string" || !(SOURCE_KINDS as readonly string[]).includes(kindRaw)) {
    if (typeof kindRaw === "string" && (KNOWN_SOURCE_KINDS as readonly string[]).includes(kindRaw)) {
      invalid(`Kind "${kindRaw}" is reserved and has no driver in this build.`);
    }
    invalid(`Kind must be one of: ${SOURCE_KINDS.join(", ")}.`);
  }

  const kind = kindRaw as SourceKind;
  const baseUrl = parseBaseUrl(body.baseUrl);
  let config: SourceDriverConfig;
  let credentialRef: string | null;

  if (kind === "vaultwarden") {
    if (!baseUrl) invalid('"baseUrl" is required for a vaultwarden source.');
    const vw = validateVaultwardenConfig(body.config);
    config = vw;
    credentialRef = vw.masterPasswordEnv;
  } else {
    config = validateBitwardenCliConfig(body.config);
    credentialRef = parseCredentialRef(body.credentialRef);
  }

  const refresh = parseRefresh(body.refresh);

  return {
    name: body.name as string,
    kind,
    baseUrl,
    config,
    credentialRef,
    refreshMode: refresh.mode,
    refreshTtlMs: refresh.ttlMs,
    maxConcurrent: parseMaxConcurrent(body.maxConcurrent),
    enabled: body.enabled === undefined ? true : body.enabled === true,
  };
}

export function validateSourcePatch(
  body: Record<string, unknown>,
  kind: SourceKind = "bitwarden-cli",
): ValidatedSourcePatch {
  const patch: ValidatedSourcePatch = {};
  if ("name" in body) invalid('Field "name" is immutable: create a new source to rename it.');
  if ("kind" in body) invalid('Field "kind" is immutable: create a new source instead.');

  if ("baseUrl" in body) patch.baseUrl = parseBaseUrl(body.baseUrl);
  if ("config" in body) {
    patch.config =
      kind === "vaultwarden"
        ? validateVaultwardenConfig(body.config)
        : validateBitwardenCliConfig(body.config);
  }
  if ("credentialRef" in body) patch.credentialRef = parseCredentialRef(body.credentialRef);
  if ("refresh" in body) {
    const refresh = parseRefresh(body.refresh);
    patch.refreshMode = refresh.mode;
    patch.refreshTtlMs = refresh.ttlMs;
  }
  if ("maxConcurrent" in body) patch.maxConcurrent = parseMaxConcurrent(body.maxConcurrent);
  if ("enabled" in body) {
    if (typeof body.enabled !== "boolean") invalid('"enabled" must be a boolean.');
    patch.enabled = body.enabled;
  }
  return patch;
}
