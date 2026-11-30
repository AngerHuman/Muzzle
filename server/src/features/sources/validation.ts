import type { FreshnessMode } from "../../core/providers/port";
import { invalid, isRecord } from "../../core/validation";
import type { VaultwardenConfig } from "./types";

export const NAME_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const MAX_URL_BYTES = 2048;

export const DEFAULT_SOURCE_MAX_CONCURRENT = 4;
export const MIN_REFRESH_TTL_MS = 1_000;
export const MAX_REFRESH_TTL_MS = 24 * 60 * 60 * 1_000;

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

export function validateVaultwardenConfig(raw: unknown): VaultwardenConfig {
  if (!isRecord(raw)) invalid('Field "config" must be an object.');
  const config = raw as Record<string, unknown>;
  if (
    typeof config.email !== "string" ||
    !config.email.includes("@") ||
    config.email.length > 255
  ) {
    invalid('Field "config.email" must be a valid email address.');
  }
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
  const masterPasswordEnv = optEnv("masterPasswordEnv");
  const masterPassword =
    typeof config.masterPassword === "string" && config.masterPassword.length > 0
      ? config.masterPassword
      : undefined;
  if (!masterPasswordEnv && !masterPassword) {
    invalid('Provide either "config.masterPassword" or "config.masterPasswordEnv".');
  }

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
    ...(masterPasswordEnv ? { masterPasswordEnv } : {}),
    ...(masterPassword ? { masterPassword } : {}),
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    ...(outputCapBytes !== undefined ? { outputCapBytes } : {}),
  };
}
