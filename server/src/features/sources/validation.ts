import type { FreshnessMode } from "../../core/providers/port";
import { invalid, isRecord } from "../../core/validation";

export const NAME_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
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
