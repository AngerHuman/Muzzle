import { WireError } from "../errors";
import { decodeJsonBody, encodeJsonBody } from "../json";

/** Small schema helpers shared by every message decoder. */

/** Largest value of a u32 field (durations, counters, seq numbers). */
export const MAX_U32 = 0xffffffff;

function badSchema(path: string, expected: string, actual?: unknown): never {
  throw new WireError("bad_schema", `${path} must be ${expected}`, false, {
    path,
    expected,
    actual: actual === undefined ? undefined : typeof actual,
  });
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function readString(object: Record<string, unknown>, key: string, path = key): string {
  const value = object[key];
  if (typeof value !== "string") badSchema(path, "a string", value);
  return value;
}

export function readOptionalString(
  object: Record<string, unknown>,
  key: string,
  path = key,
): string | undefined {
  if (!Object.hasOwn(object, key)) return undefined;
  return readString(object, key, path);
}

export function readBoolean(object: Record<string, unknown>, key: string, path = key): boolean {
  const value = object[key];
  if (typeof value !== "boolean") badSchema(path, "a boolean", value);
  return value;
}

/** Canonicalizes `-0` to `0`: JSON allows `-0` on the wire, the codec does not. */
function normalizeZero(value: number): number {
  return value === 0 ? 0 : value;
}

export interface NumberRange {
  readonly min?: number;
  readonly max?: number;
}

export function readInteger(
  object: Record<string, unknown>,
  key: string,
  path = key,
  range: NumberRange = {},
): number {
  const value = object[key];
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    badSchema(path, "a safe integer", value);
  }
  if (
    (range.min !== undefined && value < range.min) ||
    (range.max !== undefined && value > range.max)
  ) {
    throw new WireError("bad_schema", `${path} is out of range`, false, {
      path,
      min: range.min,
      max: range.max,
      value,
    });
  }
  return normalizeZero(value);
}

export function readOptionalInteger(
  object: Record<string, unknown>,
  key: string,
  path = key,
  range: NumberRange = {},
): number | undefined {
  if (!Object.hasOwn(object, key)) return undefined;
  return readInteger(object, key, path, range);
}

export function readFiniteNumber(
  object: Record<string, unknown>,
  key: string,
  path = key,
  range: NumberRange = {},
): number {
  const value = object[key];
  if (typeof value !== "number" || !Number.isFinite(value)) {
    badSchema(path, "a finite number", value);
  }
  if (
    (range.min !== undefined && value < range.min) ||
    (range.max !== undefined && value > range.max)
  ) {
    throw new WireError("bad_schema", `${path} is out of range`, false, {
      path,
      min: range.min,
      max: range.max,
      value,
    });
  }
  return normalizeZero(value);
}

export function readStringArray(
  object: Record<string, unknown>,
  key: string,
  path = key,
): string[] {
  const value = object[key];
  if (!Array.isArray(value)) badSchema(path, "an array of strings", value);
  const result: string[] = [];
  for (let i = 0; i < value.length; i++) {
    const item = value[i];
    if (typeof item !== "string") badSchema(`${path}[${i}]`, "a string", item);
    result.push(item);
  }
  return result;
}

export function readRecord(
  object: Record<string, unknown>,
  key: string,
  path = key,
): Record<string, unknown> {
  const value = object[key];
  if (!isPlainObject(value)) badSchema(path, "an object", value);
  return value;
}

/** Reads a value without narrowing it (params/result/payload/details). */
export function readValue(object: Record<string, unknown>, key: string, path = key): unknown {
  if (!Object.hasOwn(object, key)) badSchema(path, "present");
  return object[key];
}

export function readOptionalValue(object: Record<string, unknown>, key: string): unknown {
  return Object.hasOwn(object, key) ? object[key] : undefined;
}

export function decodeRecordBody(body: Uint8Array, name: string): Record<string, unknown> {
  const value = decodeJsonBody(body);
  if (!isPlainObject(value)) {
    throw new WireError("bad_schema", `${name} body must be a JSON object`, false, {
      expected: "object",
    });
  }
  return value;
}

/**
 * Drops the `type` discriminant from a message value. The discriminant lives
 * in the frame header; repeating it in the body would give one message two
 * sources of truth. Only the top-level key is dropped, so a nested `type`
 * inside `params`/`result`/`payload` survives.
 */
function withoutDiscriminant<T>(value: T): T | Record<string, unknown> {
  if (!isPlainObject(value) || !Object.hasOwn(value, "type")) return value;
  const out: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value)) {
    if (key === "type") continue;
    out[key] = item;
  }
  return out;
}

/** Encodes a typed message value as a JSON body, without its discriminant. */
export function encodeMessageValue<T>(value: T): Uint8Array {
  return encodeJsonBody(withoutDiscriminant(value));
}
