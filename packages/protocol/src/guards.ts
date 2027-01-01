/**
 * Shared runtime type guards — the SINGLE owner of the small `is*` predicates
 * that protocol consumers (and the Hub, the exclave clients, the navigator)
 * used to re-declare locally in execd.ts, sudo.ts, host-state.ts,
 * clients/basic and the Hub's tunnel-ports.
 *
 * `isRecord` itself is re-exported from @muzzle/validator (the one
 * implementation every DTO compile already uses), so a "plain JSON object"
 * check cannot drift between the validator and its consumers. The module is
 * browser-safe (no Node imports) and exposed as the
 * `@muzzle/protocol/guards` subpath rather than through the index barrel.
 */

export { isRecord } from "@muzzle/validator";

/** True for any string. */
export function isString(value: unknown): value is string {
  return typeof value === "string";
}

/** True for a string or null. */
export function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

/** True for an array whose every item is a string. */
export function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(isString);
}

/** True for a safe integer. */
export function isSafeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value);
}

/** True for a safe integer or null. */
export function isNullableSafeInteger(value: unknown): value is number | null {
  return value === null || isSafeInteger(value);
}

/** True for a finite number. */
export function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

/** True when `value` is a string member of `values`. */
export function isOneOf<T extends string>(values: readonly T[], value: unknown): value is T {
  return typeof value === "string" && (values as readonly string[]).includes(value);
}
