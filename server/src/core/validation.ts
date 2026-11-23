import { HttpError } from "./errors";

/** Shared validation primitives. Feature-specific rules live in the feature. */
export function invalid(message: string): never {
  throw new HttpError(422, message);
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}
