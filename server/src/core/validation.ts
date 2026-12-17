import { isRecord, type ValidatorClass } from "@muzzle/validator";
import { HttpError } from "./errors";

/** Shared validation primitives. Feature-specific rules live in the feature. */
export function invalid(message: string): never {
  throw new HttpError(422, message);
}

/**
 * Adapter between a `@muzzle/validator` DTO class and the REST contract:
 * the first issue's message becomes the 422 body, exactly as the hand-written
 * validators used to produce it. Takes the DTO class (not an unbound
 * `.validate` method reference — the static uses `this`).
 */
export function parseDto<T>(Dto: ValidatorClass<T>, raw: unknown): T {
  const result = Dto.validate<T>(raw);
  if (!result.ok) invalid(result.issues[0]?.message ?? "Invalid input.");
  return result.value;
}

/** PATCH variant: absent fields are skipped, nested DTOs inherit partial. */
export function parseDtoPartial<T>(Dto: ValidatorClass<T>, raw: unknown): Partial<T> {
  const result = Dto.validatePartial<T>(raw);
  if (!result.ok) invalid(result.issues[0]?.message ?? "Invalid input.");
  return result.value;
}

/** Plain-object check shared by the server's hand-written validators. */
export { isRecord };
