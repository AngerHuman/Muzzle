import {
  type CompiledValidator,
  type CompileOptions,
  compile,
  compilePartial,
  isRecord,
} from "@muzzle/validator";
import { HttpError } from "./errors";

/** Shared validation primitives. Feature-specific rules live in the feature. */
export function invalid(message: string): never {
  throw new HttpError(422, message);
}

/**
 * Adapter between a compiled `@muzzle/validator` DTO and the REST contract:
 * the first issue's message becomes the 422 body, exactly as the hand-written
 * validators used to produce it.
 */
export function parseDto<T>(validate: CompiledValidator<T>, raw: unknown): T {
  const result = validate(raw);
  if (!result.ok) invalid(result.issues[0]?.message ?? "Invalid input.");
  return result.value;
}

/**
 * The server's compiled-validator policy: a REST 422 carries one message, so
 * feature DTOs stop at the first issue. Keeping the option here means the
 * DTOs do not repeat `{ abortEarly: true }`, while the library default stays
 * "collect all".
 *
 * The helpers return the callable validator itself, so a DTO exposes it as
 * `static readonly validate = compileDto(Dto)` and call sites read
 * `Dto.validate(raw)`.
 */
export function compileDto<T>(
  Dto: new () => T,
  options: CompileOptions = {},
): CompiledValidator<T> {
  return compile(Dto, { abortEarly: true, ...options });
}

/** PATCH variant: absent fields are skipped, nested DTOs inherit partial. */
export function compilePartialDto<T>(
  Dto: new () => T,
  options: CompileOptions = {},
): CompiledValidator<Partial<T>> {
  return compilePartial(Dto, { abortEarly: true, ...options });
}

/** Plain-object check shared by the server's hand-written validators. */
export { isRecord };
