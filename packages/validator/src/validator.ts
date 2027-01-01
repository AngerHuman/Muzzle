import { planFor, runPlan } from "./compiler";
import { emitJsonSchema, freezeSchema } from "./schema";
import type { CompileOptions, ValidationIssue, ValidationResult } from "./types";

/**
 * Strict validate options for policy-bearing DTOs: unknown keys are rejected,
 * not silently stripped. A typo like `fiel` instead of `field` must fail
 * loudly rather than silently changing security policy (SSOT P0 F02).
 */
export const STRICT_VALIDATE_OPTIONS: CompileOptions = {
  abortEarly: true,
  unknownKeys: "reject",
};

/**
 * Static-inheritance base class for DTOs. A DTO `extends Validator` and
 * inherits fully-typed `Foo.validate(input)` / `Foo.validatePartial(input)`
 * statics — no `static readonly validate = compileDto(Foo)` boilerplate.
 *
 * The plan is cached per concrete subclass constructor (same cache `compile`
 * uses). The default `validateOptions` is `{ abortEarly: true }`, matching
 * every DTO that was previously compiled with `compileDto`/`compile` and
 * `abortEarly: true`. Subclasses that need different options override the
 * static field:
 *
 * ```ts
 * class FooDto extends Validator {
 *   static override readonly validateOptions: CompileOptions = {
 *     abortEarly: true,
 *     rootMessage: "custom root message",
 *   };
 * }
 * ```
 *
 * **Caveat:** the statics use `this`, so never pass an unbound
 * `Foo.validate` method reference to another function — pass the class
 * (`ValidatorClass<T>`) and call `Dto.validate(input)` inside the helper.
 */
// biome-ignore lint/complexity/noStaticOnlyClass: static-inheritance base class is the intended design
export abstract class Validator {
  static readonly validateOptions: CompileOptions = { abortEarly: true };

  static validate<T>(this: (new () => T) & typeof Validator, input: unknown): ValidationResult<T> {
    // biome-ignore lint/complexity/noThisInStatic: `this` is the concrete DTO subclass — required for per-subclass plan caching and validateOptions
    return runPlan(planFor(this), input, this.validateOptions);
  }

  static validatePartial<T>(
    this: (new () => T) & typeof Validator,
    input: unknown,
  ): ValidationResult<Partial<T>> {
    // biome-ignore lint/complexity/noThisInStatic: `this` is the concrete DTO subclass — required for per-subclass plan caching and validateOptions
    return runPlan(planFor(this), input, { ...this.validateOptions, partial: true });
  }

  /**
   * validate + throw in one call: returns the parsed value when the input is
   * valid, otherwise throws `toError(issues)` — the caller's feature-specific
   * error mapping (e.g. an op's "malformed result" wording driven by the
   * first issue's path). Same `this` caveat as `validate()`: call it as
   * `Dto.validateOrThrow(...)` on the DTO class, never through an unbound
   * static reference.
   */
  static validateOrThrow<T>(
    this: (new () => T) & typeof Validator,
    input: unknown,
    toError: (issues: readonly ValidationIssue[]) => Error,
  ): T {
    // biome-ignore lint/complexity/noThisInStatic: `this` is the concrete DTO subclass — required for per-subclass plan caching and validateOptions
    const parsed = this.validate<T>(input);
    if (parsed.ok) return parsed.value;
    throw toError(parsed.issues);
  }

  /**
   * The JSON Schema of this DTO, DERIVED from the same decorators that
   * validate its input (CR16-12) — one source of truth for the advertised
   * shape and the validation boundary. Property order is deterministic
   * (base-class fields first, the collectFields order); `required` comes
   * from the non-optional fields; `additionalProperties` is false exactly
   * when validateOptions reject unknown keys (lenient policies are
   * documented via `@JsonSchema` metadata). `@JsonSchema` metadata supplies
   * descriptions and schema-only keywords and is ignored by validate().
   *
   * The result is cached and deep-frozen per concrete DTO subclass (stable
   * identity across calls). Same `this` caveat as validate(): call it as
   * `Dto.toJsonSchema()` on the DTO class, never through an unbound static
   * reference.
   */
  static toJsonSchema(
    this: (new () => unknown) & typeof Validator,
  ): Readonly<Record<string, unknown>> {
    // biome-ignore lint/complexity/noThisInStatic: `this` is the concrete DTO subclass — required for per-subclass caching and validateOptions
    let schema = schemaCache.get(this);
    if (schema === undefined) {
      // biome-ignore lint/complexity/noThisInStatic: `this` is the concrete DTO subclass — required for per-subclass caching and validateOptions
      schema = freezeSchema(emitJsonSchema(this));
      // biome-ignore lint/complexity/noThisInStatic: `this` is the concrete DTO subclass — required for per-subclass caching and validateOptions
      schemaCache.set(this, schema);
    }
    return schema;
  }
}

/** Per-concrete-subclass cache of the emitted (frozen) JSON Schema. */
const schemaCache = new WeakMap<object, Readonly<Record<string, unknown>>>();

/** A DTO class that extends `Validator`: pass the class, not an unbound method. */
export type ValidatorClass<T> = (new () => T) & typeof Validator;
