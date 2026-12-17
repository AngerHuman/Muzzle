/** Arguments passed to message builders and custom validators. */
export interface ValidationArguments {
  /** The value being validated. */
  value: unknown;
  /** Constraints declared by the decorator, e.g. `@Min(3)` → `[3]`. */
  constraints: unknown[];
  /** Class name of the validated object. */
  targetName: string;
  /** The object being validated. */
  object: object;
  /** Property name (a validation path inside nested DTOs). */
  property: string;
}

/** Per-decorator options. */
export interface ValidationOptions {
  /** Override the message; a function receives the validation arguments. */
  message?: string | ((args: ValidationArguments) => string);
  /** Skip this rule when the predicate returns false. */
  validateIf?: (object: Record<string, unknown>, value: unknown) => boolean;
}

/** A message: a literal, or a builder resolved with the validation arguments. */
export type MessageText = string | ((args: ValidationArguments) => string);

/** A single validation failure in the internal flat form. */
export interface ValidationIssue {
  /** Path to the field, e.g. "key", "refresh.ttlMs", "uris[0].uri". */
  path: string;
  /** Human-readable message (compatible with the server's 422 texts). */
  message: string;
  /** Machine-readable rule code ("isString", "isDefined", "min", ...). */
  code: string;
}

export type ValidationResult<T> = { ok: true; value: T } | { ok: false; issues: ValidationIssue[] };

export interface CompileOptions {
  /**
   * "strip" (default) — unknown fields are ignored;
   * "reject" — unknown fields produce an issue.
   */
  unknownKeys?: "strip" | "reject";
  /** Stop on the first issue (the server's 422 carries one message). */
  abortEarly?: boolean;
  /**
   * Partial (PATCH) mode: undefined fields are skipped before any callback,
   * so defaults do not fire and required checks do not run. Nested DTOs
   * inherit this unless `@ValidateNested({ strict: true })`.
   */
  partial?: boolean;
  /** Message used when the input itself is not a plain object. */
  rootMessage?: string;
  /** Message (or template) for unknown keys in "reject" mode. */
  unknownKeyMessage?: string | ((key: string) => string);
}

/** A compiled DTO: call it with raw input to get the parsed value or the issues. */
export type CompiledValidator<T> = (input: unknown) => ValidationResult<T>;
