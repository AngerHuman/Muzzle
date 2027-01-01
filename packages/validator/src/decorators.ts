import {
  addCallback,
  type Callback,
  type CallbackState,
  type CheckOutcome,
  type Constructor,
  type FieldSchemaHint,
  makeArgs,
  makeCheckCallback,
  planFor,
  recordSchemaHint,
  ruleEnabled,
  runPlan,
  type StepInfo,
  setTypeRef,
  textOf,
  validateChild,
} from "./compiler";
import type {
  CompileOptions,
  MessageText,
  ValidationArguments,
  ValidationOptions,
  ValidationResult,
} from "./types";

/**
 * A standard TC39 field decorator as produced by the factories below. Fields
 * are declared with `!` (or an initializer), so the decorated value is always
 * `undefined` and the decorator only records a callback.
 *
 * Decorators apply bottom-up (TC39): the decorator closest to the field runs
 * first. `@IsOptional()` / `@Default()` / `@Trim()` therefore go BELOW the
 * checks they must precede.
 */
export type MuzzleFieldDecorator = <This, Value>(
  value: undefined,
  context: ClassFieldDecoratorContext<This, Value>,
) => void;

/** Options accepted by every decorator: `ValidationOptions` or a plain message string. */
type Opts = ValidationOptions | string | undefined;

function normalize(opts: Opts): ValidationOptions {
  return typeof opts === "string" ? { message: opts } : (opts ?? {});
}

/** The step options are the public `ValidationOptions` — no second shape. */
function metaFrom(opts: Opts): ValidationOptions | undefined {
  return opts === undefined ? undefined : normalize(opts);
}

function callback(item: Callback, hint?: FieldSchemaHint): MuzzleFieldDecorator {
  return (_value, ctx) => {
    if (hint !== undefined) recordSchemaHint(ctx, hint);
    addCallback(ctx, item);
  };
}

/** Registers one generic check callback. */
function check(
  code: string,
  defaultMessage: MessageText,
  test: (value: unknown, args?: ValidationArguments) => CheckOutcome,
  opts?: Opts,
  constraints?: unknown[],
  hint?: FieldSchemaHint,
): MuzzleFieldDecorator {
  return callback(
    makeCheckCallback({ code, message: defaultMessage, test, meta: metaFrom(opts), constraints }),
    hint,
  );
}

// --- scalar checks ------------------------------------------------------------

export function IsString(opts?: Opts): MuzzleFieldDecorator {
  return check(
    "isString",
    "$property must be a string",
    (value) => typeof value === "string",
    opts,
    undefined,
    { type: "string" },
  );
}

/** Fails on `""`, `null` and `undefined` (class-validator's `isNotEmpty`). */
export function IsNotEmpty(opts?: Opts): MuzzleFieldDecorator {
  return check(
    "isNotEmpty",
    "$property should not be empty",
    (value) => value !== "" && value !== null && value !== undefined,
    opts,
  );
}

export function IsInt(opts?: Opts): MuzzleFieldDecorator {
  return check(
    "isInt",
    "$property must be an integer number",
    (value) => typeof value === "number" && Number.isSafeInteger(value),
    opts,
    undefined,
    { type: "integer" },
  );
}

export function IsBoolean(opts?: Opts): MuzzleFieldDecorator {
  return check(
    "isBoolean",
    "$property must be a boolean value",
    (value) => typeof value === "boolean",
    opts,
    undefined,
    { type: "boolean" },
  );
}

export function IsObject(opts?: Opts): MuzzleFieldDecorator {
  return check(
    "isObject",
    "$property must be an object",
    (value) => value !== null && typeof value === "object" && !Array.isArray(value),
    opts,
    undefined,
    { type: "object" },
  );
}

export function IsArray(opts?: Opts): MuzzleFieldDecorator {
  return check(
    "isArray",
    "$property must be an array",
    (value) => Array.isArray(value),
    opts,
    undefined,
    { type: "array" },
  );
}

export function IsDate(opts?: Opts): MuzzleFieldDecorator {
  return check(
    "isDate",
    "$property must be a Date instance",
    (value) => value instanceof Date && !Number.isNaN(value.getTime()),
    opts,
  );
}

export function Min(min: number, opts?: Opts): MuzzleFieldDecorator {
  return check(
    "min",
    "$property must not be less than $constraint1",
    (value) => typeof value === "number" && value >= min,
    opts,
    [min],
    { minimum: min },
  );
}

export function Max(max: number, opts?: Opts): MuzzleFieldDecorator {
  return check(
    "max",
    "$property must not be greater than $constraint1",
    (value) => typeof value === "number" && value <= max,
    opts,
    [max],
    { maximum: max },
  );
}

export function MinLength(min: number, opts?: Opts): MuzzleFieldDecorator {
  return check(
    "minLength",
    "$property must be longer than or equal to $constraint1 characters",
    (value) => typeof value === "string" && value.length >= min,
    opts,
    [min],
  );
}

export function MaxLength(max: number, opts?: Opts): MuzzleFieldDecorator {
  return check(
    "maxLength",
    "$property must be shorter than or equal to $constraint1 characters",
    (value) => typeof value === "string" && value.length <= max,
    opts,
    [max],
  );
}

/** Length cap in UTF-8 bytes, not characters (extension). */
export function MaxBytes(max: number, opts?: Opts): MuzzleFieldDecorator {
  return check(
    "maxBytes",
    "$property must be at most $constraint1 bytes",
    (value) => typeof value === "string" && Buffer.byteLength(value, "utf8") <= max,
    opts,
    [max],
  );
}

export function ArrayMaxSize(max: number, opts?: Opts): MuzzleFieldDecorator {
  return check(
    "arrayMaxSize",
    "$property must contain no more than $constraint1 elements",
    (value) => Array.isArray(value) && value.length <= max,
    opts,
    [max],
  );
}

export function ArrayMinSize(min: number, opts?: Opts): MuzzleFieldDecorator {
  return check(
    "arrayMinSize",
    "$property must contain at least $constraint1 elements",
    (value) => Array.isArray(value) && value.length >= min,
    opts,
    [min],
  );
}

export function IsIn(values: readonly unknown[], opts?: Opts): MuzzleFieldDecorator {
  return check(
    "isIn",
    `$property must be one of the following values: ${values.join(", ")}`,
    (value) => values.includes(value),
    opts,
    [values],
    { enum: values },
  );
}

// --- decorators with their own signatures --------------------------------------

export interface IsNumberOptions {
  allowNaN?: boolean;
  allowInfinity?: boolean;
  maxDecimalPlaces?: number;
}

export function isNumber(value: unknown, options: IsNumberOptions = {}): value is number {
  if (typeof value !== "number") return false;
  if (value === Infinity || value === -Infinity) return options.allowInfinity === true;
  if (Number.isNaN(value)) return options.allowNaN === true;
  if (options.maxDecimalPlaces !== undefined) {
    const decimals = value % 1 !== 0 ? (value.toString().split(".")[1]?.length ?? 0) : 0;
    if (decimals > options.maxDecimalPlaces) return false;
  }
  return Number.isFinite(value);
}

export function IsNumber(
  options: IsNumberOptions = {},
  validationOptions?: Opts,
): MuzzleFieldDecorator {
  return check(
    "isNumber",
    "$property must be a number conforming to the specified constraints",
    (value) => isNumber(value, options),
    validationOptions,
    [options],
    { type: "number" },
  );
}

/** An absolute path without a `..` segment — the shape `cwd`/`execPath` share. */
export function isAbsolutePath(value: unknown): value is string {
  return typeof value === "string" && value.startsWith("/") && !value.split("/").includes("..");
}

function enumValues(entity: object): unknown[] {
  if (Array.isArray(entity)) return entity;
  return Object.keys(entity)
    .filter((key) => Number.isNaN(Number(key)))
    .map((key) => (entity as Record<string, unknown>)[key]);
}

export function IsEnum(entity: object, opts?: Opts): MuzzleFieldDecorator {
  const values = enumValues(entity);
  return check(
    "isEnum",
    `$property must be one of the following values: ${values.join(", ")}`,
    (value) => values.includes(value),
    opts,
    [entity],
  );
}

export function Matches(pattern: RegExp, opts?: Opts): MuzzleFieldDecorator;
export function Matches(pattern: string, modifiers?: string, opts?: Opts): MuzzleFieldDecorator;
export function Matches(
  pattern: RegExp | string,
  modifiersOrOptions?: string | Opts,
  maybeOptions?: Opts,
): MuzzleFieldDecorator {
  const regex =
    typeof pattern === "string"
      ? new RegExp(pattern, typeof modifiersOrOptions === "string" ? modifiersOrOptions : undefined)
      : pattern;
  const opts: Opts =
    typeof pattern === "string"
      ? typeof modifiersOrOptions === "object"
        ? modifiersOrOptions
        : maybeOptions
      : (modifiersOrOptions as Opts);
  return check(
    "matches",
    "$property must match $constraint1 regular expression",
    (value) => {
      if (typeof value !== "string") return false;
      regex.lastIndex = 0;
      return regex.test(value);
    },
    opts,
    [regex],
  );
}

// --- optionality and conditionals ---------------------------------------------

/**
 * `undefined` ends the field: no further callbacks and no output key. This is
 * an ordered decorator — place it BELOW the checks it guards.
 *
 * Unlike class-validator, `null` is not skipped by default: `null` reaches the
 * checks and fails unless `@IsNullable()` (placed below it) accepts it.
 */
export function IsOptional(): MuzzleFieldDecorator {
  return callback(
    (value, state) => {
      if (value === undefined) {
        state.omit = true;
        state.stop = true;
      }
      return value;
    },
    { optional: true },
  );
}

/** `null` ends the field with the value kept (place it BELOW the checks). Extension. */
export function IsNullable(): MuzzleFieldDecorator {
  return callback(
    (value, state) => {
      if (value === null) state.stop = true;
      return value;
    },
    // CR22-04: record the schema hint so the emitter advertises a nullable
    // type union instead of silently lying to MCP clients about null.
    { nullable: true },
  );
}

/** Fails on `undefined` and `null` (class-validator's `IsDefined`). */
export function IsDefined(opts?: Opts): MuzzleFieldDecorator {
  const message = normalize(opts).message ?? "$property should not be null or undefined";
  return callback((value, state) => {
    if (value === undefined || value === null) {
      state.errors({
        path: state.path,
        code: "isDefined",
        message: textOf(message, makeArgs(state, value, state.path, [])),
      });
      state.stop = true;
    }
    return value;
  });
}

/** When the predicate returns false, every later callback of the field is skipped. */
export function ValidateIf(
  condition: (object: Record<string, unknown>, value: unknown) => boolean,
): MuzzleFieldDecorator {
  return callback((value, state) => {
    if (!condition(state.object, value)) state.stop = true;
    return value;
  });
}

/** Marks the field as known without validating it (class-validator's `@Allow`). */
export function Allow(): MuzzleFieldDecorator {
  return callback((value) => value);
}

/**
 * The key is dropped from the output — never an error — when the predicate
 * matches the value at this point in the chain. Place it BELOW transforms for
 * the raw value, ABOVE them for the transformed one.
 */
export function OmitWhen(predicate: (value: never) => boolean): MuzzleFieldDecorator {
  return callback((value, state) => {
    if (predicate(value as never)) {
      state.omit = true;
      state.stop = true;
    }
    return value;
  });
}

/** `undefined`, `null` or `""` mean "not set": no error, and no key in the output. */
export function IsBlankAsAbsent(): MuzzleFieldDecorator {
  return callback((value, state) => {
    if (value === undefined || value === null || value === "") {
      state.omit = true;
      state.stop = true;
    }
    return value;
  });
}

// --- transforms (class-transformer territory) ---------------------------------

/** Substitutes a value (or calls a factory, for mutable defaults) when the field is `undefined`. */
export function Default(valueOrFactory: unknown): MuzzleFieldDecorator {
  const isFactory = typeof valueOrFactory === "function";
  return callback((value) =>
    value === undefined
      ? isFactory
        ? (valueOrFactory as () => unknown)()
        : valueOrFactory
      : value,
  );
}

/** `v.trim()` before the checks (non-strings pass through). */
export function Trim(): MuzzleFieldDecorator {
  return callback((value) => (typeof value === "string" ? value.trim() : value));
}

/** Explicit `Number(v)` coercion, only where the caller opts in. */
export function CoerceNumber(): MuzzleFieldDecorator {
  return callback((value) => Number(value));
}

/** Arbitrary transformation applied where it stands in the chain. */
export function Transform(fn: (value: never) => unknown): MuzzleFieldDecorator {
  return callback((value) => (fn as (value: unknown) => unknown)(value));
}

// --- collections and nested objects -------------------------------------------

type ChildRunner = (input: unknown) => ValidationResult<unknown>;

/**
 * One child-plan runner per field callback, cached by the parent compile
 * options object. The child class is fixed for the field; the compile options
 * (unknownKeys/abortEarly) follow the parent.
 */
function childRunnerCache(
  getDto: (state: CallbackState) => Constructor,
  optionsFor: (state: CallbackState) => CompileOptions,
): (state: CallbackState) => ChildRunner {
  const runners = new WeakMap<CompileOptions, ChildRunner>();
  return (state) => {
    let runner = runners.get(state.options);
    if (!runner) {
      const plan = planFor(getDto(state));
      const childOptions = optionsFor(state);
      runner = (input) => runPlan(plan, input, childOptions);
      runners.set(state.options, runner);
    }
    return runner;
  };
}

export interface ValidateNestedOptions extends ValidationOptions {
  /** Validate every item when the value is an array of child DTOs. */
  each?: boolean;
  /** Keep the child strict even when the parent is compiled partial. */
  strict?: boolean;
  /** Unknown-key policy for the child DTO (default "strip"). */
  unknownKeys?: "strip" | "reject";
  unknownKeyMessage?: string | ((key: string) => string);
}

/** The child DTO for `@ValidateNested()`, class-transformer style. */
export function Type(getDto: () => Constructor): MuzzleFieldDecorator {
  return (_value, ctx) => setTypeRef(ctx, getDto);
}

/** Validates a nested DTO; pairs with `@Type(() => Child)` on the same field. */
export function ValidateNested(opts?: ValidateNestedOptions | string): MuzzleFieldDecorator {
  const options = typeof opts === "string" ? { message: opts } : (opts ?? {});
  const info: StepInfo = {
    message:
      typeof options.message === "string"
        ? options.message
        : "$property must be either object or array",
    code: "nested",
  };
  const meta = metaFrom(opts);
  const runnerFor = childRunnerCache(
    (state) => {
      if (!state.typeRef) {
        throw new Error("@ValidateNested() needs a child type: add @Type(() => Child).");
      }
      return state.typeRef();
    },
    (state) => ({
      unknownKeys: options.unknownKeys ?? state.options.unknownKeys ?? "strip",
      unknownKeyMessage: options.unknownKeyMessage,
      abortEarly: state.options.abortEarly,
      partial: state.options.partial === true && options.strict !== true,
    }),
  );
  const callback: Callback = (value, state) => {
    if (state.stop) return value;
    const typeRef = state.typeRef;
    if (!typeRef) {
      throw new Error("@ValidateNested() needs a child type: add @Type(() => Child).");
    }
    if (meta && !ruleEnabled(meta, state.object, value)) return value;
    const runner = runnerFor(state);
    if (options.each === true && Array.isArray(value)) {
      return value.map((item, index) =>
        validateChild(runner, item, `${state.path}[${index}]`, state.errors, state, info, meta),
      );
    }
    return validateChild(runner, value, state.path, state.errors, state, info, meta);
  };
  callback.needsTypeRef = true;
  return (_value, ctx) => addCallback(ctx, callback);
}

export interface ArrayOfOptions extends ValidationOptions {
  maxSize?: number;
  maxSizeMessage?: MessageText;
  nonObjectMessage?: MessageText;
  itemTrim?: boolean;
  itemNonEmpty?: boolean;
  itemMinLength?: number;
  itemMaxLength?: number;
  itemMessage?: MessageText;
  itemMaxLengthMessage?: MessageText;
  /** Reject string items containing a NUL byte (after the type/length checks). */
  itemNoNul?: boolean;
  itemNoNulMessage?: MessageText;
  /** Unknown-key policy for DTO items (default: inherit the parent's). */
  unknownKeys?: "strip" | "reject";
  unknownKeyMessage?: string | ((key: string) => string);
}

export type ArrayItemType = "string" | "number" | "boolean" | (() => Constructor);

const PRIMITIVE_CHECK = {
  string: (value: unknown) => typeof value === "string",
  number: (value: unknown) => typeof value === "number" && Number.isFinite(value),
  boolean: (value: unknown) => typeof value === "boolean",
} as const;

/** Array of primitives ("string" | "number" | "boolean") or of nested DTOs (`() => UriDto`). */
export function IsArrayOf(
  item: ArrayItemType,
  opts?: ArrayOfOptions | string,
): MuzzleFieldDecorator {
  const options = typeof opts === "string" ? { message: opts } : (opts ?? {});
  const message: MessageText = options.message ?? "$property must be an array";
  const meta = metaFrom(opts);
  const itemMessage: MessageText = options.itemMessage ?? message;
  const runnerFor = childRunnerCache(
    () => (item as () => Constructor)(),
    (state) => ({
      unknownKeys: options.unknownKeys ?? state.options.unknownKeys ?? "strip",
      unknownKeyMessage: options.unknownKeyMessage,
      abortEarly: state.options.abortEarly,
    }),
  );
  const hint: FieldSchemaHint = {
    type: "array",
    items: typeof item === "string" ? { type: item } : { nested: item as () => Constructor },
  };
  return callback((value, state) => {
    if (state.stop) return value;
    if (meta && !ruleEnabled(meta, state.object, value)) return value;
    if (!Array.isArray(value)) {
      state.errors({
        path: state.path,
        code: "arrayOf",
        message: textOf(message, makeArgs(state, value, state.path, [])),
      });
      return value;
    }
    if (options.maxSize !== undefined && value.length > options.maxSize) {
      state.errors({
        path: state.path,
        code: "maxSize",
        message: textOf(
          options.maxSizeMessage ?? message,
          makeArgs(state, value, state.path, [options.maxSize]),
        ),
      });
      return value;
    }
    const out: unknown[] = [];
    for (let index = 0; index < value.length; index++) {
      const current = value[index];
      const itemPath = `${state.path}[${index}]`;
      if (typeof item !== "string") {
        out.push(
          validateChild(
            runnerFor(state),
            current,
            itemPath,
            state.errors,
            state,
            { message: options.nonObjectMessage ?? message, code: "type" },
            undefined,
          ),
        );
        continue;
      }
      let itemValue = current;
      if (options.itemTrim === true && typeof itemValue === "string") itemValue = itemValue.trim();
      // One issue per item, in precedence order: type -> nonEmpty -> minLength
      // -> maxLength -> NUL. Item messages render with `property` set to the
      // item path, so `$property` becomes e.g. `args[1]`.
      if (!PRIMITIVE_CHECK[item](itemValue)) {
        state.errors({
          path: itemPath,
          code: "type",
          message: textOf(itemMessage, makeArgs(state, current, itemPath, [])),
        });
      } else if (options.itemNonEmpty === true && itemValue === "") {
        state.errors({
          path: itemPath,
          code: "nonEmpty",
          message: textOf(itemMessage, makeArgs(state, itemValue, itemPath, [])),
        });
      } else if (
        typeof itemValue === "string" &&
        options.itemMinLength !== undefined &&
        itemValue.length < options.itemMinLength
      ) {
        state.errors({
          path: itemPath,
          code: "minLength",
          message: textOf(
            itemMessage,
            makeArgs(state, itemValue, itemPath, [options.itemMinLength]),
          ),
        });
      } else if (
        typeof itemValue === "string" &&
        options.itemMaxLength !== undefined &&
        itemValue.length > options.itemMaxLength
      ) {
        state.errors({
          path: itemPath,
          code: "maxLength",
          message: textOf(
            options.itemMaxLengthMessage ?? itemMessage,
            makeArgs(state, itemValue, itemPath, [options.itemMaxLength]),
          ),
        });
      } else if (
        options.itemNoNul === true &&
        typeof itemValue === "string" &&
        itemValue.includes("\0")
      ) {
        state.errors({
          path: itemPath,
          code: "noNul",
          message: textOf(
            options.itemNoNulMessage ?? "$property must not contain NUL",
            makeArgs(state, itemValue, itemPath, []),
          ),
        });
      } else {
        out.push(itemValue);
      }
    }
    return out;
  }, hint);
}

// --- custom rules -------------------------------------------------------------

export interface ValidateByOptions {
  /** Rule name — becomes the `constraints` key in the ValidationError. */
  name: string;
  /** Sync validator; `validator.validate(value, args)`. */
  validator:
    | ((value: unknown, args: ValidationArguments) => boolean)
    | {
        validate(value: unknown, args?: ValidationArguments): boolean;
        defaultMessage?(args?: ValidationArguments): string;
      };
  constraints?: unknown[];
  defaultMessage?: MessageText;
}

const emptyArgs: ValidationArguments = {
  value: undefined,
  constraints: [],
  targetName: "",
  object: {},
  property: "",
};

/** class-validator's `ValidateBy`: a named custom check. */
export function ValidateBy(
  options: ValidateByOptions,
  validationOptions?: Opts,
): MuzzleFieldDecorator {
  const { name, validator } = options;
  const test =
    typeof validator === "function"
      ? (value: unknown, args?: ValidationArguments) => validator(value, args ?? emptyArgs)
      : (value: unknown, args?: ValidationArguments) =>
          validator.validate(value, args ?? emptyArgs);
  const fallback: MessageText =
    options.defaultMessage ??
    (typeof validator === "object" && validator.defaultMessage
      ? validator.defaultMessage
      : "$property is invalid");
  return check(name, fallback, test, validationOptions, options.constraints);
}

/** `(value) => boolean | string`; a returned string is the failure message (extension). */
export function Custom(
  predicate: (value: never) => boolean | string,
  opts?: Opts,
): MuzzleFieldDecorator {
  return check(
    "custom",
    "$property is invalid",
    predicate as (value: unknown) => boolean | string,
    opts,
  );
}
