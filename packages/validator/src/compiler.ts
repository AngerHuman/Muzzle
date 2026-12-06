import {
  type CompiledValidator,
  type CompileOptions,
  type MessageText,
  type ValidationArguments,
  type ValidationIssue,
  type ValidationOptions,
  type ValidationResult,
} from "./types";

// --- metadata -----------------------------------------------------------------

/** Key under which the per-field callback store lives on the TC39 metadata object. */
export const STORE: unique symbol = Symbol("muzzle.validator.store");

/** `true` = pass; `false` = fail with the rule's message; `string` = fail with that message. */
export type CheckOutcome = boolean | string;

export type Constructor = new () => unknown;

export type Push = (issue: ValidationIssue) => void;

/** The context carried through one validation pass. */
export interface StepContext {
  object: Record<PropertyKey, unknown>;
  targetName: string;
}

/** The state shared by every callback of one validation run (reused per field). */
export interface CallbackState extends StepContext {
  path: string;
  options: CompileOptions;
  errors: Push;
  /** No more callbacks and no output key (`@IsOptional`, `@OmitWhen`). */
  omit: boolean;
  /** No more callbacks, but the value is written (`@IsNullable`). */
  stop: boolean;
  /** The class from `@Type(() => Child)` on this field. */
  typeRef?: () => Constructor;
}

/** A field callback: receives the current value, returns the (possibly transformed) value. */
export type Callback = ((value: unknown, state: CallbackState) => unknown) & {
  needsTypeRef?: boolean;
};

interface FieldEntry {
  callbacks: Callback[];
  typeRef?: () => Constructor;
}

type Store = Map<PropertyKey, FieldEntry>;

type MetadataObject = Record<PropertyKey, unknown>;

function metadataSymbolFor(cls: object): symbol | undefined {
  const wellKnown = (Symbol as unknown as { metadata?: symbol }).metadata;
  if (wellKnown) return wellKnown;
  return Object.getOwnPropertySymbols(cls).find(
    (symbol) => symbol.description === "Symbol.metadata",
  );
}

function ownMetadata(cls: object): MetadataObject | undefined {
  const symbol = metadataSymbolFor(cls);
  if (!symbol) return undefined;
  return (cls as MetadataObject)[symbol] as MetadataObject | undefined;
}

/** Copy-on-write update of the current field's entry (metadata may be inherited). */
function updateField(
  ctx: ClassFieldDecoratorContext,
  update: (entry: FieldEntry | undefined) => FieldEntry,
): void {
  const meta = ctx.metadata as MetadataObject;
  const inherited = (meta[STORE] as Store | undefined) ?? new Map();
  const next = new Map(inherited);
  next.set(ctx.name, update(next.get(ctx.name)));
  meta[STORE] = next;
}

/** Adds one callback to the field's list, copy-on-write. */
export function addCallback(ctx: ClassFieldDecoratorContext, callback: Callback): void {
  updateField(ctx, (entry) => ({
    callbacks: [...(entry?.callbacks ?? []), callback],
    typeRef: entry?.typeRef,
  }));
}

/** Records `@Type(() => Child)` for the field (paired with `@ValidateNested()`). */
export function setTypeRef(ctx: ClassFieldDecoratorContext, getDto: () => Constructor): void {
  updateField(ctx, (entry) => ({ callbacks: entry?.callbacks ?? [], typeRef: getDto }));
}

export interface FieldCallbacks {
  key: PropertyKey;
  callbacks: Callback[];
  typeRef?: () => Constructor;
}

/**
 * All fields of a DTO class, base-class fields first. The derived metadata
 * copy already contains the base callbacks (same objects), so the prototype
 * walk is identity-based: a callback seen twice is never run twice.
 */
export function collectFields(cls: object): FieldCallbacks[] {
  const chain: object[] = [];
  for (let current: object | null = cls; current !== null && current !== Function.prototype; ) {
    chain.unshift(current);
    current = Object.getPrototypeOf(current);
  }
  const merged = new Map<PropertyKey, FieldCallbacks>();
  for (const entry of chain) {
    const store = ownMetadata(entry)?.[STORE] as Store | undefined;
    if (!store) continue;
    for (const [key, field] of store) {
      const existing = merged.get(key);
      if (!existing) {
        merged.set(key, { key, callbacks: field.callbacks, typeRef: field.typeRef });
        continue;
      }
      const missing = field.callbacks.filter((callback) => !existing.callbacks.includes(callback));
      const typeRef = existing.typeRef ?? field.typeRef;
      if (missing.length > 0 || typeRef !== existing.typeRef) {
        merged.set(key, {
          key,
          callbacks: [...existing.callbacks, ...missing],
          typeRef,
        });
      }
    }
  }
  return [...merged.values()];
}

/** Plain-object check shared by the engine, `@IsObject` and the server. */
export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// --- message helpers ----------------------------------------------------------

function replaceTokens(message: string, args: ValidationArguments): string {
  return message
    .replace(/\$value/g, String(args.value))
    .replace(/\$property/g, args.property)
    .replace(/\$targetName/g, args.targetName)
    .replace(/\$constraint(\d+)/g, (_, index: string) =>
      String(args.constraints[Number(index) - 1] ?? ""),
    );
}

/** Renders a literal or a builder message with the validation arguments. */
export function textOf(message: MessageText, args: ValidationArguments): string {
  return typeof message === "function" ? message(args) : replaceTokens(message, args);
}

export function makeArgs(
  ctx: StepContext,
  value: unknown,
  path: string,
  constraints: unknown[],
): ValidationArguments {
  return {
    value,
    constraints,
    targetName: ctx.targetName,
    object: ctx.object,
    property: path,
  };
}

/** Per-rule `validateIf` guard. */
export function ruleEnabled(
  meta: ValidationOptions | undefined,
  object: Record<PropertyKey, unknown>,
  value: unknown,
): boolean {
  return meta?.validateIf === undefined || meta.validateIf(object, value);
}

export interface StepInfo {
  message: MessageText;
  code: string;
  constraints?: unknown[];
}

/** Renders a step message: explicit override, then the default, respecting `each`. */
export function messageFor(
  info: StepInfo,
  meta: ValidationOptions | undefined,
  ctx: StepContext,
  value: unknown,
  path: string,
): string {
  const args = makeArgs(ctx, value, path, info.constraints ?? []);
  return meta?.message !== undefined ? textOf(meta.message, args) : textOf(info.message, args);
}

// --- callbacks ----------------------------------------------------------------

export interface CheckSpec {
  code: string;
  message: MessageText;
  test: (value: unknown, args?: ValidationArguments) => CheckOutcome;
  meta?: ValidationOptions;
  constraints?: unknown[];
}

/** The generic check callback every scalar decorator compiles to. */
export function makeCheckCallback(spec: CheckSpec): Callback {
  const constraints = spec.constraints ?? [];
  const meta = spec.meta;
  // Single-parameter tests never read `args`; only build the args object for
  // tests that declare it (or use rest params) — and on failure, for messages.
  const useArgs = spec.test.length !== 1;
  const info: StepInfo = { message: meta?.message ?? spec.message, code: spec.code, constraints };
  return (value, state) => {
    if (state.stop) return value;
    if (!ruleEnabled(meta, state.object, value)) return value;
    const outcome = useArgs
      ? spec.test(value, makeArgs(state, value, state.path, constraints))
      : spec.test(value);
    if (outcome !== true) {
      state.errors({
        path: state.path,
        code: spec.code,
        message:
          typeof outcome === "string"
            ? replaceTokens(outcome, makeArgs(state, value, state.path, constraints))
            : messageFor(info, meta, state, value, state.path),
      });
    }
    return value;
  };
}

/**
 * Validates a nested value: one object, or every item when `each` is set.
 * Issues are re-pathed under the parent field.
 */
export function validateChild(
  run: (input: unknown) => ValidationResult<unknown>,
  value: unknown,
  path: string,
  push: Push,
  ctx: StepContext,
  info: StepInfo,
  meta: ValidationOptions | undefined,
): unknown {
  if (!isRecord(value)) {
    push({ path, code: info.code, message: messageFor(info, meta, ctx, value, path) });
    return value;
  }
  const result = run(value);
  if (!result.ok) {
    for (const issue of result.issues) push({ ...issue, path: joinPath(path, issue.path) });
    return value;
  }
  return result.value;
}

function joinPath(prefix: string, sub: string): string {
  if (sub === "") return prefix;
  return prefix === "" ? sub : `${prefix}.${sub}`;
}

// --- plan + executor ----------------------------------------------------------

interface PlanField {
  key: PropertyKey;
  path: string;
  callbacks: Callback[];
  typeRef?: () => Constructor;
}

export interface CompiledPlan {
  fields: PlanField[];
  knownKeys: Set<PropertyKey>;
}

const plans = new WeakMap<object, CompiledPlan>();

export function planFor(DtoClass: object): CompiledPlan {
  let plan = plans.get(DtoClass);
  if (plan) return plan;
  const fields = collectFields(DtoClass).map((field) => {
    if (field.callbacks.some((callback) => callback.needsTypeRef === true) && !field.typeRef) {
      throw new Error(
        `@ValidateNested() on "${String(field.key)}" needs a child type: add @Type(() => Child).`,
      );
    }
    return {
      key: field.key,
      path: typeof field.key === "string" ? field.key : String(field.key),
      callbacks: field.callbacks,
      typeRef: field.typeRef,
    };
  });
  plan = { fields, knownKeys: new Set(fields.map((field) => field.key)) };
  plans.set(DtoClass, plan);
  return plan;
}

export function runPlan<T>(
  plan: CompiledPlan,
  input: unknown,
  options: CompileOptions,
): ValidationResult<T> {
  const abortEarly = options.abortEarly ?? false;
  const rootMessage = options.rootMessage ?? "Expected an object.";
  const issues: ValidationIssue[] = [];
  let aborted = false;
  const push: Push = (issue) => {
    issues.push(issue);
    if (abortEarly) aborted = true;
  };
  if (!isRecord(input)) {
    push({ path: "", code: "type", message: rootMessage });
    return { ok: false, issues };
  }
  const out: Record<PropertyKey, unknown> = {};
  const state: CallbackState = {
    object: input,
    targetName: input.constructor?.name ?? "",
    path: "",
    options,
    errors: push,
    omit: false,
    stop: false,
  };
  for (const field of plan.fields) {
    if (aborted) break;
    let value = Object.hasOwn(input, field.key)
      ? (input as Record<PropertyKey, unknown>)[field.key]
      : undefined;
    if (value === undefined && options.partial === true) continue;
    state.path = field.path;
    state.omit = false;
    state.stop = false;
    state.typeRef = field.typeRef;
    for (const callback of field.callbacks) {
      if (aborted) break;
      value = callback(value, state);
      if (state.stop) break;
    }
    if (aborted) break;
    if (!state.omit && value !== undefined) out[field.key] = value;
  }
  if (!aborted && options.unknownKeys === "reject") {
    for (const key of Object.keys(input)) {
      if (plan.knownKeys.has(key)) continue;
      const template = options.unknownKeyMessage;
      const message =
        typeof template === "function" ? template(key) : (template ?? `Unknown key "${key}".`);
      push({ path: key, code: "unknownKey", message });
    }
  }
  return issues.length === 0 ? { ok: true, value: out as T } : { ok: false, issues };
}

/**
 * Compiles in partial (PATCH) mode; the result is typed `Partial<T>` because
 * absent fields are omitted from the parsed value.
 */
export function compilePartial<T>(
  DtoClass: new () => T,
  options: CompileOptions = {},
): CompiledValidator<Partial<T>> {
  return compile(DtoClass, { ...options, partial: true }) as CompiledValidator<Partial<T>>;
}

/**
 * Compiles a DTO class once into a static plan (one per class). Options are
 * applied per call, so different option sets never recompile the class.
 */
export function compile<T>(
  DtoClass: new () => T,
  options: CompileOptions = {},
): CompiledValidator<T> {
  const plan = planFor(DtoClass);
  return {
    validate(input) {
      return runPlan<T>(plan, input, options);
    },
  };
}
