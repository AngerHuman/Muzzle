/**
 * JSON-Schema emission for DTOs (CR16-12): the advertised MCP inputSchema is
 * DERIVED from the same DTO that validates the input, ending the dual source
 * of truth between hand-written schema registries and the validation
 * boundary.
 *
 * Two metadata channels feed the emitter:
 * - Schema hints recorded by the validation decorators themselves
 *   (@IsString → type "string", @IsIn → enum, @Min/@Max → minimum/maximum,
 *   @IsOptional → not required, @IsArrayOf → items, @Type → nested object) —
 *   stored per field by the compiler (see recordSchemaHint).
 * - `@JsonSchema(...)` metadata for what validation decorators cannot
 *   express: descriptions and other schema-only keywords, per-tool wording
 *   overrides for inherited fields (class-decorator `fields` map), and
 *   intentional advertised-vs-DTO leniency overrides. It is IGNORED by
 *   validate()/validatePartial() — metadata only.
 *
 * The emitter walks fields base-class first (the same order collectFields
 * validates in), so property order is deterministic; the result is cached
 * and deep-frozen per concrete DTO subclass (stable identity).
 */
import {
  type Constructor,
  collectFields,
  type FieldSchemaHint,
  ownStore,
  updateStore,
} from "./compiler";
import type { MuzzleFieldDecorator } from "./decorators";
import type { CompileOptions } from "./types";

/** Key under which the `@JsonSchema` metadata store lives on the metadata object. */
export const SCHEMA_STORE: unique symbol = Symbol("muzzle.validator.jsonSchema");

/** Metadata keys the emitter consumes itself rather than emitting as keywords. */
const EMITTER_CONSUMED_KEYS = new Set(["fields", "optional", "note"]);

/**
 * Schema-only metadata for one DTO class or field. Any JSON-Schema keyword
 * (description, title, examples, deprecated, type, enum, minimum, maximum,
 * items, additionalProperties, ...) merges over the derived fragment.
 *
 * Class-decorator-only keys:
 * - `fields`: per-field keyword overrides for INHERITED fields (a subclass
 *   cannot redeclare an inherited field, so per-tool wording differences —
 *   e.g. navigate vs reload includeSnapshot descriptions — are declared
 *   here; derived classes win per field key).
 * - `note`: documentation only, never emitted (policies the flat schema
 *   cannot express).
 *
 * Field-decorator-only key:
 * - `optional`: marks the field as not-required in the emitted schema when
 *   the DTO expresses optionality without `@IsOptional()` (e.g. a
 *   `@ValidateIf`-guarded field).
 */
export interface JsonSchemaMetadata {
  description?: string;
  title?: string;
  examples?: readonly unknown[];
  deprecated?: boolean;
  fields?: Record<string, JsonSchemaMetadata>;
  optional?: boolean;
  note?: string;
  [keyword: string]: unknown;
}

interface SchemaStore {
  classKeywords: Record<string, unknown>;
  fields: Map<PropertyKey, Record<string, unknown>>;
}

function emptyStore(): SchemaStore {
  return { classKeywords: {}, fields: new Map() };
}

function asStore(value: unknown): SchemaStore {
  return (value as SchemaStore | undefined) ?? emptyStore();
}

/**
 * Metadata-only JSON-Schema decorator (CR16-12). Usable on a field
 * (`@JsonSchema({ description: ... })`) or on the class
 * (`@JsonSchema({ fields: { inheritedField: { description: ... } } })`).
 * Merges across inheritance (derived classes win per key) and is ignored by
 * validate()/validatePartial().
 */
export function JsonSchema(metadata: JsonSchemaMetadata): MuzzleFieldDecorator & ClassDecorator {
  return ((value: unknown, ctx: ClassFieldDecoratorContext | ClassDecoratorContext) => {
    if (ctx.kind === "field") {
      const fieldCtx = ctx as ClassFieldDecoratorContext;
      updateStore(fieldCtx, SCHEMA_STORE, (current) => {
        const store = asStore(current);
        const fields = new Map(store.fields);
        fields.set(fieldCtx.name, { ...fields.get(fieldCtx.name), ...metadata });
        return { classKeywords: store.classKeywords, fields };
      });
      return value;
    }
    const { fields: fieldOverrides, ...classKeywords } = metadata;
    updateStore(ctx, SCHEMA_STORE, (current) => {
      const store = asStore(current);
      const fields = new Map(store.fields);
      for (const [key, override] of Object.entries(fieldOverrides ?? {})) {
        fields.set(key, { ...fields.get(key), ...override });
      }
      return {
        classKeywords: { ...store.classKeywords, ...classKeywords },
        fields,
      };
    });
    return value;
  }) as MuzzleFieldDecorator & ClassDecorator;
}

/** The merged `@JsonSchema` metadata of one DTO class, base classes first. */
export function collectSchemaMetadata(cls: object): SchemaStore {
  const chain: object[] = [];
  for (let current: object | null = cls; current !== null && current !== Function.prototype; ) {
    chain.unshift(current);
    current = Object.getPrototypeOf(current);
  }
  const merged = emptyStore();
  for (const entry of chain) {
    const store = asStore(ownStore(entry, SCHEMA_STORE));
    Object.assign(merged.classKeywords, store.classKeywords);
    for (const [key, fieldMeta] of store.fields) {
      merged.fields.set(key, { ...merged.fields.get(key), ...fieldMeta });
    }
  }
  return merged;
}

function validateOptionsOf(DtoClass: object): CompileOptions {
  const options = (DtoClass as { validateOptions?: CompileOptions }).validateOptions;
  return options ?? { abortEarly: true };
}

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null) {
    for (const key of Object.keys(value)) {
      deepFreeze((value as Record<string, unknown>)[key]);
    }
    Object.freeze(value);
  }
  return value;
}

/**
 * Emits the JSON Schema for one DTO class (CR16-12). Derived from the
 * validation decorators' schema hints plus `@JsonSchema` metadata (which
 * wins per keyword); `additionalProperties` is false exactly when the DTO's
 * validateOptions reject unknown keys (lenient DTOs advertise true unless
 * `@JsonSchema` overrides it — the intentional leniency is then documented
 * in the metadata `note` / test fixtures). Nested DTOs (`@Type`) and
 * `@IsArrayOf` DTO items emit recursively. Deterministic base-first
 * property order; the result is deep-frozen.
 */
export function emitJsonSchema(
  DtoClass: object,
  seen: readonly object[] = [],
): Record<string, unknown> {
  if (seen.includes(DtoClass)) {
    throw new Error("toJsonSchema: cyclic DTO reference is not emit-able");
  }
  const nextSeen = [...seen, DtoClass];
  const meta = collectSchemaMetadata(DtoClass);
  const properties: Record<string, unknown> = {};
  const required: string[] = [];
  const fields = collectFields(DtoClass);
  const fieldKeys = new Set(fields.map((field) => String(field.key)));
  for (const field of fields) {
    const key = String(field.key);
    const hint: FieldSchemaHint = field.schema ?? {};
    const fieldMeta = meta.fields.get(field.key) ?? {};
    const prop: Record<string, unknown> = {};
    // Nested DTO object (@Type + @ValidateNested) emits recursively first;
    // hints and metadata then override per keyword.
    if (field.typeRef !== undefined) {
      Object.assign(prop, emitJsonSchema(field.typeRef(), nextSeen));
    }
    if (hint.type !== undefined) prop.type = hint.type;
    if (hint.enum !== undefined) prop.enum = [...hint.enum];
    if (hint.minimum !== undefined) prop.minimum = hint.minimum;
    if (hint.maximum !== undefined) prop.maximum = hint.maximum;
    if (hint.items !== undefined) {
      prop.type = prop.type ?? "array";
      prop.items =
        hint.items.nested !== undefined
          ? emitJsonSchema(hint.items.nested(), nextSeen)
          : hint.items.type !== undefined
            ? { type: hint.items.type }
            : {};
    }
    // CR22-04: @IsNullable() must make the WHOLE emitted fragment admit null.
    // JSON Schema applies `type` and `enum` conjunctively, so widening only
    // `type` still lets an enum without null reject it, and an enum-only
    // field (no type hint) was skipped entirely. Widen both keywords without
    // duplicating an existing null (the enum takes the JSON null VALUE — the
    // string "null" would wrongly admit that literal string); with neither
    // keyword present nothing rejects null, so there is nothing to widen.
    // @JsonSchema metadata still wins per keyword below.
    if (hint.nullable === true) {
      if (prop.type !== undefined) {
        const types = Array.isArray(prop.type) ? prop.type : [prop.type];
        if (!types.includes("null")) prop.type = [...types, "null"];
      }
      if (Array.isArray(prop.enum) && !prop.enum.includes(null)) {
        prop.enum = [...prop.enum, null];
      }
    }
    for (const [keyword, value] of Object.entries(fieldMeta)) {
      if (EMITTER_CONSUMED_KEYS.has(keyword)) continue;
      prop[keyword] = value;
    }
    properties[key] = prop;
    const optional = hint.optional === true || fieldMeta.optional === true;
    if (!optional) required.push(key);
  }
  // CR22-04: fail fast on unknown/misspelled @JsonSchema({ fields }) keys. A
  // key matching no collected field (base classes included) is a typo or a
  // renamed field; silently ignoring it let the advertised schema drift from
  // the DTO. Inherited-field overrides stay valid (collectFields is base-first).
  for (const metaKey of meta.fields.keys()) {
    if (!fieldKeys.has(String(metaKey))) {
      const dtoName = (DtoClass as { name?: string }).name ?? "anonymous DTO";
      throw new Error(
        `toJsonSchema: @JsonSchema fields key "${String(metaKey)}" matches no field on ${dtoName} (misspelled or renamed field)`,
      );
    }
  }
  const schema: Record<string, unknown> = { type: "object", properties };
  if (required.length > 0) schema.required = required;
  schema.additionalProperties = validateOptionsOf(DtoClass).unknownKeys !== "reject";
  for (const [keyword, value] of Object.entries(meta.classKeywords)) {
    if (EMITTER_CONSUMED_KEYS.has(keyword)) continue;
    schema[keyword] = value;
  }
  return schema;
}

/** Deep-freezes an emitted schema (the cached per-class result). */
export function freezeSchema(schema: Record<string, unknown>): Record<string, unknown> {
  return deepFreeze(schema);
}

/** Helper type for `@IsArrayOf` item constructors used by the emitter. */
export type { Constructor };
