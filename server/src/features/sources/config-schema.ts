/**
 * One declarative description of a provider config, used for three jobs that
 * used to be written separately: validation, the wire redaction set, and the
 * console form. The point is that they cannot drift — a field is secret here or
 * it is not, and every consumer reads the same table.
 *
 * Only the shapes are generic. Provider names, defaults and messages beyond the
 * shared templates belong to the driver that declares the schema.
 */

import type {
  ConfigFieldType,
  SourceConfigDescriptor,
  SourceConfigFieldDescriptor,
} from "@muzzle/protocol";
import { invalid, isRecord } from "../../core/validation";

export type { ConfigFieldType, SourceConfigDescriptor, SourceConfigFieldDescriptor };

export interface ConfigField {
  name: string;
  type: ConfigFieldType;
  /** Fails creation when absent. Optional fields may be omitted. */
  required?: boolean;
  min?: number;
  max?: number;
  maxLength?: number;
  /** Allowed values for `type: "enum"`. */
  values?: readonly string[];
  /**
   * This field names the source credential. Declaring it here is what lets the
   * preflight gate and the driver agree about which variable holds the secret
   * without a hand-written accessor per provider.
   */
  credential?: boolean;
  /** Console label; the UI must never invent its own. */
  label?: string;
  /** One-line help under the console input. */
  hint?: string;
}

export interface ConfigSchema {
  fields: readonly ConfigField[];
  /** All-or-none groups: every listed field is present, or none is. */
  together?: readonly (readonly string[])[];
  /** At least one of these fields must be present. */
  atLeastOneOf?: readonly string[];
}

// Source-config env names cap at 128 chars total — deliberately tighter than
// the protocol's ENV_VAR_RE (256) for `secrets.inject` names: these names are
// stored in the source's bounded config column and echoed back through the
// console's maxLength rendering, so the stricter cap is the storage contract,
// not an oversight. The alphabet matches ENV_VAR_RE either way.
const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

function isAbsent(value: unknown): boolean {
  return value === undefined || value === null || value === "";
}

/** `maxLength` is a promise the console also renders, so the server enforces it. */
function checkMaxLength(field: ConfigField, value: string): void {
  if (field.maxLength !== undefined && value.length > field.maxLength) {
    invalid(`Field "config.${field.name}" must be at most ${field.maxLength} characters.`);
  }
}

function readField(field: ConfigField, raw: Record<string, unknown>): string | number | undefined {
  const value = raw[field.name];
  if (isAbsent(value)) {
    if (field.required) invalid(`Field "config.${field.name}" is required.`);
    return undefined;
  }
  switch (field.type) {
    case "email": {
      const maxLength = field.maxLength ?? 255;
      if (typeof value !== "string" || !value.includes("@") || value.length > maxLength) {
        invalid(`Field "config.${field.name}" must be a valid email address.`);
      }
      return value.trim();
    }
    case "env": {
      if (typeof value !== "string" || !ENV_NAME_RE.test(value)) {
        invalid(`Field "config.${field.name}" must be an environment variable name.`);
      }
      return value;
    }
    case "secret": {
      if (typeof value !== "string" || value.length === 0) {
        invalid(`Field "config.${field.name}" must be a non-empty string.`);
      }
      checkMaxLength(field, value);
      return value;
    }
    case "int": {
      const min = field.min ?? Number.MIN_SAFE_INTEGER;
      const max = field.max ?? Number.MAX_SAFE_INTEGER;
      if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min || value > max) {
        invalid(`Field "config.${field.name}" must be an integer between ${min} and ${max}.`);
      }
      return value;
    }
    case "enum": {
      const values = field.values ?? [];
      if (typeof value !== "string" || !values.includes(value)) {
        invalid(`Field "config.${field.name}" must be one of: ${values.join(", ")}.`);
      }
      return value;
    }
    case "string": {
      if (typeof value !== "string") invalid(`Field "config.${field.name}" must be a string.`);
      checkMaxLength(field, value);
      return value;
    }
    default: {
      const never: never = field.type;
      void never;
      invalid(`Unknown config field type for "${field.name}".`);
    }
  }
}

/**
 * Validates a raw config against its schema and returns the normalized record:
 * absent optional fields are omitted, strings are trimmed where the type says
 * so. Unknown keys are dropped — the schema is an allow-list, so a provider
 * cannot smuggle an undeclared field into storage.
 *
 * Documented exception to the AGENTS.md validator rule: the field set is data
 * (each provider declares its own schema), so no static DTO class can describe
 * it — this interpreter is the declarative table itself.
 */
export function validateConfig(
  schema: ConfigSchema,
  raw: unknown,
): Record<string, string | number> {
  if (!isRecord(raw)) invalid('Field "config" must be an object.');

  const out: Record<string, string | number> = {};
  for (const field of schema.fields) {
    const value = readField(field, raw);
    if (value !== undefined) out[field.name] = value;
  }

  for (const group of schema.together ?? []) {
    const present = group.filter((name) => out[name] !== undefined);
    if (present.length !== 0 && present.length !== group.length) {
      const names = group.map((name) => `"config.${name}"`).join(" and ");
      invalid(`Provide both ${names}, or neither.`);
    }
  }

  const atLeastOne = schema.atLeastOneOf;
  if (atLeastOne && atLeastOne.length > 0 && atLeastOne.every((name) => out[name] === undefined)) {
    const names = atLeastOne.map((name) => `"config.${name}"`).join(" or ");
    invalid(`Provide either ${names}.`);
  }

  return out;
}

/** Config keys that name environment variables (scrubbed from the build env). */
export function envKeysOf(schema: ConfigSchema): string[] {
  return schema.fields.filter((field) => field.type === "env").map((field) => field.name);
}

/** Config keys holding secret material; never echoed by the API. */
export function secretKeysOf(schema: ConfigSchema): string[] {
  return schema.fields.filter((field) => field.type === "secret").map((field) => field.name);
}

/** The field that names the source credential, if the schema declares one. */
export function credentialKeyOf(schema: ConfigSchema): string | null {
  return schema.fields.find((field) => field.credential === true)?.name ?? null;
}

/**
 * Config keys the schema does not know. Writes reject them (a typo would
 * otherwise be silently ignored and the operator's setting lost); reads tolerate
 * them, so a config stored by an older build still loads.
 */
export function unknownConfigKeys(schema: ConfigSchema, raw: unknown): string[] {
  if (!isRecord(raw)) return [];
  const known = new Set(schema.fields.map((field) => field.name));
  return Object.keys(raw).filter((key) => !known.has(key));
}

/** The schema as the console receives it. */
export function describeConfig(schema: ConfigSchema): SourceConfigDescriptor {
  return {
    fields: schema.fields.map((field) => ({
      name: field.name,
      type: field.type,
      required: field.required === true,
      ...(field.min !== undefined ? { min: field.min } : {}),
      ...(field.max !== undefined ? { max: field.max } : {}),
      ...(field.maxLength !== undefined ? { maxLength: field.maxLength } : {}),
      ...(field.values !== undefined ? { values: field.values } : {}),
      label: field.label ?? field.name,
      ...(field.hint !== undefined ? { hint: field.hint } : {}),
    })),
    together: schema.together ?? [],
    atLeastOneOf: schema.atLeastOneOf ?? [],
  };
}
