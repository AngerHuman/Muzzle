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
import { interpretSourceConfig, type SourceConfigIssue } from "@muzzle/protocol/source-config";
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

// Source-config env names use the shared protocol rule (SOURCE_ENV_NAME_RE,
// 128 chars total) — deliberately tighter than the protocol's ENV_VAR_RE (256)
// for `secrets.inject` names. The why lives with the rule in
// packages/protocol/src/vocabulary.ts; the interpreter in
// @muzzle/protocol/source-config reads it from there so the surfaces cannot
// drift.

/**
 * Maps a shared interpreter issue to the server's error wording. The rules
 * themselves live in @muzzle/protocol/source-config; this adapter only owns
 * the `Field "config.x" …` phrasing the API has always returned.
 */
function issueMessage(issue: SourceConfigIssue): string {
  switch (issue.code) {
    case "not_an_object":
      return 'Field "config" must be an object.';
    case "required":
      return `Field "config.${issue.field}" is required.`;
    case "email_format":
    case "email_too_long":
      return `Field "config.${issue.field}" must be a valid email address.`;
    case "env_name":
      return `Field "config.${issue.field}" must be an environment variable name.`;
    case "secret_empty":
      return `Field "config.${issue.field}" must be a non-empty string.`;
    case "not_string":
      return `Field "config.${issue.field}" must be a string.`;
    case "too_long":
      return `Field "config.${issue.field}" must be at most ${issue.maxLength} characters.`;
    case "int_range":
      return `Field "config.${issue.field}" must be an integer between ${issue.min} and ${issue.max}.`;
    case "enum_membership":
      return `Field "config.${issue.field}" must be one of: ${issue.values.join(", ")}.`;
    case "unknown_field_type":
      return `Unknown config field type for "${issue.field}".`;
    case "together_partial": {
      const names = issue.group.map((name) => `"config.${name}"`).join(" and ");
      return `Provide both ${names}, or neither.`;
    }
    case "at_least_one_missing": {
      const names = issue.fields.map((name) => `"config.${name}"`).join(" or ");
      return `Provide either ${names}.`;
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
 * it. The interpretation itself lives in the shared interpreter
 * (@muzzle/protocol/source-config); this adapter only lifts the first
 * structured issue into the server's `invalid` error.
 */
export function validateConfig(
  schema: ConfigSchema,
  raw: unknown,
): Record<string, string | number> {
  const result = interpretSourceConfig(schema, raw);
  if (!result.ok) {
    const first = result.issues[0];
    invalid(first === undefined ? 'Field "config" is invalid.' : issueMessage(first));
  }
  return result.value;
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
    fields: schema.fields.map((field) => {
      // `credential` is internal — it names the secret key for the preflight
      // gate and never reaches the console. The declared optionals pass
      // through in order; `hint` keeps its absent-stays-absent rule.
      const { credential: _credential, name, type, required, label, hint, ...rest } = field;
      return {
        name,
        type,
        required: required === true,
        ...rest,
        label: label ?? name,
        ...(hint !== undefined ? { hint } : {}),
      };
    }),
    together: schema.together ?? [],
    atLeastOneOf: schema.atLeastOneOf ?? [],
  };
}
