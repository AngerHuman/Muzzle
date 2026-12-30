/**
 * The shared source-config interpreter (0.10.14 T42, DRY-03).
 *
 * One declarative description of a provider config drives jobs that used to
 * be written separately per surface: validation, the wire redaction set, and
 * the console form. This module owns the validation half — a pure interpreter
 * over a schema's field rules and relation rules (`together`, `atLeastOneOf`)
 * that returns structured issues plus the normalized record. The server and
 * the web console keep only thin adapters that map the first issue to their
 * own error wording, so the two surfaces cannot drift apart.
 *
 * Documented exception to the AGENTS.md validator rule: the field set is data
 * (each provider declares its own schema), so no static DTO class can describe
 * it — this interpreter is the declarative table itself, and it is the ONLY
 * place these rules are interpreted. Handwritten per-surface copies are what
 * this module replaces.
 */

import type { ConfigFieldType } from "./admin";
import { SOURCE_ENV_NAME_RE } from "./vocabulary";

/** Default cap for `email` fields that declare no `maxLength`. */
export const DEFAULT_EMAIL_MAX_LENGTH = 255;

/**
 * One config field's validation rules — the subset both the server's schema
 * declaration and the wire descriptor carry, so either can be passed straight
 * to the interpreter.
 */
export interface SourceConfigFieldRule {
  readonly name: string;
  readonly type: ConfigFieldType;
  /** Fails validation when absent. Optional fields may be omitted. */
  readonly required?: boolean;
  readonly min?: number;
  readonly max?: number;
  readonly maxLength?: number;
  /** Allowed values for `type: "enum"`. */
  readonly values?: readonly string[];
}

export interface SourceConfigRuleSet {
  readonly fields: readonly SourceConfigFieldRule[];
  /** All-or-none groups: every listed field is present, or none is. */
  readonly together?: readonly (readonly string[])[];
  /** At least one of these fields must be present. */
  readonly atLeastOneOf?: readonly string[];
}

/**
 * A structured validation issue. Codes are stable; adapters own the wording,
 * so the same issue renders as the server's `Field "config.x" …` message and
 * the console's label-based message without either side re-interpreting rules.
 */
export type SourceConfigIssue =
  | { readonly code: "not_an_object" }
  | { readonly code: "required"; readonly field: string }
  | { readonly code: "email_format"; readonly field: string }
  | { readonly code: "email_too_long"; readonly field: string; readonly maxLength: number }
  | { readonly code: "env_name"; readonly field: string }
  | { readonly code: "secret_empty"; readonly field: string }
  | { readonly code: "not_string"; readonly field: string }
  | { readonly code: "too_long"; readonly field: string; readonly maxLength: number }
  | {
      readonly code: "int_range";
      readonly field: string;
      readonly min: number;
      readonly max: number;
    }
  | {
      readonly code: "enum_membership";
      readonly field: string;
      readonly values: readonly string[];
    }
  | { readonly code: "unknown_field_type"; readonly field: string }
  | { readonly code: "together_partial"; readonly group: readonly string[] }
  | { readonly code: "at_least_one_missing"; readonly fields: readonly string[] };

export type SourceConfigResult =
  | { readonly ok: true; readonly value: Record<string, string | number> }
  | { readonly ok: false; readonly issues: readonly SourceConfigIssue[] };

function isAbsent(value: unknown): boolean {
  return value === undefined || value === null || value === "";
}

/**
 * Validates a raw config against its rules and returns the normalized record:
 * absent optional fields are omitted, email is trimmed, unknown keys are
 * dropped (the schema is an allow-list, so a provider cannot smuggle an
 * undeclared field into storage).
 *
 * Issues are collected in evaluation order — fields in declaration order,
 * then `together` groups, then `atLeastOneOf` — and relation rules are only
 * evaluated when every field passed, mirroring the fail-fast semantics both
 * surfaces had before the interpreter existed. Adapters render `issues[0]`.
 *
 * An `enum` field that declares no `values` fails closed (every value is
 * rejected): a valueless enum is a schema bug, and accepting anything there
 * would let a crafted console input store what the server would refuse.
 */
export function interpretSourceConfig(
  rules: SourceConfigRuleSet,
  raw: unknown,
): SourceConfigResult {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { ok: false, issues: [{ code: "not_an_object" }] };
  }
  const record = raw as Record<string, unknown>;
  const issues: SourceConfigIssue[] = [];
  const out: Record<string, string | number> = {};

  for (const field of rules.fields) {
    const value = record[field.name];
    if (isAbsent(value)) {
      if (field.required === true) issues.push({ code: "required", field: field.name });
      continue;
    }
    switch (field.type) {
      case "email": {
        const maxLength = field.maxLength ?? DEFAULT_EMAIL_MAX_LENGTH;
        if (typeof value !== "string" || !value.includes("@")) {
          issues.push({ code: "email_format", field: field.name });
        } else if (value.length > maxLength) {
          issues.push({ code: "email_too_long", field: field.name, maxLength });
        } else {
          out[field.name] = value.trim();
        }
        break;
      }
      case "env": {
        if (typeof value !== "string" || !SOURCE_ENV_NAME_RE.test(value)) {
          issues.push({ code: "env_name", field: field.name });
        } else {
          out[field.name] = value;
        }
        break;
      }
      case "secret": {
        if (typeof value !== "string") {
          issues.push({ code: "secret_empty", field: field.name });
        } else if (field.maxLength !== undefined && value.length > field.maxLength) {
          issues.push({ code: "too_long", field: field.name, maxLength: field.maxLength });
        } else {
          out[field.name] = value;
        }
        break;
      }
      case "int": {
        const min = field.min ?? Number.MIN_SAFE_INTEGER;
        const max = field.max ?? Number.MAX_SAFE_INTEGER;
        if (
          typeof value !== "number" ||
          !Number.isSafeInteger(value) ||
          value < min ||
          value > max
        ) {
          issues.push({ code: "int_range", field: field.name, min, max });
        } else {
          out[field.name] = value;
        }
        break;
      }
      case "enum": {
        const values = field.values ?? [];
        if (typeof value !== "string" || !values.includes(value)) {
          issues.push({ code: "enum_membership", field: field.name, values });
        } else {
          out[field.name] = value;
        }
        break;
      }
      case "string": {
        if (typeof value !== "string") {
          issues.push({ code: "not_string", field: field.name });
        } else if (field.maxLength !== undefined && value.length > field.maxLength) {
          issues.push({ code: "too_long", field: field.name, maxLength: field.maxLength });
        } else {
          out[field.name] = value;
        }
        break;
      }
      default: {
        const never: never = field.type;
        void never;
        issues.push({ code: "unknown_field_type", field: field.name });
      }
    }
  }

  if (issues.length > 0) return { ok: false, issues };

  for (const group of rules.together ?? []) {
    const present = group.filter((name) => out[name] !== undefined);
    if (present.length !== 0 && present.length !== group.length) {
      issues.push({ code: "together_partial", group });
    }
  }

  const atLeastOne = rules.atLeastOneOf;
  if (atLeastOne && atLeastOne.length > 0 && atLeastOne.every((name) => out[name] === undefined)) {
    issues.push({ code: "at_least_one_missing", fields: atLeastOne });
  }

  if (issues.length > 0) return { ok: false, issues };
  return { ok: true, value: out };
}
