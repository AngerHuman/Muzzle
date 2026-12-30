/**
 * The console's thin adapter over the shared source-config interpreter
 * (@muzzle/protocol/source-config, 0.10.14 T42 / DRY-03).
 *
 * All rule interpretation — field types, bounds, `together`, `atLeastOneOf` —
 * lives in the protocol module; this file only normalizes the form's string
 * inputs into the shape the interpreter expects and maps the first structured
 * issue to the dialog's wording, so the console cannot drift from the server.
 */

import { interpretSourceConfig, type SourceConfigIssue } from "@muzzle/protocol/source-config";
import type { SourceConfigDescriptor } from "./types";

function labelOf(descriptor: SourceConfigDescriptor, name: string): string {
  return descriptor.fields.find((field) => field.name === name)?.label ?? name;
}

/**
 * Human-readable relation rules, in the order the dialog renders them as
 * hints (atLeastOneOf first, then the together groups). Field names resolve
 * to the labels the form actually renders.
 */
export function relationRuleTexts(descriptor: SourceConfigDescriptor): string[] {
  const label = (name: string) => labelOf(descriptor, name);
  const rules: string[] = [];
  if (descriptor.atLeastOneOf.length > 0) {
    rules.push(`Provide one of: ${descriptor.atLeastOneOf.map(label).join(", ")}.`);
  }
  for (const group of descriptor.together) {
    rules.push(`Provide all of ${group.map(label).join(", ")} or none of them.`);
  }
  return rules;
}

/** Maps a shared interpreter issue to the dialog's wording. */
function issueText(descriptor: SourceConfigDescriptor, issue: SourceConfigIssue): string {
  const label = (name: string) => labelOf(descriptor, name);
  switch (issue.code) {
    case "not_an_object":
      // Unreachable from the form: the adapter always builds an object.
      return "The config must be an object.";
    case "required":
      return `${label(issue.field)} is required.`;
    case "email_format":
      return `${label(issue.field)} must be a valid email address.`;
    case "email_too_long":
      return `${label(issue.field)} must be at most ${issue.maxLength} characters.`;
    case "env_name":
      return `${label(issue.field)} must be an environment variable name.`;
    case "secret_empty":
      return `${label(issue.field)} must be a non-empty string.`;
    case "not_string":
      return `${label(issue.field)} must be a string.`;
    case "too_long":
      return `${label(issue.field)} must be at most ${issue.maxLength} characters.`;
    case "int_range": {
      const field = descriptor.fields.find((entry) => entry.name === issue.field);
      const bounds =
        field?.min !== undefined && field.max !== undefined
          ? ` between ${field.min} and ${field.max}`
          : "";
      return `${label(issue.field)} must be a whole number${bounds}.`;
    }
    case "enum_membership":
      return `${label(issue.field)} must be one of: ${issue.values.join(", ")}.`;
    case "unknown_field_type":
      return `${label(issue.field)} has an unknown field type.`;
    case "together_partial":
      return `Provide all of ${issue.group.map(label).join(", ")} or none of them.`;
    case "at_least_one_missing":
      return `Provide one of: ${issue.fields.map(label).join(", ")}.`;
  }
}

export interface SourceConfigFormResult {
  error: string | null;
  config: Record<string, string | number>;
}

/**
 * Runs the shared rules over the form's current values and returns either the
 * first issue's wording or the normalized config payload to send.
 *
 * Normalization mirrors what the server does with the payload it receives:
 * whitespace-only input counts as absent (the form never sends it), `int`
 * fields are coerced with `Number()` so the interpreter sees the same JSON
 * number the server would receive, `email` is trimmed (the server trims it
 * too), and `env`/`enum`/`secret`/`string` go verbatim — exactly what gets
 * stored.
 */
export function validateSourceConfigForm(
  descriptor: SourceConfigDescriptor,
  values: Record<string, string>,
): SourceConfigFormResult {
  const input: Record<string, unknown> = {};
  for (const field of descriptor.fields) {
    const rawValue = values[field.name] ?? "";
    const trimmed = rawValue.trim();
    if (trimmed === "") continue;
    switch (field.type) {
      case "int":
        input[field.name] = Number(trimmed);
        break;
      case "email":
        input[field.name] = trimmed;
        break;
      default:
        input[field.name] = rawValue;
    }
  }

  const result = interpretSourceConfig(descriptor, input);
  if (!result.ok) {
    const first = result.issues[0];
    return {
      error: first === undefined ? "The config is invalid." : issueText(descriptor, first),
      config: {},
    };
  }
  return { error: null, config: result.value };
}
