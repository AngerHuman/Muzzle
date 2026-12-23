import { FIELD_RE, KEY_RE, MAX_KEY_LENGTH } from "@muzzle/protocol/vocabulary";
import {
  type CompileOptions,
  IsOptional,
  IsString,
  Matches,
  STRICT_VALIDATE_OPTIONS,
  Validator,
} from "@muzzle/validator";
import { FIELD_MESSAGE } from "../api";
import { Tool } from ".";

const KEY_MESSAGE = `muzzle: key must be 1–${MAX_KEY_LENGTH} chars of letters, numbers, dots, dashes or underscores`;

/**
 * The `get_plain_secret` tool input (AGENTS.md: tool input validation goes
 * through @muzzle/validator, not handwritten `"key" in input` / casts).
 * STRICT options: unknown keys are rejected — a typo like `fiel` instead of
 * `field` must fail loudly rather than silently changing which secret field
 * is revealed. `field` stays optional (text/note secrets reveal their single
 * `value` field without it); the Hub owns which fields a typed secret
 * actually has.
 */
class GetPlainSecretInputDto extends Validator {
  @Matches(KEY_RE, KEY_MESSAGE)
  @IsString(KEY_MESSAGE)
  key: string;

  @Matches(FIELD_RE, FIELD_MESSAGE)
  @IsString(FIELD_MESSAGE)
  @IsOptional()
  field?: string;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: "arguments must be an object",
  };
}

export class GetPlainSecretTool extends Tool {
  name = "get_plain_secret";
  description =
    "Get a secret value as plain text. Text/note secrets reveal their single `value` field; " +
    "login and card secrets require an explicit `field` (see list_secrets for the field names). " +
    "Using the value with curl via inject_secret: args are passed to the process directly (no shell, " +
    "so $VAR does not expand) — let curl read the env var itself, e.g. " +
    'curl --variable %MEDIA_TOKEN --expand-header "X-Media-Token: {{MEDIA_TOKEN}}" http://192.0.2.10:8096/System/Info ' +
    "(host often lives in the secret's `note` from list_secrets)";
  inputSchema = {
    type: "object",
    properties: {
      key: {
        type: "string",
        description: "Key of the secret to get",
      },
      field: {
        type: "string",
        description:
          'Field of a typed secret (e.g. "username", "password", "totp" for a login; "number" for a card). ' +
          "Required for login/card secrets; omit for text/note (the value field).",
      },
    },
    required: ["key"],
  };

  async execute(input: unknown) {
    const validated = GetPlainSecretInputDto.validate(input);
    if (!validated.ok) throw new Error(validated.issues[0]?.message ?? "Invalid input.");
    const { key, field } = validated.value;
    // The Api layer re-validates the field (assertValidField) as defense in
    // depth; the Hub owns the final word on which fields a secret has.
    return await this.api.get(key, field);
  }
}
