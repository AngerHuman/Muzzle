import { assertValidField } from "../api";
import { Tool } from ".";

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

  async execute(input: object) {
    if (!("key" in input)) throw new Error("Key is required");
    const key = input.key as string;
    const field =
      "field" in input && input.field !== undefined ? (input.field as string) : undefined;
    if (field !== undefined) assertValidField(field);
    return await this.api.get(key, field);
  }
}
