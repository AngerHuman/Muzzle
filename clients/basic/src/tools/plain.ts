import { assertValidField } from "../api";
import { Tool } from ".";

export class GetPlainSecretTool extends Tool {
  name = "get_plain_secret";
  description = "Get secret as a plain text";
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
          'Optional field of a typed secret (e.g. "username", "password", "totp" for a login). ' +
          "Omit to get the primary field (password for login, number for card, value for text/note).",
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
