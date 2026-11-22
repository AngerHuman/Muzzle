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
    },
    required: ["key"],
  };

  async execute(input: object) {
    if (!("key" in input)) throw new Error("Key is required");
    const key = input.key as string;
    return await this.api.get(key);
  }
}
