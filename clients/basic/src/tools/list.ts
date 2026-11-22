import { Tool } from ".";

/**
 * Lists available secret keys from the Muzzle server.
 */
export class ListSecretsTool extends Tool {
  name = "list_secrets";
  description = "List available secret keys";
  inputSchema = {
    type: "object",
    properties: {},
  };

  async execute() {
    return await this.api.list();
  }
}
