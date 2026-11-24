import { Tool } from ".";

/**
 * Lists available secret keys and their enabled modes from the Muzzle server.
 * The server exposes `{key, modes}` only — never values, ids or scopes.
 */
export class ListSecretsTool extends Tool {
  name = "list_secrets";
  description = "List available secret keys and their enabled modes";
  inputSchema = {
    type: "object",
    properties: {},
  };

  async execute() {
    return await this.api.list();
  }
}
