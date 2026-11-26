import { Tool } from ".";

/**
 * Lists available secrets from the Muzzle server: key, type, enabled modes and
 * per-field byte lengths (`fields`, `valueBytes` — 0 means empty). The server
 * never sends values, ids or scopes.
 */
export class ListSecretsTool extends Tool {
  name = "list_secrets";
  description =
    "List available secrets with their type, enabled modes and field lengths (never values)";
  inputSchema = {
    type: "object",
    properties: {},
  };

  async execute() {
    return await this.api.list();
  }
}
