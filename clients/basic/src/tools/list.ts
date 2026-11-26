import { Tool } from ".";

/**
 * Lists available secrets from the Muzzle server: key, type, enabled modes,
 * per-field byte lengths (`fields`, `valueBytes` — 0 means empty) and, for
 * login secrets, the URIs with their match strategy. The server never sends
 * values, ids or scopes.
 */
export class ListSecretsTool extends Tool {
  name = "list_secrets";
  description =
    "List available secrets with type, modes, field lengths and login URIs (never values)";
  inputSchema = {
    type: "object",
    properties: {},
  };

  async execute() {
    return await this.api.list();
  }
}
