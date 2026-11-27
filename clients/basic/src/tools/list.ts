import { Tool } from ".";

/**
 * Lists available secrets from the Muzzle server: key, type, enabled modes,
 * per-field presence markers (`fields` — `"<REDACTED>"` or `"EMPTY"`) and,
 * for login secrets, the URIs with their match strategy. The server never
 * sends values, sizes, ids or scopes.
 */
export class ListSecretsTool extends Tool {
  name = "list_secrets";
  description =
    "List available secrets with type, modes, field presence markers and login URIs (never values or sizes)";
  inputSchema = {
    type: "object",
    properties: {},
  };

  async execute() {
    return await this.api.list();
  }
}
