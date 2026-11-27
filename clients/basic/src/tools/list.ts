import { Tool } from ".";

/**
 * Lists available secrets from the Muzzle server: key, type, enabled modes,
 * per-field presence markers (`fields` — `"<REDACTED>"` or `"EMPTY"`), the
 * non-secret `note` annotation (e.g. the host an API key belongs to) and,
 * for login secrets, the URIs with their match strategy. The server never
 * sends values, sizes, ids or scopes. Large vaults are paged: optional
 * `limit` (1..512) and `offset` (sorted by key); `total`/`truncated` are
 * always part of the response.
 */
export class ListSecretsTool extends Tool {
  name = "list_secrets";
  description =
    "List available secrets with type, modes, field presence markers, the non-secret note (e.g. host URL) and login URIs (never values or sizes). " +
    "Returns {secrets, total, truncated}: page with limit (1-512) / offset for large vaults, " +
    "truncated=true means more rows exist beyond this page - keep paging with offset";
  inputSchema = {
    type: "object",
    properties: {
      limit: { type: "integer", minimum: 1, maximum: 512, description: "Page size" },
      offset: { type: "integer", minimum: 0, description: "Rows to skip (sorted by key)" },
    },
  };

  async execute(input?: unknown) {
    const paging = (input ?? {}) as { limit?: number; offset?: number };
    return await this.api.list({
      limit:
        typeof paging.limit === "number" && Number.isInteger(paging.limit)
          ? paging.limit
          : undefined,
      offset:
        typeof paging.offset === "number" && Number.isInteger(paging.offset)
          ? paging.offset
          : undefined,
    });
  }
}
