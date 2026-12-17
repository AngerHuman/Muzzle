import { compile, IsOptional, OmitWhen } from "@muzzle/validator";
import { Tool } from ".";

/**
 * The `list_secrets` paging params (AGENTS.md). Invalid values are dropped
 * (`@OmitWhen`), never an error: the caller sends no paging field and the
 * server applies its own default, so a malformed page request cannot fail the
 * listing.
 */
class ListPagingDto {
  @OmitWhen((value) => typeof value !== "number" || !Number.isInteger(value))
  @IsOptional()
  limit?: number;

  @OmitWhen((value) => typeof value !== "number" || !Number.isInteger(value))
  @IsOptional()
  offset?: number;

  static readonly validator = compile(ListPagingDto);
}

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
    const result = ListPagingDto.validator.validate(input ?? {});
    const paging = result.ok ? result.value : {};
    return await this.api.list({
      limit: paging.limit,
      offset: paging.offset,
    });
  }
}
