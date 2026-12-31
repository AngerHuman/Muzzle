import { MAX_LIST_ENTRIES } from "@muzzle/protocol/vocabulary";
import { IsOptional, JsonSchema, OmitWhen, Validator } from "@muzzle/validator";
import { Tool } from ".";

/**
 * The `list_secrets` paging params (AGENTS.md). Invalid values are dropped
 * (`@OmitWhen`), never an error: the caller sends no paging field and the
 * server applies its own default, so a malformed page request cannot fail the
 * listing. Integers pass through deliberately — the SERVER owns the bounds
 * (it clamps limit into 1..MAX_LIST_ENTRIES and offset to >= 0, see
 * listSecretSummaries), so the client DTO and the inputSchema bounds cannot
 * drift into a rejection the server would never produce. The advertised
 * inputSchema is DERIVED from this DTO (CR16-12: Dto.toJsonSchema); the
 * `@JsonSchema` metadata below keeps the deliberately stricter advertised
 * shape (additionalProperties: false, 1..MAX bounds) and documents the
 * intentional leniency in its note.
 */
@JsonSchema({
  additionalProperties: false,
  fields: {
    limit: {
      type: "integer",
      minimum: 1,
      maximum: MAX_LIST_ENTRIES,
      description: `Page size (1..${MAX_LIST_ENTRIES}); the server clamps out-of-range values`,
    },
    offset: {
      type: "integer",
      minimum: 0,
      description: "Rows to skip, sorted by key; the server clamps negatives to 0",
    },
  },
  note: "Intentional leniency (do not tighten): ListPagingDto strips unknown keys (default validate options), drops non-integer limit/offset (@OmitWhen) and lets integers — including out-of-range ones — pass through; the SERVER clamps limit into 1..MAX_LIST_ENTRIES and offset to >= 0 (server/src/features/secrets/service.ts). The advertised additionalProperties:false and bounds are deliberately stricter than the DTO so existing callers keep working.",
})
export class ListPagingDto extends Validator {
  @OmitWhen((value) => typeof value !== "number" || !Number.isInteger(value))
  @IsOptional()
  limit?: number;

  @OmitWhen((value) => typeof value !== "number" || !Number.isInteger(value))
  @IsOptional()
  offset?: number;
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
  override readonly annotations = {
    title: "List secrets",
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  } as const;
  description =
    "List available secrets with type, modes, field presence markers, the non-secret note (e.g. host URL) and login URIs (never values or sizes). " +
    `Returns {secrets, total, truncated}: page with limit (1-${MAX_LIST_ENTRIES}) / offset for large vaults, ` +
    "truncated=true means more rows exist beyond this page - keep paging with offset";
  // The advertised schema is DERIVED from the DTO above (CR16-12:
  // Dto.toJsonSchema); the DTO remains the validation boundary and is
  // intentionally more lenient than the advertised shape (see the
  // @JsonSchema note on ListPagingDto).
  inputSchema = ListPagingDto.toJsonSchema();

  async execute(input?: unknown, signal?: AbortSignal) {
    const result = ListPagingDto.validate(input ?? {});
    const paging = result.ok ? result.value : {};
    return await this.api.list(
      {
        limit: paging.limit,
        offset: paging.offset,
      },
      signal,
    );
  }
}
