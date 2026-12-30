/**
 * The shared keyset-pagination mechanics (0.10.12 DRY-02): the `(createdAt,
 * id)` cursor codec, the keyset WHERE clause and the limit+1 page split — one
 * implementation for the approvals and sudo audit-history APIs, which used to
 * maintain independent copies of all three. Domain error adapters stay at the
 * callers (`invalid` 422 for approvals, `SudoError` for sudo); this module is
 * pure mechanics.
 */

/** The keyset cursor of one page boundary: the `(createdAt, id)` pair. */
export interface PageCursor {
  createdAt: string;
  id: string;
}

/** The one named refusal every malformed `before` param answers. */
export const BEFORE_CURSOR_MESSAGE =
  "before must be a base64url cursor of { createdAt, id } from a previous page.";

/** Encodes one page boundary as an opaque, padding-free base64url cursor. */
export function encodeCursor(cursor: PageCursor): string {
  return Buffer.from(JSON.stringify(cursor), "utf8").toString("base64url");
}

/**
 * Decodes a `before` param, or `undefined` for anything that is not a
 * canonical cursor — noise, non-JSON, a missing or empty `id`, a
 * non-canonical ISO `createdAt`.
 *
 * Documented exception to the AGENTS.md validator rule: this is a byte-exact
 * base64url + canonical-ISO round-trip parser, not a field-shape check — the
 * `new Date(createdAt).toISOString() === createdAt` re-encode test has no
 * decorator equivalent, so it stays handwritten with a reason.
 */
export function decodeCursor(raw: string): PageCursor | undefined {
  // Byte-exact canonical form first: Node's base64url decoder silently
  // ignores `=` padding and non-alphabet bytes, so without this re-encode
  // check a padded or noise-injected cursor would decode to a valid value
  // and the pagination would silently continue from a non-canonical string.
  // `encodeCursor` always emits the padding-free canonical form, so a
  // legitimate cursor round-trips through this check unchanged.
  if (Buffer.from(raw, "base64url").toString("base64url") !== raw) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(raw, "base64url").toString("utf8"));
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null) return undefined;
  const { createdAt, id } = parsed as Record<string, unknown>;
  if (typeof createdAt !== "string" || typeof id !== "string" || id === "") return undefined;
  // Canonical ISO or nothing: `Date.parse` also accepts loose shapes whose
  // re-encoding would not match, and a cursor must round-trip byte-exact.
  if (!Number.isFinite(Date.parse(createdAt))) return undefined;
  if (new Date(createdAt).toISOString() !== createdAt) return undefined;
  return { createdAt, id };
}

/**
 * The keyset WHERE clause for `(created_at, id)` DESC paging — strictly older
 * pairs, the id breaking ties at one shared timestamp — plus its bound values.
 * The column expressions are parameterized (both current callers use the `o.`
 * alias) so the SQL shape has one owner.
 */
export function keysetBeforeClause(
  createdAtColumn: string,
  idColumn: string,
  cursor: PageCursor,
): { clause: string; values: [string, string, string] } {
  return {
    clause: `(${createdAtColumn} < ? OR (${createdAtColumn} = ? AND ${idColumn} < ?))`,
    values: [cursor.createdAt, cursor.createdAt, cursor.id],
  };
}

/**
 * The limit+1 page split: the caller fetches `limit + 1` rows; this slices the
 * page and derives the next cursor from the page's last row — `null` when the
 * history does not continue past this page, so an exactly-full last page
 * answers `nextBefore: null`.
 */
export function pageWithNextCursor<Row>(
  rows: Row[],
  limit: number,
  cursorOf: (row: Row) => PageCursor,
): { page: Row[]; nextCursor: string | null } {
  const hasMore = rows.length > limit;
  const page = hasMore ? rows.slice(0, limit) : rows;
  const last = hasMore ? page.at(-1) : undefined;
  return {
    page,
    nextCursor: last === undefined ? null : encodeCursor(cursorOf(last)),
  };
}
