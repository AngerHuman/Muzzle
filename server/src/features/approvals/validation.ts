import { OPERATION_STATUSES, type OperationStatus } from "@muzzle/protocol/operations";
import {
  CoerceNumber,
  IsBlankAsAbsent,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Max,
  MaxLength,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Trim,
  Validator,
} from "@muzzle/validator";
import { invalid, parseDto } from "../../core/validation";

/**
 * The approvals feature's REST validation: one DTO per wire shape (the list
 * query, the decide body), in the `@muzzle/validator` style of
 * `features/sudo/validation.ts`. Violations lift through the shared
 * `parseDto`/`invalid` adapters into the composition root's 422 answer — the
 * first issue's message is the body, so the wire cannot drift into different
 * verdicts for the same input.
 *
 * Decorator order is bottom-up: `@IsString`/`@Trim`/`@IsBlankAsAbsent`/
 * `@CoerceNumber`/`@IsOptional` sit BELOW the constraint decorators
 * (`@IsIn`, `@Min`, `@Max`, `@IsInt`, `@MaxLength`) they must precede.
 */

/**
 * Approval-list query caps (`GET /api/approvals`, cursor paging, no COUNT).
 * The page cap doubles as the payload cap: list rows carry the bounded
 * value-free projection, so 200 rows stay a small response.
 */
export const DEFAULT_APPROVALS_LIMIT = 200;
export const MAX_APPROVALS_LIMIT = 200;

/** Bound of the optional human decision note (`decision_note`). */
export const DECISION_NOTE_MAX_CHARS = 512;

const LIMIT_MESSAGE = `limit must be a whole number between 1 and ${MAX_APPROVALS_LIMIT}.`;
const DECISION_MESSAGE = 'decision must be one of: "approve", "deny".';
const NOTE_MESSAGE = `note must be a string of at most ${DECISION_NOTE_MAX_CHARS} chars.`;
const BEFORE_CURSOR_MESSAGE =
  "before must be a base64url cursor of { createdAt, id } from a previous page.";

/** The keyset cursor of one page boundary: the `(created_at, id)` pair. */
export interface ApprovalsCursor {
  createdAt: string;
  id: string;
}

/** The validated `GET /api/approvals` query. */
export interface ApprovalsQuery {
  status?: OperationStatus;
  before?: ApprovalsCursor;
  limit: number;
}

/** The validated `POST /api/approvals/:id/decide` body. */
export interface DecideBody {
  decision: "approve" | "deny";
  note?: string;
}

// --- DTOs ------------------------------------------------------------------------

/**
 * The `GET /api/approvals` query as one DTO (AGENTS.md). Blank params read as
 * absent; `limit` is coerced after `@IsBlankAsAbsent`, so a blank value takes
 * the caller's default instead of becoming `0`. `before` stays a documented
 * exception (see `decodeCursor`): a byte-exact cursor round-trip has no
 * decorator equivalent.
 */
class ApprovalsQueryDto extends Validator {
  @IsIn(OPERATION_STATUSES, {
    message: (args) => `Unknown status filter "${String(args.value)}".`,
  })
  @IsString({ message: (args) => `Unknown status filter "${String(args.value)}".` })
  @IsBlankAsAbsent()
  status?: OperationStatus;

  @Max(MAX_APPROVALS_LIMIT, LIMIT_MESSAGE)
  @Min(1, LIMIT_MESSAGE)
  @IsInt(LIMIT_MESSAGE)
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString(LIMIT_MESSAGE)
  @IsOptional()
  limit?: number;
}

/** The `POST /api/approvals/:id/decide` body: the decision plus an optional bounded note. */
class DecideBodyDto extends Validator {
  @IsIn(["approve", "deny"], DECISION_MESSAGE)
  @IsString(DECISION_MESSAGE)
  decision: "approve" | "deny";

  @MaxLength(DECISION_NOTE_MAX_CHARS, NOTE_MESSAGE)
  @IsString(NOTE_MESSAGE)
  @IsOptional()
  note?: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

// --- cursor (documented exception) -------------------------------------------------

/** Encodes one page boundary as an opaque, padding-free base64url cursor. */
export function encodeApprovalsCursor(cursor: ApprovalsCursor): string {
  return Buffer.from(JSON.stringify(cursor), "utf8").toString("base64url");
}

/**
 * Decodes and validates a `before` param. Everything that is not a canonical
 * cursor — noise, non-JSON, a missing or empty `id`, a non-canonical ISO
 * `createdAt` — answers one named 422, so a broken paging loop surfaces
 * instead of silently restarting from the first page.
 *
 * Documented exception to the AGENTS.md validator rule: this is a byte-exact
 * base64url + canonical-ISO round-trip parser, not a field-shape check — the
 * `new Date(createdAt).toISOString() === createdAt` re-encode test has no
 * decorator equivalent, so it stays handwritten with a reason.
 */
function decodeCursor(raw: string): ApprovalsCursor | undefined {
  // Byte-exact canonical form first: Node's base64url decoder silently
  // ignores `=` padding and non-alphabet bytes, so without this re-encode
  // check a padded or noise-injected cursor would decode to a valid value
  // and the pagination would silently continue from a non-canonical string.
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

/** Decodes a `before` param or lifts the named 422. */
export function parseBeforeCursor(raw: string): ApprovalsCursor {
  const cursor = decodeCursor(raw);
  if (cursor === undefined) invalid(BEFORE_CURSOR_MESSAGE);
  return cursor;
}

// --- public API ---------------------------------------------------------------------

/**
 * Parses the approval-list query. Empty params are the client's honest "no
 * filter"; an unknown status, an out-of-range limit or a `before` that is not
 * a canonical cursor is a 422, not a silent default — a paging bug must
 * surface, not hide behind a cap.
 */
export function parseApprovalsQuery(query: URLSearchParams): ApprovalsQuery {
  const get = (name: string) => query.get(name) ?? undefined;
  const parsed = parseDto(ApprovalsQueryDto, {
    status: get("status"),
    limit: get("limit"),
  });

  const beforeParam = query.get("before");
  return {
    ...(parsed.status !== undefined ? { status: parsed.status } : {}),
    ...(beforeParam !== null && beforeParam !== ""
      ? { before: parseBeforeCursor(beforeParam) }
      : {}),
    limit: parsed.limit ?? DEFAULT_APPROVALS_LIMIT,
  };
}

/** Validates the decide body: `decision` required, `note` optional and bounded. */
export function parseDecideBody(body: unknown): DecideBody {
  return parseDto(DecideBodyDto, body);
}
