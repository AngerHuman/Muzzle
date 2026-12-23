import { MEDIA_ARTIFACT_ID_RE, MEDIA_RANGE_HEADER_RE } from "@muzzle/protocol/egress-policy";
import {
  IsBoolean,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
  STRICT_VALIDATE_OPTIONS,
  ValidateBy,
  type ValidationArguments,
  Validator,
} from "@muzzle/validator";

/**
 * Control-API request DTOs. Every structured body the navigator accepts is
 * validated here (AGENTS.md: no handwritten typeof/regex/length checks).
 *
 * Decorator order is TC39 bottom-up — the decorator closest to the field runs
 * first — so base decorators (@IsString, @IsOptional) sit BELOW the constraint
 * decorators (@Matches, @MaxLength, @IsIn, @IsBoolean) they must precede, and
 * @IsOptional() sits at the very bottom so an absent field stops the chain
 * before @IsString sees it.
 */

/** Session id shape; also the /sessions/:id path-segment shape. */
export const SESSION_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
/** Navigation target: https origin (host[:port]) with optional path/query/fragment, no credentials, no whitespace. */
export const NAVIGATE_URL_RE = /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:[/?#][^\s]*)?$/;
/**
 * Aria snapshot ref, e.g. "e12". Refs inside a (cross-origin) iframe are
 * frame-qualified by Playwright ("f1e2" — frame 1, ref 2); the aria snapshot
 * of the body pierces iframe documents, so challenge widgets living in an
 * iframe (Cloudflare Turnstile) are addressable through the same ref flow.
 */
export const ARIA_REF_RE = /^(?:f[0-9]+)?e[0-9]+$/;
/** Per-session egress token: 256 bits, hex-encoded. */
export const EGRESS_TOKEN_RE = /^[0-9a-f]{64}$/;
/** Hub boot id: randomUUID() generated once per Hub process. */
export const HUB_BOOT_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export const ACT_ACTIONS = ["click", "fill", "type", "press", "click_at"] as const;
export type ActAction = (typeof ACT_ACTIONS)[number];

/**
 * Absolute cap for one `click_at` viewport coordinate (x or y): a non-negative
 * integer up to this bound. The DTO cap is only a wire-shape bound — the real
 * semantic bound is the live viewport, checked fail-closed in sessions.ts
 * act() against page.viewportSize().
 */
export const MAX_CLICK_COORD = 100_000;

/**
 * Cross-field companion rule for the act body (a @ValidateBy predicate on
 * `action`, per AGENTS.md custom predicates live in the DTO, not in an if
 * chain around it). click/fill/type/press target an aria ref (text/key
 * companions stay a runtime check in sessions.ts act(), as before); click_at
 * targets viewport coordinates instead and must not carry ref/text/key, and
 * the ref actions must not carry x/y (before click_at existed, x/y were
 * unknown keys and rejected by the strict options — this keeps that).
 * Returns true when the companion fields match the action; an unknown action
 * is left to @IsIn.
 */
function actCompanionsOk(raw: Record<string, unknown>): boolean {
  const { action, ref, text, key, x, y } = raw;
  switch (action) {
    case "click":
    case "fill":
    case "type":
    case "press":
      return ref !== undefined && x === undefined && y === undefined;
    case "click_at":
      return (
        x !== undefined &&
        y !== undefined &&
        ref === undefined &&
        text === undefined &&
        key === undefined
      );
    default:
      return true;
  }
}

export const SECRET_FIELDS = ["username", "password"] as const;
export type SecretField = (typeof SECRET_FIELDS)[number];

export class OpenSessionDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  @Matches(SESSION_ID_RE)
  @IsString()
  exclaveId: string;

  @Matches(EGRESS_TOKEN_RE)
  @IsString()
  token: string;

  @Min(0)
  @IsInt()
  grantExpiresAt: number;

  @Matches(HUB_BOOT_ID_RE)
  @IsString()
  hubBootId: string;

  @IsBoolean()
  @IsOptional()
  ignoreHTTPSErrors?: boolean;

  /**
   * Per-result size budget in bytes (Hub-derived from the ops frame cap
   * minus envelope headroom). Optional: absent means the absolute caps
   * apply (local development).
   */
  @Max(16 * 1024 * 1024)
  @Min(1)
  @IsInt()
  @IsOptional()
  maxResultBytes?: number;

  /**
   * Per-session opt-in Playwright `recordVideo` (.webm) capture (Phase 1,
   * ticket bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq).
   * Absent/false keeps the existing no-recording behavior. The recording is
   * finalized on context close and served as a `video/webm` artifact under a
   * short bounded media-retention window after close.
   */
  @IsBoolean()
  @IsOptional()
  recordVideo?: boolean;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

export class NavigateDto extends Validator {
  @Matches(NAVIGATE_URL_RE)
  @IsString()
  url: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

export class ActDto extends Validator {
  /**
   * The per-action companion rule (which of ref/text/key/x/y must be present
   * or absent) is a cross-field check, so it lives on `action` as a
   * @ValidateBy predicate over the raw object — it runs first (action is
   * declared first and abortEarly is on) and fails the body with 422 before
   * any field-level check when the companions do not match the action.
   */
  @ValidateBy({
    name: "actCompanions",
    // The second parameter matters: ValidateBy's wrapper declares two params,
    // so the engine builds the ValidationArguments (with the raw `object`).
    validator: (_value: unknown, args?: ValidationArguments) =>
      actCompanionsOk((args?.object ?? {}) as Record<string, unknown>),
    defaultMessage:
      "action companion fields are missing or conflicting: click/fill/type/press need a ref and no x/y; click_at needs x+y and no ref/text/key",
  })
  @IsIn(ACT_ACTIONS)
  @IsString()
  action: ActAction;

  /**
   * REQUIRED for click/fill/type/press (enforced by the actCompanions
   * predicate above — the runtime act() in sessions.ts refuses a missing ref
   * for those actions anyway): every ref-targeting action addresses an aria
   * ref from a previous snapshot. FORBIDDEN for click_at, which targets
   * viewport coordinates x/y instead.
   */
  @Matches(ARIA_REF_RE)
  @IsString()
  @IsOptional()
  ref?: string;

  @MaxLength(4096)
  @IsString()
  @IsOptional()
  text?: string;

  @MaxLength(64)
  @IsString()
  @IsOptional()
  key?: string;

  /**
   * Viewport pixel x coordinate for click_at (top-left origin); REQUIRED for
   * click_at, FORBIDDEN for the ref actions (enforced by actCompanions).
   * Non-negative integer bounded by MAX_CLICK_COORD — the live viewport check
   * in sessions.ts act() is the real semantic bound.
   * Decorator order is bottom-up: @IsOptional sits closest to the field so an
   * absent value short-circuits before @IsInt sees it.
   */
  @Max(MAX_CLICK_COORD)
  @Min(0)
  @IsInt()
  @IsOptional()
  x?: number;

  /** Viewport pixel y coordinate for click_at — same rules as x. */
  @Max(MAX_CLICK_COORD)
  @Min(0)
  @IsInt()
  @IsOptional()
  y?: number;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

export class FillSecretDto extends Validator {
  @MaxLength(1024)
  @IsString()
  @IsOptional()
  username?: string;

  @MaxLength(1024)
  @IsString()
  @IsOptional()
  password?: string;

  @Matches(ARIA_REF_RE)
  @IsString()
  @IsOptional()
  ref?: string;

  @IsIn(SECRET_FIELDS)
  @IsString()
  @IsOptional()
  field?: SecretField;

  /**
   * The host the Hub validated at fill time (HTTPS live page; the
   * secret's own `allowed_domains` policy is checked Hub-side). REQUIRED: the
   * navigator re-checks the live page URL against this host immediately
   * before filling (TOCTOU protection). A fill request without expectedHost
   * is rejected — the Hub must always provide it.
   * Decorator order is TC39 bottom-up: @IsString (bottom) runs first, then
   * @Matches, then @MaxLength — a non-string never reaches the regex.
   */
  @MaxLength(255)
  @Matches(/^[a-z0-9.-]+$/, "expectedHost must be a lowercase hostname")
  @IsString()
  expectedHost: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** Path-segment DTO for /sessions/:id/* routes (structured input, not a body). */
export class SessionPathDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * Artifact id path segment of the control-API artifact route
 * (GET /sessions/:sessionId/artifacts/:artifactId) — the same 128-bit hex
 * shape the ingress media path validates.
 */
export class ArtifactIdDto extends Validator {
  @Matches(MEDIA_ARTIFACT_ID_RE)
  @IsString()
  artifactId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * The optional Range header of a control-API artifact download
 * (RFC 9110, Phase 1). Charset-level shape only — the classification
 * (single/multi/satisfiable) is the shared resolveMediaRange() domain logic.
 */
export class MediaRangeHeaderDto extends Validator {
  @MaxLength(128)
  @Matches(MEDIA_RANGE_HEADER_RE, "Range must be a bytes range")
  @IsString()
  @IsOptional()
  range?: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * Body-less POST routes still run their (empty object) body through a DTO, so
 * a non-object body is rejected with 422 like any other malformed input.
 */
export class SnapshotDto extends Validator {
  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

export class ScreenshotDto extends Validator {
  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

export class CloseDto extends Validator {
  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

export class KillDto extends Validator {
  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * Hub startup stale-session revoke. The Hub calls this with the boot id
 * it just minted; the navigator closes every session registered under an
 * older boot id (their grants are invalid after a Hub restart).
 */
export class RevokeStaleDto extends Validator {
  @Matches(HUB_BOOT_ID_RE)
  @IsString()
  hubBootId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}
