/**
 * The shared `browser_act` wire contract: action whitelist, aria-ref shape,
 * click_at coordinate caps, per-field constraints and the cross-field
 * companion rule — declared ONCE here so the three validation surfaces (the
 * exclave client's MCP tool input, the Hub's `browser.act` op params and the
 * navigator's control-API act body) cannot drift apart.
 *
 * This module is deliberately SEPARATE from ./egress-policy: that module stays
 * pure and dependency-free (low-level wire constants both sides must agree
 * on), while the DTO here is structured-input validation and therefore goes
 * through @muzzle/validator (AGENTS.md) — the same split ./egress-dto uses.
 *
 * Every surface extends BrowserActFieldsDto (adding only its own transport
 * fields, like sessionId) and inherits the field constraints, the companion
 * rule and the STRICT unknown-key policy. Surface-specific error wording that
 * tests depend on lives in the exported message constants below.
 *
 * Companion semantics (one rule, all surfaces):
 * - click      : ref required, no x/y (text/key are ignored companions);
 * - fill/type   : ref + text required, no x/y;
 * - press       : ref + key required, no x/y;
 * - click_at    : x + y required, no ref/text/key.
 * The ref actions must not carry x/y (before click_at existed, x/y were
 * unknown keys and rejected by the strict options — this keeps that).
 * The navigator additionally fail-closes against the LIVE viewport in
 * sessions.ts act() — runtime domain state, not wire shape.
 */
import {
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

import { ID_SEGMENT_RE } from "./wire-shapes";

// --- persistent browser profiles (Phase 1) -------------------------------------
//
// The profile NAME is the agent-facing handle (browser.open `profile`,
// browser.profile.delete `profile`); the Hub maps it to an opaque profileId
// that alone reaches the navigator. The name shape is declared ONCE here so
// the exclave client's MCP tool input and the Hub's op params cannot drift.

/**
 * Profile name shape: 1-64 chars of letters, numbers, dots, dashes or
 * underscores, starting with a letter or number (no leading dot/dash, so a
 * name can never read as a hidden file or an option flag anywhere it is
 * echoed). Same alphabet family as the session-id shape — both are the shared
 * ID_SEGMENT_RE wire shape.
 */
export const BROWSER_PROFILE_NAME_RE = ID_SEGMENT_RE;
export const BROWSER_PROFILE_NAME_MESSAGE =
  "profile must be 1-64 chars of letters, numbers, dots, dashes or underscores, starting with a letter or number";

/** The `profileStatus` values a profile-bound browser.open answer carries. */
export const BROWSER_PROFILE_STATUSES = ["created", "restored"] as const;
export type BrowserProfileStatus = (typeof BROWSER_PROFILE_STATUSES)[number];

/**
 * The optional `profile` field of `browser.open`, shared as a base class:
 * the Hub's open params DTO and the exclave client's tool input DTO both
 * extend this class (adding only their own fields), so the name constraint
 * is enforced identically on both surfaces. STRICT options: unknown keys are
 * rejected, not stripped.
 */
export class BrowserOpenProfileFieldsDto extends Validator {
  @Matches(BROWSER_PROFILE_NAME_RE, BROWSER_PROFILE_NAME_MESSAGE)
  @IsString(BROWSER_PROFILE_NAME_MESSAGE)
  @IsOptional()
  profile?: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * The required `profile` field of `browser.profile.delete`, shared as a base
 * class the same way (Hub op params + exclave tool input).
 */
export class BrowserProfileNameFieldsDto extends Validator {
  @Matches(BROWSER_PROFILE_NAME_RE, BROWSER_PROFILE_NAME_MESSAGE)
  @IsString(BROWSER_PROFILE_NAME_MESSAGE)
  profile: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** The whitelisted browser actions — no evaluate, no selectors, no CDP. */
export const BROWSER_ACT_ACTIONS = ["click", "fill", "type", "press", "click_at"] as const;
export type BrowserActAction = (typeof BROWSER_ACT_ACTIONS)[number];
export const BROWSER_ACT_ACTIONS_MESSAGE =
  "action must be one of click, fill, type, press, click_at";

/**
 * Aria snapshot ref, e.g. "e12". Refs inside a (cross-origin) iframe are
 * frame-qualified by Playwright ("f1e2" — frame 1, ref 2); the aria snapshot
 * of the body pierces iframe documents, so challenge widgets living in an
 * iframe (Cloudflare Turnstile) are addressable through the same ref flow.
 *
 * Round-3 finding E-3 (contract documentation): MAIN-FRAME refs are not
 * guaranteed to stay bare "eN" — after navigations/reloads Playwright's
 * frame counter can qualify them too ("f1e12", "f2e12", ...), and actions
 * resolve those fine. Consumers must therefore accept the `f?eN` shape on
 * the main frame as well, not parse `^e\d+$` only. The regex below already
 * accepts both; this comment and the tool descriptions are the contract.
 */
export const BROWSER_REF_RE = /^(?:f[0-9]+)?e[0-9]+$/;
export const BROWSER_REF_MESSAGE =
  "ref must look like e12 (or f1e2 — frame-qualified; main-frame refs may also carry an fN prefix after navigations) — a snapshot ref";

/**
 * Absolute cap for one `click_at` viewport coordinate (x or y): a wire-shape
 * bound only — the real semantic bound is the live viewport, checked
 * fail-closed in the navigator's sessions.ts act() against
 * page.viewportSize().
 */
export const MAX_CLICK_COORD = 100_000;
export const CLICK_COORD_MESSAGE = `x/y must be non-negative integer viewport coordinates (0..${MAX_CLICK_COORD})`;

/** fill/type text cap (wire shape). */
export const ACT_TEXT_MAX_LENGTH = 4096;
export const ACT_TEXT_MAX_LENGTH_MESSAGE = `text must be at most ${ACT_TEXT_MAX_LENGTH} characters`;
export const ACT_TEXT_TYPE_MESSAGE = "text must be a string";

/** press key cap (wire shape). */
export const ACT_KEY_MAX_LENGTH = 64;
export const ACT_KEY_MAX_LENGTH_MESSAGE = `key must be at most ${ACT_KEY_MAX_LENGTH} characters`;
export const ACT_KEY_TYPE_MESSAGE = "key must be a string";

/**
 * The companion-rule failure message. Surface tests match on its substrings
 * ("ref is required", "fill/type need ref+text", "press needs ref+key",
 * "click_at needs x+y and no ref/text/key") — keep them intact when editing.
 */
export const ACT_COMPANIONS_MESSAGE =
  "action companion fields are missing or conflicting: ref is required for click/fill/type/press (click_at takes x/y instead); fill/type need ref+text; press needs ref+key; click_at needs x+y and no ref/text/key";

/**
 * The cross-field companion rule (which of ref/text/key/x/y must be present
 * or absent for the action). Domain logic on top of the DTO shapes, shared by
 * every surface through BrowserActFieldsDto's @ValidateBy below. Raw values
 * are compared by presence only — type/shape errors are the field-level
 * decorators' job, so a non-string ref still fails closed there.
 */
export function actCompanionsOk(
  action: unknown,
  ref: unknown,
  text: unknown,
  key: unknown,
  x: unknown,
  y: unknown,
): boolean {
  switch (action) {
    case "click":
      return ref !== undefined && x === undefined && y === undefined;
    case "fill":
    case "type":
      return ref !== undefined && text !== undefined && x === undefined && y === undefined;
    case "press":
      return ref !== undefined && key !== undefined && x === undefined && y === undefined;
    case "click_at":
      return (
        x !== undefined &&
        y !== undefined &&
        ref === undefined &&
        text === undefined &&
        key === undefined
      );
    default:
      return false;
  }
}

/**
 * The shared browser_act field constraints. Surfaces extend this class and
 * add only their own transport fields (the client and the Hub add sessionId;
 * the navigator takes the session id from the URL path).
 *
 * The companion rule lives on `action` as a @ValidateBy predicate over the
 * raw object. Decorator order is TC39 bottom-up: @IsString runs first, then
 * @IsIn, then the companion predicate — an unknown action fails on @IsIn
 * with the actions message before the companion rule sees it, and a known
 * action with missing/conflicting companions fails here with 422/bad_request
 * instead of a late runtime error.
 *
 * STRICT options: unknown keys are rejected, not stripped — a body carrying
 * fields this version does not know is malformed input, never a silently
 * partial one.
 */
export class BrowserActFieldsDto extends Validator {
  @ValidateBy({
    name: "actCompanions",
    // The second parameter matters: ValidateBy's wrapper declares two params,
    // so the engine builds the ValidationArguments (with the raw `object`).
    validator: (_value: unknown, args?: ValidationArguments) => {
      const raw = (args?.object ?? {}) as Record<string, unknown>;
      return actCompanionsOk(raw.action, raw.ref, raw.text, raw.key, raw.x, raw.y);
    },
    defaultMessage: ACT_COMPANIONS_MESSAGE,
  })
  @IsIn(BROWSER_ACT_ACTIONS, BROWSER_ACT_ACTIONS_MESSAGE)
  @IsString(BROWSER_ACT_ACTIONS_MESSAGE)
  action: BrowserActAction;

  /**
   * REQUIRED for click/fill/type/press and FORBIDDEN for click_at — enforced
   * by the actCompanions predicate above, so the field itself stays optional
   * at the shape level.
   */
  @Matches(BROWSER_REF_RE, BROWSER_REF_MESSAGE)
  @IsString(BROWSER_REF_MESSAGE)
  @IsOptional()
  ref?: string;

  /** REQUIRED for fill/type (actCompanions); ignored for click/press. */
  @MaxLength(ACT_TEXT_MAX_LENGTH, ACT_TEXT_MAX_LENGTH_MESSAGE)
  @IsString(ACT_TEXT_TYPE_MESSAGE)
  @IsOptional()
  text?: string;

  /** REQUIRED for press (actCompanions); ignored for click/fill/type. */
  @MaxLength(ACT_KEY_MAX_LENGTH, ACT_KEY_MAX_LENGTH_MESSAGE)
  @IsString(ACT_KEY_TYPE_MESSAGE)
  @IsOptional()
  key?: string;

  /**
   * Viewport pixel x coordinate for click_at (top-left origin); REQUIRED for
   * click_at, FORBIDDEN for the ref actions (actCompanions). Non-negative
   * integer bounded by MAX_CLICK_COORD — the live viewport check in the
   * navigator's sessions.ts act() is the real semantic bound.
   * Decorator order is bottom-up: @IsOptional sits closest to the field so an
   * absent value short-circuits before @IsInt sees it.
   */
  @Max(MAX_CLICK_COORD, CLICK_COORD_MESSAGE)
  @Min(0, CLICK_COORD_MESSAGE)
  @IsInt(CLICK_COORD_MESSAGE)
  @IsOptional()
  x?: number;

  /** Viewport pixel y coordinate for click_at — same rules as x. */
  @Max(MAX_CLICK_COORD, CLICK_COORD_MESSAGE)
  @Min(0, CLICK_COORD_MESSAGE)
  @IsInt(CLICK_COORD_MESSAGE)
  @IsOptional()
  y?: number;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}
