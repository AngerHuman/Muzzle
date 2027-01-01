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
 * Every surface extends BrowserActInputDto (adding only its own transport
 * fields, like sessionId) and inherits the field constraints, the companion
 * rule, the single-or-batch mode rule and the STRICT unknown-key policy.
 * BrowserActFieldsDto remains the single-action contract and the batch item
 * shape. Surface-specific error wording that tests depend on lives in the
 * exported message constants below.
 *
 * Companion semantics (one rule, all surfaces):
 * - click      : ref required, no x/y (text/key are ignored companions);
 * - fill/type   : ref + text required, no x/y;
 * - press       : ref + key required, no x/y;
 * - click_at    : x + y required, no ref/text/key;
 * - drag        : from + to required (nested endpoint objects, 0.9.19), no
 *                top-level ref/text/key/x/y; every other action forbids
 *                from/to/steps.
 * The ref actions must not carry x/y (before click_at existed, x/y were
 * unknown keys and rejected by the strict options — this keeps that).
 * The navigator additionally fail-closes against the LIVE viewport in
 * sessions.ts act() — runtime domain state, not wire shape.
 */
import {
  Custom,
  IsArrayOf,
  IsBlankAsAbsent,
  IsBoolean,
  IsIn,
  IsInt,
  IsNumber,
  IsOptional,
  IsString,
  JsonSchema,
  Matches,
  Max,
  MaxLength,
  Min,
  MinLength,
  STRICT_VALIDATE_OPTIONS,
  Trim,
  Type,
  ValidateBy,
  ValidateIf,
  ValidateNested,
  type ValidationArguments,
  Validator,
} from "@muzzle/validator";

import { ID_SEGMENT_RE, NAVIGATE_URL_RE, SHA256_HEX_RE } from "./wire-shapes";

// --- 0.9.18 egress identity: shared locale/timezone validators ------------------
//
// The exclave resolves its egress region (locale/timezone) in a background
// worker and attaches the resolved values to every browser.open; the Hub and
// the navigator re-validate them at their own boundaries. The SHAPES are
// declared ONCE here as exported helpers (regex / predicate / message
// constants) — NOT as fields on a shared DTO class: the agent-facing
// BrowserOpenProfileFieldsDto must NOT carry these infrastructure fields (the
// MCP tool schema is pinned with additionalProperties: false), while the Hub's
// OpenParamsDto (egressLocale/egressTimezone), the navigator's OpenSessionDto
// (locale/timezone) and the profile meta each declare their own fields with
// these helpers, so the hops cannot drift.

/**
 * BCP-47 language-tag shape: a 2-3 letter primary language subtag followed by
 * optional 2-8 char subtags (region/script/variants) — "en-US", "pl-PL",
 * "zh-Hans-CN". Deliberately NOT the full BCP-47 grammar (no grandfathered/
 * private-use tags): the curated country->locale table only emits this shape.
 */
export const LOCALE_BCP47_RE = /^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$/;
export const MAX_LOCALE_LENGTH = 35;
export const BROWSER_LOCALE_MESSAGE =
  "locale must be a BCP-47 language tag (e.g. en-US, pl-PL, zh-Hans-CN), at most 35 chars";

export const MAX_TIMEZONE_LENGTH = 64;
export const BROWSER_TIMEZONE_MESSAGE =
  "timezone must be a valid IANA time zone name (e.g. Europe/Warsaw, America/New_York, UTC), at most 64 chars";

/**
 * IANA time zone check via the runtime's own tz database: a shape regex alone
 * would accept bogus zones ("Mars/Olympus"), so the value must be accepted by
 * Intl.DateTimeFormat. Domain-logic predicate for @Custom — not a DTO shape.
 */
export function isValidIanaTimezone(value: unknown): boolean {
  if (typeof value !== "string" || value === "") return false;
  try {
    // Throws RangeError for anything the tz database does not know.
    new Intl.DateTimeFormat(undefined, { timeZone: value });
    return true;
  } catch {
    return false;
  }
}

/** Loose IP-literal shape for the geo-JSON `ip` field (v4 dotted or v6 hex/colons). */
export const GEO_IP_RE = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:.]+)$/;
export const GEO_IP_MESSAGE = "ip must be an IPv4 or IPv6 literal";
export const GEO_COUNTRY_CODE_RE = /^[A-Za-z]{2}$/;
export const GEO_COUNTRY_CODE_MESSAGE = "country_code must be a 2-letter ISO 3166 code";

/**
 * The geo-JSON answer of the exclave worker's built-in HTTPS probe endpoints
 * (0.9.18): every endpoint returns `ip` + `timezone` (IANA) + `country_code`
 * (ISO 3166 alpha-2) in ONE response; extra endpoint-specific keys are
 * stripped (default tolerant options). Untrusted third-party input — parsed
 * through this DTO, never handwritten typeof checks (AGENTS.md).
 */
export class EgressGeoJsonDto extends Validator {
  @Matches(GEO_IP_RE, GEO_IP_MESSAGE)
  @IsString(GEO_IP_MESSAGE)
  ip: string;

  @Custom(isValidIanaTimezone, BROWSER_TIMEZONE_MESSAGE)
  @MaxLength(MAX_TIMEZONE_LENGTH, BROWSER_TIMEZONE_MESSAGE)
  @IsString(BROWSER_TIMEZONE_MESSAGE)
  timezone: string;

  @Matches(GEO_COUNTRY_CODE_RE, GEO_COUNTRY_CODE_MESSAGE)
  @IsString(GEO_COUNTRY_CODE_MESSAGE)
  country_code: string;
}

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

// --- 0.9.3 inline visual feedback (opt-in inline screenshots) ------------------

/**
 * The whitelisted `autoScreenshot` modes for `browser_open` (0.9.3).
 * `"off"` is the backward-compatible default (no automatic capture);
 * `"on_change"` attaches a bounded inline JPEG to navigate/act results
 * (deduplicated by frame hash, suppressed on sensitive pages).
 */
export const BROWSER_AUTO_SCREENSHOT_MODES = ["off", "on_change"] as const;
export type BrowserAutoScreenshotMode = (typeof BROWSER_AUTO_SCREENSHOT_MODES)[number];
export const BROWSER_AUTO_SCREENSHOT_MESSAGE = 'autoScreenshot must be one of "off", "on_change"';

/** The message every surface uses for a malformed `includeScreenshot`. */
export const BROWSER_INCLUDE_SCREENSHOT_MESSAGE = "includeScreenshot must be a boolean";

/** The `profileStatus` values a profile-bound browser.open answer carries. */
export const BROWSER_PROFILE_STATUSES = ["created", "restored"] as const;
export type BrowserProfileStatus = (typeof BROWSER_PROFILE_STATUSES)[number];

/**
 * The fill-status vocabulary of a browser fill answer (SSOT-09): "filled" —
 * at least one field was filled; "no_form" — no matching input exists on the
 * page; "challenge" — an interstitial/challenge page is showing (or could
 * not be ruled out), so a fill would be blind. One list because the Hub wire
 * DTOs, the navigator result types and the exclave client's claim reader all
 * used to redeclare it.
 */
export const BROWSER_FILL_STATUSES = ["filled", "no_form", "challenge"] as const;
export type BrowserFillStatus = (typeof BROWSER_FILL_STATUSES)[number];

/**
 * The known anti-bot interstitial kinds of a browser challenge state
 * (SSOT-09). `detected: true, kind: null` means UNVERIFIABLE (the scan could
 * not run) — fail-closed, never a false "clean"; null is a state, not a
 * kind, so it is not a member of this list.
 */
export const BROWSER_CHALLENGE_KINDS = ["cloudflare", "anubis", "generic"] as const;
export type BrowserChallengeKind = (typeof BROWSER_CHALLENGE_KINDS)[number];

// --- navigator -> Hub error-code vocabulary (SSOT, CR22-01) -------------------

/**
 * The canonical list of every structured error code that can appear in the
 * `error` field of a navigator control-API error response — the wire boundary
 * the Hub's NAVIGATOR_ERROR_CODE_MAP (server/src/features/browser/error-catalog.ts)
 * classifies exhaustively. Declared ONCE here so the producer (the navigator's
 * NavigatorError / withTimeout / ArtifactStoreError codes) and the consumer
 * (the Hub mapping table) cannot drift: a new navigator code fails compile on
 * the producer side until it is added here, and fails compile on the Hub side
 * until NAVIGATOR_ERROR_CODE_MAP classifies it.
 *
 * The list spans every code channel that reaches the Hub's `record.error`:
 * NavigatorError.code literals, withTimeout timeout codes, the reveal-scan
 * gate and drag act codes, the ProfileStoreError / ArtifactStoreError codes
 * re-thrown as NavigatorError codes, the control-API's direct error literals,
 * and the Hub-side transport codes (timeout, unreachable) the mapping table
 * already classifies. Codes the Hub does not map keep their current behavior
 * by an explicit `navigator_error` entry in the mapping table — never by
 * silence.
 */
export const NAVIGATOR_ERROR_CODES = [
  // Agent-actionable structured codes (keep their meaning through the Hub).
  "act_dialog_auto_dismissed",
  "act_fill_disabled",
  "act_fill_not_fillable",
  "act_native_control",
  "act_native_shortcut",
  // HITP Phase 1 PR 2: the operator-input gate's shortcut refusal (the
  // control API answers 422 with this code when the shared input gate
  // refuses a browser-chrome combo).
  "shortcut_blocked",
  "act_target_unresolvable",
  "act_timeout",
  "click_at_out_of_viewport",
  "drag_failed",
  "drag_out_of_viewport",
  "drag_timeout",
  "fill_cross_origin_target",
  "fill_target_unresolvable",
  "not_allowed",
  "record_video_unavailable",
  "reload_failed",
  "reload_timeout",
  "screenshot_blocked_sensitive",
  "screenshot_timeout",
  "screenshot_too_large",
  "screenshot_unmaskable",
  "snapshot_blocked_sensitive",
  "snapshot_capture_failed",
  "snapshot_not_settled",
  "snapshot_timeout",
  "snapshot_too_large",
  "snapshot_unredactable",
  // Open/lifecycle timeout codes (mapped to navigator_timeout).
  "browser_close_timeout",
  "close_lock_timeout",
  "context_close_timeout",
  "context_create_timeout",
  "launch_timeout",
  "page_create_timeout",
  "proxy_stop_timeout",
  // Launch/setup/unavailability codes.
  "launch_failed",
  "setup_failed",
  "unreachable",
  "timeout",
  // Persistent-profile codes.
  "profile_io",
  "profile_storage_disabled",
  "profile_storage_quota_exceeded",
  "profile_unrestorable",
  // Media artifact / download codes.
  "artifact_quota_exceeded",
  "artifact_too_large",
  "download_failed",
  "download_timeout",
  "download_too_large",
  // Session / grant boundary codes.
  "unknown_session",
  "grant_expired",
  "ingress_not_configured",
  // Navigator-internal codes that currently flatten to navigator_error; listed
  // so the Hub mapping classifies them explicitly instead of by silence.
  "artifact_store_unconfigured",
  "fill_timeout",
  "frame_mask_probe_timeout",
  "frame_probe_timeout",
  "navigate_timeout",
  "profile_flush_timeout",
  // Control-API direct error literals (transport-level answers).
  "bad_request",
  "media_stream_cap",
  "method_not_allowed",
  "navigator_error",
  "not_found",
  "payload_too_large",
  "unauthorized",
] as const;

export type NavigatorErrorCode = (typeof NAVIGATOR_ERROR_CODES)[number];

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

  /**
   * 0.9.3 inline visual feedback: the per-session automatic screenshot mode
   * for navigate/act ("off" default / "on_change"). "on_change" attaches a
   * bounded inline JPEG to navigate/act results unless the page is sensitive
   * (an injected password is armed — the navigator suppresses the capture
   * with screenshotOmitted "sensitive_page"). Absent lets the Hub resolve
   * the session default from its own configuration. Declared on the shared
   * base so the Hub's open params and the exclave client's tool input
   * cannot drift.
   */
  @IsIn(BROWSER_AUTO_SCREENSHOT_MODES, BROWSER_AUTO_SCREENSHOT_MESSAGE)
  @IsString(BROWSER_AUTO_SCREENSHOT_MESSAGE)
  @IsOptional()
  autoScreenshot?: BrowserAutoScreenshotMode;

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

// --- browser_navigate shared fields (SpeedUp Phase 2) --------------------------

/** The message every surface uses for a malformed navigate `url`. */
export const BROWSER_NAVIGATE_URL_MESSAGE =
  "url must be an https:// URL without credentials, IPv6 literals or control characters";

/**
 * The whitelisted `waitUntil` values for `browser_navigate`. `"load"` is the
 * backward-compatible default (Playwright's own default; every reliability /
 * error-page / Turnstile contract was verified against it). `"domcontentloaded"`
 * is the opt-in faster mode for heavy pages — it resolves when the HTML is
 * parsed, without waiting for images/fonts/trackers. `networkidle` is
 * deliberately NOT whitelisted (Playwright docs discourage it: it flakes on
 * polling/WebSocket apps).
 */
export const BROWSER_WAIT_UNTIL_VALUES = ["load", "domcontentloaded"] as const;
export type BrowserWaitUntil = (typeof BROWSER_WAIT_UNTIL_VALUES)[number];
export const BROWSER_WAIT_UNTIL_MESSAGE = 'waitUntil must be one of "load", "domcontentloaded"';

/** The message every surface uses for a malformed `includeSnapshot`. */
export const BROWSER_INCLUDE_SNAPSHOT_MESSAGE = "includeSnapshot must be a boolean";

// --- browser_snapshot shared fields (0.9.2 compact interactive-only snapshot) ---

/**
 * The whitelisted snapshot `mode` values. `"full"` is the backward-compatible
 * default (the complete redacted aria tree); `"compact"` prunes empty
 * structural wrappers, collapses single-child chains and truncates long
 * static text; `"interactive"` keeps only actionable controls plus minimal
 * named ancestor context; `"diff"` (0.9.21, opt-in) emits only the lines that
 * changed since the previous snapshot of the same session (a per-session
 * RAM-only baseline of the compact output), collapsing unchanged runs and
 * auto-falling back to `"compact"` when no usable baseline exists or the
 * diff would not save bytes. The compaction runs navigator-side on the
 * already-redacted snapshot, so every mode preserves `eN`/`fNeN` refs
 * verbatim and no security gate is skipped.
 */
export const BROWSER_SNAPSHOT_MODES = ["full", "compact", "interactive", "diff"] as const;
export type BrowserSnapshotMode = (typeof BROWSER_SNAPSHOT_MODES)[number];
export const BROWSER_SNAPSHOT_MODE_MESSAGE =
  'mode must be one of "full", "compact", "interactive", "diff"';
export const BROWSER_SNAPSHOT_MODE_INCLUDED_MESSAGE =
  'snapshotMode must be one of "full", "compact", "interactive", "diff"';

/**
 * The companion-rule failure message for `snapshotMode` on navigate/act:
 * an explicit `includeSnapshot: false` together with `snapshotMode` is
 * contradictory (the mode would have nothing to compact), so the rule fails
 * closed on that combination. A mode with the flag OMITTED is accepted and
 * normalized to `includeSnapshot: true` (see normalizeSnapshotCompanion).
 */
export const BROWSER_SNAPSHOT_MODE_REQUIRES_INCLUDE_MESSAGE =
  "snapshotMode cannot be combined with includeSnapshot: false (omit includeSnapshot or pass true)";

/** Absolute cap for the optional snapshot `maxDepth` (bounded wire shape). */
export const MAX_SNAPSHOT_DEPTH = 32;
export const BROWSER_SNAPSHOT_MAX_DEPTH_MESSAGE = `maxDepth must be an integer between 1 and ${MAX_SNAPSHOT_DEPTH}`;

/**
 * The `snapshotMode` companion rule (domain logic on top of the DTO shapes,
 * shared by every surface through the @ValidateBy below). Policy:
 * - `snapshotMode` with `includeSnapshot` OMITTED is accepted — the mode
 *   implies the snapshot, and every surface normalizes the omission to
 *   `includeSnapshot: true` via normalizeSnapshotCompanion below;
 * - `snapshotMode` with an explicit `includeSnapshot: false` is
 *   contradictory and rejected (fail-closed, consistent with the act
 *   companion rule).
 * Raw values are compared by presence only - type/shape errors are the
 * field-level decorators' job.
 */
export function snapshotModeCompanionOk(raw: Record<string, unknown>): boolean {
  return raw.snapshotMode === undefined || raw.includeSnapshot !== false;
}

/**
 * Post-validation normalization shared by every surface (the exclave
 * client's MCP tool input, the Hub's op params and the navigator's
 * control-API body): a `snapshotMode` whose `includeSnapshot` was omitted
 * implies the snapshot, so the normalized value carries
 * `includeSnapshot: true` and the mode actually reaches the capture. An
 * explicit `includeSnapshot: false` never reaches this helper (the
 * companion rule rejected it); an explicit `true` passes through unchanged.
 */
export function normalizeSnapshotCompanion<
  T extends { includeSnapshot?: boolean; snapshotMode?: BrowserSnapshotMode },
>(value: T): T {
  if (value.snapshotMode !== undefined && value.includeSnapshot === undefined) {
    return { ...value, includeSnapshot: true } as T;
  }
  return value;
}

/**
 * The companion-rule predicate over the raw object, shared by the navigate
 * and act input contracts. Raw values are compared by presence only.
 */
function snapshotModeCompanionPredicate(_value: unknown, args?: ValidationArguments): boolean {
  const raw = (args?.object ?? {}) as Record<string, unknown>;
  return snapshotModeCompanionOk(raw);
}

/**
 * The shared `browser_snapshot` fields: optional `mode` (default "full",
 * 100% backward-compatible) and optional `maxDepth` (1..32, depth pruning
 * with a truncation marker). Every surface (the exclave client's MCP tool
 * input, the Hub's `browser.snapshot` op params and the navigator's
 * control-API snapshot body) extends this class, adding only its own
 * transport fields, so the three surfaces cannot drift. STRICT options:
 * unknown keys are rejected, not stripped.
 */
export class BrowserSnapshotFieldsDto extends Validator {
  @IsIn(BROWSER_SNAPSHOT_MODES, BROWSER_SNAPSHOT_MODE_MESSAGE)
  @IsString(BROWSER_SNAPSHOT_MODE_MESSAGE)
  @IsOptional()
  mode?: BrowserSnapshotMode;

  /**
   * Optional depth cap for the emitted tree (top-level nodes are depth 1).
   * Decorator order is TC39 bottom-up: @IsOptional sits closest to the field
   * so an absent value short-circuits before @IsInt sees it.
   */
  @Max(MAX_SNAPSHOT_DEPTH, BROWSER_SNAPSHOT_MAX_DEPTH_MESSAGE)
  @Min(1, BROWSER_SNAPSHOT_MAX_DEPTH_MESSAGE)
  @IsInt(BROWSER_SNAPSHOT_MAX_DEPTH_MESSAGE)
  @IsOptional()
  maxDepth?: number;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * The shared `browser_navigate` fields: the target `url` plus the SpeedUp
 * Phase 2 options — optional `waitUntil` (default "load", backward-compatible)
 * and opt-in `includeSnapshot` (default false; when true the post-navigation
 * snapshot rides in the result, bounded by the ops frame budget, and a
 * snapshot failure never fails the navigation — the result carries a
 * structured omission reason instead) - plus the 0.9.2 optional
 * `snapshotMode` for that included capture ("full" default / "compact" /
 * "interactive"; the mode implies the snapshot — an omitted includeSnapshot
 * is normalized to true, an explicit false with the mode is rejected) - plus
 * the 0.9.3 opt-in `includeScreenshot` (a bounded inline JPEG rides in the
 * result; a capture problem never fails the navigation). Every surface (the exclave client's
 * MCP tool input, the Hub's `browser.navigate` op params and the navigator's
 * control-API navigate body) extends this class, adding only its own
 * transport fields, so the three surfaces cannot drift. STRICT options:
 * unknown keys are rejected, not stripped.
 */
export class BrowserNavigateFieldsDto extends Validator {
  @Matches(NAVIGATE_URL_RE, BROWSER_NAVIGATE_URL_MESSAGE)
  @MaxLength(2048, BROWSER_NAVIGATE_URL_MESSAGE)
  @IsString(BROWSER_NAVIGATE_URL_MESSAGE)
  url: string;

  @IsIn(BROWSER_WAIT_UNTIL_VALUES, BROWSER_WAIT_UNTIL_MESSAGE)
  @IsString(BROWSER_WAIT_UNTIL_MESSAGE)
  @IsOptional()
  waitUntil?: BrowserWaitUntil;

  @IsBoolean(BROWSER_INCLUDE_SNAPSHOT_MESSAGE)
  @IsOptional()
  includeSnapshot?: boolean;

  /**
   * 0.9.3: opt-in inline screenshot in the result (default false). When
   * true, the post-navigation capture rides in the result as a bounded
   * inline JPEG (<= 48 KiB base64, quality ladder, disclosure-protected);
   * a capture problem never fails the navigation — the result carries a
   * structured `screenshotOmitted` reason instead. Independent of
   * includeSnapshot (both may be true; the snapshot is budgeted first).
   */
  @IsBoolean(BROWSER_INCLUDE_SCREENSHOT_MESSAGE)
  @IsOptional()
  includeScreenshot?: boolean;

  /**
   * Optional snapshot mode for the includeSnapshot capture (0.9.2):
   * "full" (default), "compact" or "interactive". Companion rule: the mode
   * implies the snapshot — with includeSnapshot omitted every surface
   * normalizes it to true (normalizeSnapshotCompanion); an explicit
   * includeSnapshot: false together with the mode is contradictory and
   * rejected by the @ValidateBy predicate (top of the stack, runs last in
   * the bottom-up order) with BROWSER_SNAPSHOT_MODE_REQUIRES_INCLUDE_MESSAGE.
   * maxDepth is deliberately NOT offered here (agents needing depth limits
   * call browser_snapshot).
   */
  @ValidateBy({
    name: "snapshotModeCompanion",
    validator: snapshotModeCompanionPredicate,
    defaultMessage: BROWSER_SNAPSHOT_MODE_REQUIRES_INCLUDE_MESSAGE,
  })
  @IsIn(BROWSER_SNAPSHOT_MODES, BROWSER_SNAPSHOT_MODE_INCLUDED_MESSAGE)
  @IsString(BROWSER_SNAPSHOT_MODE_INCLUDED_MESSAGE)
  @IsOptional()
  snapshotMode?: BrowserSnapshotMode;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * The shared `browser_reload` fields (0.9.19): the SpeedUp Phase 2 navigation
 * options WITHOUT the target `url` — optional `waitUntil` (default "load"),
 * opt-in `includeSnapshot` (default false at the wire; the MCP tool layer
 * applies the navigate capture defaults), the 0.9.2 optional `snapshotMode`
 * for that included capture (same companion rule as navigate: the mode
 * implies the snapshot, an explicit includeSnapshot: false with the mode is
 * rejected) and the 0.9.3 opt-in `includeScreenshot`. Declared as its own
 * class (not a refactor of BrowserNavigateFieldsDto) so the navigate
 * contract's field order and error precedence stay byte-identical. Every
 * surface (the exclave client's MCP tool input, the Hub's `browser.reload`
 * op params and the navigator's control-API reload body) extends this class,
 * adding only its own transport fields. STRICT options: unknown keys are
 * rejected, not stripped — `url` is deliberately NOT a reload field.
 */
export class BrowserReloadFieldsDto extends Validator {
  @IsIn(BROWSER_WAIT_UNTIL_VALUES, BROWSER_WAIT_UNTIL_MESSAGE)
  @IsString(BROWSER_WAIT_UNTIL_MESSAGE)
  @IsOptional()
  waitUntil?: BrowserWaitUntil;

  @IsBoolean(BROWSER_INCLUDE_SNAPSHOT_MESSAGE)
  @IsOptional()
  includeSnapshot?: boolean;

  @IsBoolean(BROWSER_INCLUDE_SCREENSHOT_MESSAGE)
  @IsOptional()
  includeScreenshot?: boolean;

  @ValidateBy({
    name: "snapshotModeCompanion",
    validator: snapshotModeCompanionPredicate,
    defaultMessage: BROWSER_SNAPSHOT_MODE_REQUIRES_INCLUDE_MESSAGE,
  })
  @IsIn(BROWSER_SNAPSHOT_MODES, BROWSER_SNAPSHOT_MODE_INCLUDED_MESSAGE)
  @IsString(BROWSER_SNAPSHOT_MODE_INCLUDED_MESSAGE)
  @IsOptional()
  snapshotMode?: BrowserSnapshotMode;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}
export const BROWSER_ACT_ACTIONS = ["click", "fill", "type", "press", "click_at", "drag"] as const;
export type BrowserActAction = (typeof BROWSER_ACT_ACTIONS)[number];
export const BROWSER_ACT_ACTIONS_MESSAGE =
  "action must be one of click, fill, type, press, click_at, drag";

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

// --- 0.9.19 drag endpoints (browser_act action "drag") ---------------------------

/** Optional drag `steps` hint cap (wire shape); the runtime default is 8. */
export const MAX_DRAG_STEPS = 64;
export const DRAG_STEPS_MESSAGE = `steps must be an integer between 1 and ${MAX_DRAG_STEPS}`;

/**
 * The drag endpoint rule message: each `from`/`to` endpoint takes EXACTLY one
 * of `ref` (frame-qualified refs allowed) or `x`+`y` (integer viewport
 * coordinates) — mixing both in one endpoint is rejected.
 */
export const DRAG_ENDPOINT_MESSAGE =
  "drag endpoints take exactly one of ref or x+y (integer viewport coordinates)";

/** The `from` companion-rule message (required for drag, forbidden otherwise). */
export const DRAG_FROM_MESSAGE =
  "from is required for the drag action (an endpoint object with exactly one of ref or x+y) and forbidden for every other action";

/** The `to` companion-rule message (required for drag, forbidden otherwise). */
export const DRAG_TO_MESSAGE =
  "to is required for the drag action (an endpoint object with exactly one of ref or x+y) and forbidden for every other action";

/** The `steps` companion-rule message (drag-only optional hint). */
export const DRAG_STEPS_COMPANION_MESSAGE =
  "steps is an optional hint for the drag action only and forbidden for every other action";

/**
 * The drag endpoint cross-field rule (domain logic on top of the DTO shapes):
 * exactly one of `ref` or `x`+`y` per endpoint. Raw values are compared by
 * presence only — type/shape errors are the field-level decorators' job.
 */
export function dragEndpointOk(raw: Record<string, unknown>): boolean {
  const hasRef = raw.ref !== undefined;
  const hasX = raw.x !== undefined;
  const hasY = raw.y !== undefined;
  if (hasRef) return !hasX && !hasY;
  return hasX && hasY;
}

/**
 * The endpoint-rule predicate over the raw endpoint object, attached to the
 * endpoint DTO's `ref` field BELOW @IsOptional (TC39 bottom-up: it runs
 * first, unconditionally) so an empty or partial endpoint cannot
 * short-circuit the rule via an absent field.
 */
function dragEndpointPredicate(_value: unknown, args?: ValidationArguments): boolean {
  const raw = (args?.object ?? {}) as Record<string, unknown>;
  return dragEndpointOk(raw);
}

/**
 * One drag endpoint (`from` or `to`, 0.9.19): exactly one of `ref` (aria
 * snapshot ref, frame-qualified `fNeN` allowed) or `x`+`y` (integer CSS
 * viewport pixels, wire-capped at MAX_CLICK_COORD; the navigator fail-closes
 * against the live viewport at runtime). STRICT options: unknown keys are
 * rejected, not stripped.
 */
export class BrowserDragEndpointDto extends Validator {
  @JsonSchema({
    description:
      "Snapshot ref from browser_snapshot (e12, possibly frame-qualified like f1e2); exactly one of ref or x+y per endpoint",
  })
  @Matches(BROWSER_REF_RE, BROWSER_REF_MESSAGE)
  @IsString(BROWSER_REF_MESSAGE)
  @IsOptional()
  @ValidateBy({
    name: "dragEndpoint",
    validator: dragEndpointPredicate,
    defaultMessage: DRAG_ENDPOINT_MESSAGE,
  })
  ref?: string;

  @JsonSchema({
    description: "Viewport pixel x (top-left origin); exactly one of ref or x+y per endpoint",
  })
  @Max(MAX_CLICK_COORD, CLICK_COORD_MESSAGE)
  @Min(0, CLICK_COORD_MESSAGE)
  @IsInt(CLICK_COORD_MESSAGE)
  @IsOptional()
  x?: number;

  @JsonSchema({
    description: "Viewport pixel y (top-left origin); exactly one of ref or x+y per endpoint",
  })
  @Max(MAX_CLICK_COORD, CLICK_COORD_MESSAGE)
  @Min(0, CLICK_COORD_MESSAGE)
  @IsInt(CLICK_COORD_MESSAGE)
  @IsOptional()
  y?: number;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * The drag companion rule for one top-level field (`from`/`to`/`steps`),
 * shared by every surface through the @ValidateBy predicates below. Policy:
 * - action "drag": `from` and `to` are REQUIRED, `steps` optional;
 * - any other known action: all three are FORBIDDEN;
 * - action absent (single-or-batch mode decision pending): the field-level
 *   rule stays silent and the mode rule (actModeOk) reports the conflict.
 * Raw values are compared by presence only.
 */
export function dragFieldOk(raw: Record<string, unknown>, field: "from" | "to" | "steps"): boolean {
  const action = raw.action;
  if (action === "drag") return field === "steps" ? true : raw[field] !== undefined;
  if (action === undefined) return true;
  return raw[field] === undefined;
}

function dragFromPredicate(_value: unknown, args?: ValidationArguments): boolean {
  return dragFieldOk((args?.object ?? {}) as Record<string, unknown>, "from");
}

function dragToPredicate(_value: unknown, args?: ValidationArguments): boolean {
  return dragFieldOk((args?.object ?? {}) as Record<string, unknown>, "to");
}

function dragStepsPredicate(_value: unknown, args?: ValidationArguments): boolean {
  return dragFieldOk((args?.object ?? {}) as Record<string, unknown>, "steps");
}

/**
 * The companion-rule failure message. Surface tests match on its substrings
 * ("ref is required", "fill/type need ref+text", "press needs ref+key",
 * "click_at needs x+y and no ref/text/key") — keep them intact when editing.
 */
export const ACT_COMPANIONS_MESSAGE =
  "action companion fields are missing or conflicting: ref is required for click/fill/type/press (click_at takes x/y instead); fill/type need ref+text; press needs ref+key; click_at needs x+y and no ref/text/key; drag needs from+to and no top-level ref/text/key/x/y";

/**
 * The cross-field companion rule (which of ref/text/key/x/y/from/to/steps must
 * be present or absent for the action). Domain logic on top of the DTO shapes,
 * shared by every surface through BrowserActFieldsDto's @ValidateBy below. Raw
 * values are compared by presence only — type/shape errors are the field-level
 * decorators' job, so a non-string ref still fails closed there. The drag
 * endpoint objects themselves are validated as nested DTOs; this rule only
 * checks their presence.
 */
export function actCompanionsOk(
  action: unknown,
  ref: unknown,
  text: unknown,
  key: unknown,
  x: unknown,
  y: unknown,
  from?: unknown,
  to?: unknown,
  steps?: unknown,
): boolean {
  const noDragFields = from === undefined && to === undefined && steps === undefined;
  switch (action) {
    case "click":
      return ref !== undefined && x === undefined && y === undefined && noDragFields;
    case "fill":
    case "type":
      return (
        ref !== undefined &&
        text !== undefined &&
        x === undefined &&
        y === undefined &&
        noDragFields
      );
    case "press":
      return (
        ref !== undefined && key !== undefined && x === undefined && y === undefined && noDragFields
      );
    case "click_at":
      return (
        x !== undefined &&
        y !== undefined &&
        ref === undefined &&
        text === undefined &&
        key === undefined &&
        noDragFields
      );
    case "drag":
      return (
        from !== undefined &&
        to !== undefined &&
        ref === undefined &&
        text === undefined &&
        key === undefined &&
        x === undefined &&
        y === undefined
      );
    default:
      return false;
  }
}

/**
 * The shared browser_act COMPANION field constraints (ref/text/key/x/y) —
 * extracted as a base class so both the single-action contract
 * (BrowserActFieldsDto) and the single-or-batched input contract
 * (BrowserActInputDto) declare them exactly once.
 *
 * REQUIRED/FORBIDDEN per action is NOT enforced here — that is the
 * cross-field companion rule on `action` (actCompanions) in the classes
 * below, so the field itself stays optional at the shape level.
 */
export class BrowserActCompanionFieldsDto extends Validator {
  /**
   * REQUIRED for click/fill/type/press and FORBIDDEN for click_at — enforced
   * by the actCompanions predicate, so the field itself stays optional at
   * the shape level.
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

/**
 * The shared browser_act DRAG field constraints (from/to/steps, 0.9.19) —
 * extracted as a base class between BrowserActCompanionFieldsDto and the
 * single-action / single-or-batch contracts so both declare the drag fields
 * exactly once.
 *
 * REQUIRED/FORBIDDEN per action is enforced by the raw-object @ValidateBy
 * predicates placed BELOW @IsOptional on each field (TC39 bottom-up: they run
 * first, unconditionally), so an absent `from`/`to` cannot short-circuit the
 * "drag needs from+to" rule and a present `from`/`to` on a non-drag action
 * fails with the drag-specific message before the generic companion rule.
 * The endpoint objects themselves are validated as nested strict DTOs.
 */
export class BrowserActDragFieldsDto extends BrowserActCompanionFieldsDto {
  /**
   * Drag source endpoint (0.9.19): REQUIRED for drag, FORBIDDEN for every
   * other action (dragFieldOk). Nested strict endpoint DTO.
   */
  @ValidateNested({ unknownKeys: "reject" })
  @Type(() => BrowserDragEndpointDto)
  @IsOptional()
  @ValidateBy({
    name: "dragFrom",
    validator: dragFromPredicate,
    defaultMessage: DRAG_FROM_MESSAGE,
  })
  from?: BrowserDragEndpointDto;

  /** Drag destination endpoint — same rules as `from`. */
  @ValidateNested({ unknownKeys: "reject" })
  @Type(() => BrowserDragEndpointDto)
  @IsOptional()
  @ValidateBy({
    name: "dragTo",
    validator: dragToPredicate,
    defaultMessage: DRAG_TO_MESSAGE,
  })
  to?: BrowserDragEndpointDto;

  /**
   * Optional drag trajectory hint (0.9.19): integer 1..64, runtime default 8.
   * A hint only — the humanized mouse.move may not emit exactly this many
   * events; the hard bound is the operation deadline. FORBIDDEN for every
   * non-drag action (dragFieldOk).
   */
  @Max(MAX_DRAG_STEPS, DRAG_STEPS_MESSAGE)
  @Min(1, DRAG_STEPS_MESSAGE)
  @IsInt(DRAG_STEPS_MESSAGE)
  @IsOptional()
  @ValidateBy({
    name: "dragSteps",
    validator: dragStepsPredicate,
    defaultMessage: DRAG_STEPS_COMPANION_MESSAGE,
  })
  steps?: number;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * The companion-rule predicate over the raw object, shared by the
 * single-action contract and the single-or-batched input contract. Raw
 * values are compared by presence only — type/shape errors are the
 * field-level decorators' job.
 */
function actCompanionsPredicate(_value: unknown, args?: ValidationArguments): boolean {
  const raw = (args?.object ?? {}) as Record<string, unknown>;
  return actCompanionsOk(
    raw.action,
    raw.ref,
    raw.text,
    raw.key,
    raw.x,
    raw.y,
    raw.from,
    raw.to,
    raw.steps,
  );
}

/**
 * The shared SINGLE-action browser_act contract: a REQUIRED `action` plus
 * the cross-field companion rule (which of ref/text/key/x/y must be present
 * or absent for the action). This is also the item shape of a batched
 * `actions[]` array — one whitelisted action with its companions per item.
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
@JsonSchema({
  // MCP batch-item wording for the inherited drag endpoint fields (the
  // top-level browser_act wording lives on the client's ActDto override).
  fields: {
    from: { description: "Drag source endpoint (drag items only)" },
    to: { description: "Drag destination endpoint (drag items only)" },
  },
})
export class BrowserActFieldsDto extends BrowserActDragFieldsDto {
  @ValidateBy({
    name: "actCompanions",
    // The second parameter matters: ValidateBy's wrapper declares two params,
    // so the engine builds the ValidationArguments (with the raw `object`).
    validator: actCompanionsPredicate,
    defaultMessage: ACT_COMPANIONS_MESSAGE,
  })
  @IsIn(BROWSER_ACT_ACTIONS, BROWSER_ACT_ACTIONS_MESSAGE)
  @IsString(BROWSER_ACT_ACTIONS_MESSAGE)
  action: BrowserActAction;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

// --- batched actions[] on browser_act (SpeedUp Phase 2) -------------------------

/** Max actions in one batched `browser_act` call (bounded wire shape). */
export const MAX_BATCH_ACTIONS = 16;
export const ACT_BATCH_MAX_SIZE_MESSAGE = `actions must list at most ${MAX_BATCH_ACTIONS} actions`;
export const ACT_BATCH_ITEM_MESSAGE = "actions items must be action objects";

/**
 * The single-or-batch mode rule message. Surface tests match on its
 * substrings ("exactly one of", "actions") — keep them intact when editing.
 */
export const ACT_MODE_MESSAGE =
  "browser_act takes exactly one of action (a single action with its companion fields) or actions (a non-empty array of action objects); actions cannot be combined with action, ref, text, key, x, y, from, to or steps";

/**
 * The single-or-batch mode rule (domain logic on top of the DTO shapes,
 * shared by every surface through BrowserActInputDto's @ValidateBy below).
 * Exactly one of `action` / `actions` must be present; `actions` is mutually
 * exclusive with every single-action field (action/ref/text/key/x/y and the
 * 0.9.19 drag fields from/to/steps) and must be a non-empty array (the item
 * shapes themselves are @IsArrayOf's job). Raw values are compared by
 * presence only.
 */
export function actModeOk(raw: Record<string, unknown>): boolean {
  const hasAction = raw.action !== undefined;
  const hasActions = raw.actions !== undefined;
  if (hasAction === hasActions) return false; // exactly one of the two modes
  if (hasActions) {
    if (
      raw.ref !== undefined ||
      raw.text !== undefined ||
      raw.key !== undefined ||
      raw.x !== undefined ||
      raw.y !== undefined ||
      raw.from !== undefined ||
      raw.to !== undefined ||
      raw.steps !== undefined
    ) {
      return false;
    }
    if (Array.isArray(raw.actions) && raw.actions.length === 0) return false;
  }
  return true;
}

/**
 * The shared browser_act INPUT contract — either ONE single action
 * (`action` + companions, the pre-SpeedUp shape, strictly backward-compatible)
 * or a BATCH (`actions[]`, mutually exclusive with the single-action fields),
 * plus the opt-in `includeSnapshot` (default false) that makes the post-op
 * snapshot ride in the result, plus the 0.9.2 optional `snapshotMode` for
 * that included capture (the mode implies the snapshot — an omitted
 * includeSnapshot is normalized to true, an explicit false with the mode is
 * rejected),
 * plus the 0.9.3 opt-in `includeScreenshot` (one bounded inline JPEG capture
 * after the final action; a capture problem never fails the action). Every surface (the exclave client's MCP tool
 * input, the Hub's `browser.act` op params and the navigator's control-API
 * act body) extends this class, adding only its own transport fields.
 *
 * Decorator order notes (TC39 bottom-up):
 * - `action` is optional at the shape level; @IsOptional sits closest to the
 *   field so an absent action short-circuits before @IsString, and the
 *   companion predicate (top) runs only when an action is present.
 * - `actions` carries the whole-object mode rule at the BOTTOM of its
 *   decorator stack, so the rule's callback runs FIRST and unconditionally
 *   (no @IsOptional below it to stop the chain) — it reads the raw object via
 *   ValidationArguments, not the field value. @ValidateIf then skips the
 *   array shape check when `actions` is absent.
 *
 * STRICT options: unknown keys are rejected, not stripped; batch items
 * inherit the strict unknown-key policy through @IsArrayOf.
 */
export class BrowserActInputDto extends BrowserActDragFieldsDto {
  @ValidateBy({
    name: "actCompanions",
    validator: actCompanionsPredicate,
    defaultMessage: ACT_COMPANIONS_MESSAGE,
  })
  @IsIn(BROWSER_ACT_ACTIONS, BROWSER_ACT_ACTIONS_MESSAGE)
  @IsString(BROWSER_ACT_ACTIONS_MESSAGE)
  @IsOptional()
  action?: BrowserActAction;

  @IsArrayOf(() => BrowserActFieldsDto, {
    maxSize: MAX_BATCH_ACTIONS,
    maxSizeMessage: ACT_BATCH_MAX_SIZE_MESSAGE,
    nonObjectMessage: ACT_BATCH_ITEM_MESSAGE,
  })
  @ValidateIf((object) => object.actions !== undefined)
  @ValidateBy({
    name: "actMode",
    // Runs first (bottom of the stack) and unconditionally: reads the raw
    // object, not the field value, so an absent `actions` is still checked.
    validator: (_value: unknown, args?: ValidationArguments) =>
      actModeOk((args?.object ?? {}) as Record<string, unknown>),
    defaultMessage: ACT_MODE_MESSAGE,
  })
  actions?: BrowserActFieldsDto[];

  @IsBoolean(BROWSER_INCLUDE_SNAPSHOT_MESSAGE)
  @IsOptional()
  includeSnapshot?: boolean;

  /**
   * 0.9.3: opt-in inline screenshot in the result (default false). When
   * true, one bounded inline JPEG capture runs after the final action (or
   * early-stop) in both single-action and batched mode — same placement as
   * includeSnapshot. A capture problem never fails the action — the result
   * carries a structured `screenshotOmitted` reason instead. Not one of the
   * mutually-exclusive single-action fields (like includeSnapshot).
   */
  @IsBoolean(BROWSER_INCLUDE_SCREENSHOT_MESSAGE)
  @IsOptional()
  includeScreenshot?: boolean;

  /**
   * Optional snapshot mode for the includeSnapshot capture (0.9.2):
   * "full" (default), "compact" or "interactive". Same companion rule as
   * browser_navigate: the mode implies the snapshot (omitted includeSnapshot
   * is normalized to true by every surface via normalizeSnapshotCompanion;
   * an explicit includeSnapshot: false with the mode is rejected
   * fail-closed by the @ValidateBy predicate). Works in both single-action
   * and batched mode (snapshotMode is not one of the mutually-exclusive
   * single-action fields). maxDepth is deliberately NOT offered here.
   */
  @ValidateBy({
    name: "snapshotModeCompanion",
    validator: snapshotModeCompanionPredicate,
    defaultMessage: BROWSER_SNAPSHOT_MODE_REQUIRES_INCLUDE_MESSAGE,
  })
  @IsIn(BROWSER_SNAPSHOT_MODES, BROWSER_SNAPSHOT_MODE_INCLUDED_MESSAGE)
  @IsString(BROWSER_SNAPSHOT_MODE_INCLUDED_MESSAGE)
  @IsOptional()
  snapshotMode?: BrowserSnapshotMode;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

// --- HITP Phase 1: operator live view + exclusive human takeover (PR 1) --------
//
// The shared contracts the later Phase 1 PRs wire up: the agent-facing
// takeover request fields (PR 3), the navigator's operator-input / live-frame
// / takeover-state bodies (PR 2) and the binary live-frame codec (Hub relay +
// web console, PR 4). Declared ONCE here so the Hub, the navigator and the
// web console cannot drift — the same split this module already uses for
// browser_act. Every DTO is STRICT (unknown keys rejected, not stripped).
//
// The class-free takeover vocabulary (BROWSER_TAKEOVER_STATUSES /
// BrowserTakeoverStatus / BROWSER_TAKEOVER_LIMITS) is declared in the
// dependency-free ./browser-takeover module and re-exported HERE so existing
// @muzzle/protocol/browser-dto consumers stay unchanged; ./admin imports the
// status type from that pure module directly (keeping Validator subclasses
// out of the web console's typecheck program).
export {
  BROWSER_TAKEOVER_LIMITS,
  BROWSER_TAKEOVER_STATUSES,
  type BrowserTakeoverStatus,
} from "./browser-takeover";

// --- browser.request_takeover fields (PR 3 wires the op) ------------------------

/** Absolute cap for the optional takeover `reason` (bounded wire shape). */
export const BROWSER_TAKEOVER_REASON_MAX_LENGTH = 240;
export const BROWSER_TAKEOVER_REASON_MESSAGE =
  "reason must be at most 240 characters and contain no control characters";

/**
 * The takeover `reason` shape: no C0 control characters and no DEL — a reason
 * is echoed into admin events and audit metadata, so it must stay
 * single-line printable text. Matching control characters is the point.
 */
// biome-ignore lint/suspicious/noControlCharactersInRegex: matching control characters is the point — they must be rejected
export const BROWSER_TAKEOVER_REASON_RE = /^[^\x00-\x1f\x7f]*$/;

/**
 * The shared `browser.request_takeover` FIELDS: an optional `reason` (trimmed;
 * blank counts as absent; at most 240 chars; no control characters). It is a
 * "fields" DTO — PR 3 extends it with the transport fields (sessionId) the
 * way every other surface in this module does. STRICT options: unknown keys
 * are rejected, not stripped.
 *
 * Decorator order is TC39 bottom-up: @IsOptional sits closest to the field
 * (an absent value short-circuits), then @IsString, @Trim, @IsBlankAsAbsent
 * (a whitespace-only reason trims to "" and counts as absent), then the
 * @MaxLength/@Matches constraints on the trimmed value.
 */
export class BrowserRequestTakeoverFieldsDto extends Validator {
  @JsonSchema({
    description:
      "Optional human-readable reason for the takeover request (trimmed, at most 240 chars, no control characters)",
    maxLength: BROWSER_TAKEOVER_REASON_MAX_LENGTH,
    pattern: "^[^\\u0000-\\u001F\\u007F]*$",
  })
  @Matches(BROWSER_TAKEOVER_REASON_RE, BROWSER_TAKEOVER_REASON_MESSAGE)
  @MaxLength(BROWSER_TAKEOVER_REASON_MAX_LENGTH, BROWSER_TAKEOVER_REASON_MESSAGE)
  @IsBlankAsAbsent()
  @Trim()
  @IsString(BROWSER_TAKEOVER_REASON_MESSAGE)
  @IsOptional()
  reason?: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

// --- operator-input (navigator POST /sessions/:id/operator-input, PR 2) --------

/**
 * The whitelisted low-level operator input actions (HITP Phase 1). These are
 * RAW page.mouse.* / page.keyboard.* dispatches — no humanization (operator
 * input is a human at the controls; the browser_act humanized locator clicks
 * are a separate, unchanged path).
 */
export const OPERATOR_INPUT_ACTIONS = [
  "mouse_move",
  "mouse_down",
  "mouse_up",
  "click",
  "dblclick",
  "wheel",
  "key_down",
  "key_up",
  "key_press",
  "insert_text",
] as const;
export type OperatorInputAction = (typeof OPERATOR_INPUT_ACTIONS)[number];
export const OPERATOR_INPUT_ACTIONS_MESSAGE =
  "action must be one of mouse_move, mouse_down, mouse_up, click, dblclick, wheel, key_down, key_up, key_press, insert_text";

/** The whitelisted mouse buttons for operator input. */
export const OPERATOR_MOUSE_BUTTONS = ["left", "middle", "right"] as const;
export type OperatorMouseButton = (typeof OPERATOR_MOUSE_BUTTONS)[number];
export const OPERATOR_MOUSE_BUTTON_MESSAGE = 'button must be one of "left", "middle", "right"';

/**
 * Absolute cap for one operator-input viewport coordinate (x or y): a
 * wire-shape bound only — the real semantic bound is the live viewport,
 * checked fail-closed in the navigator at runtime (same split as
 * MAX_CLICK_COORD). Coordinates are CSS viewport pixels, top-left origin.
 */
export const MAX_OPERATOR_COORD = 100_000;
export const OPERATOR_COORD_MESSAGE = `x/y must be finite numbers between 0 and ${MAX_OPERATOR_COORD} (CSS viewport pixels)`;

/** Absolute cap for one wheel delta (deltaX or deltaY), symmetric. */
export const MAX_OPERATOR_WHEEL_DELTA = 10_000;
export const OPERATOR_WHEEL_DELTA_MESSAGE = `deltaX/deltaY must be finite numbers between -${MAX_OPERATOR_WHEEL_DELTA} and ${MAX_OPERATOR_WHEEL_DELTA}`;

/** operator-input `key` cap (wire shape). */
export const OPERATOR_KEY_MAX_LENGTH = 64;
export const OPERATOR_KEY_MESSAGE = `key must be a string of 1-${OPERATOR_KEY_MAX_LENGTH} characters without NUL bytes`;

/** operator-input `text` cap (wire shape). */
export const OPERATOR_TEXT_MAX_LENGTH = 512;
export const OPERATOR_TEXT_MESSAGE = `text must be a string of 1-${OPERATOR_TEXT_MAX_LENGTH} characters without NUL bytes`;

/** NUL-free key shape (the length bounds are @MinLength/@MaxLength's job). */
// biome-ignore lint/suspicious/noControlCharactersInRegex: matching the NUL byte is the point — it must be rejected
export const OPERATOR_KEY_NO_NUL_RE = /^[^\x00]+$/;
/** NUL-free text shape (the length bounds are @MinLength/@MaxLength's job). */
// biome-ignore lint/suspicious/noControlCharactersInRegex: matching the NUL byte is the point — it must be rejected
export const OPERATOR_TEXT_NO_NUL_RE = /^[^\x00]+$/;

/**
 * The companion-rule failure message. Surface tests match on its substrings
 * — keep them intact when editing.
 */
export const OPERATOR_COMPANIONS_MESSAGE =
  "action companion fields are missing or conflicting: mouse_move takes x+y only (no button/deltaX/deltaY/key/text); mouse_down/mouse_up/click/dblclick take x+y and an optional button (no deltaX/deltaY/key/text); wheel takes x+y+deltaX+deltaY (no button/key/text); key_down/key_up/key_press take key only; insert_text takes text only";

/**
 * The operator-input cross-field companion rule (which of x/y/button/
 * deltaX/deltaY/key/text must be present or absent for the action). Domain
 * logic on top of the DTO shapes, shared by every surface through
 * OperatorInputDto's @ValidateBy below. Raw values are compared by presence
 * only — type/shape errors are the field-level decorators' job.
 *
 * - mouse_move: x+y REQUIRED, button FORBIDDEN (the dispatch ignores it —
 *   a move carries no button), deltaX/deltaY/key/text FORBIDDEN;
 * - mouse_down/mouse_up/click/dblclick: x+y REQUIRED, button optional,
 *   deltaX/deltaY/key/text FORBIDDEN;
 * - wheel: x+y+deltaX+deltaY REQUIRED, button/key/text FORBIDDEN;
 * - key_down/key_up/key_press: key REQUIRED, everything else FORBIDDEN;
 * - insert_text: text REQUIRED, everything else FORBIDDEN.
 */
export function operatorCompanionsOk(
  action: unknown,
  x: unknown,
  y: unknown,
  button: unknown,
  deltaX: unknown,
  deltaY: unknown,
  key: unknown,
  text: unknown,
): boolean {
  const noWheel = deltaX === undefined && deltaY === undefined;
  const noKeyText = key === undefined && text === undefined;
  const noCoords = x === undefined && y === undefined;
  switch (action) {
    case "mouse_move":
      return x !== undefined && y !== undefined && button === undefined && noWheel && noKeyText;
    case "mouse_down":
    case "mouse_up":
    case "click":
    case "dblclick":
      return x !== undefined && y !== undefined && noWheel && noKeyText;
    case "wheel":
      return (
        x !== undefined &&
        y !== undefined &&
        deltaX !== undefined &&
        deltaY !== undefined &&
        button === undefined &&
        noKeyText
      );
    case "key_down":
    case "key_up":
    case "key_press":
      return key !== undefined && noCoords && button === undefined && noWheel && text === undefined;
    case "insert_text":
      return text !== undefined && noCoords && button === undefined && noWheel && key === undefined;
    default:
      return false;
  }
}

/**
 * The companion-rule predicate over the raw object. Raw values are compared
 * by presence only — type/shape errors are the field-level decorators' job.
 */
function operatorCompanionsPredicate(_value: unknown, args?: ValidationArguments): boolean {
  const raw = (args?.object ?? {}) as Record<string, unknown>;
  return operatorCompanionsOk(
    raw.action,
    raw.x,
    raw.y,
    raw.button,
    raw.deltaX,
    raw.deltaY,
    raw.key,
    raw.text,
  );
}

/**
 * The shared operator-input contract (HITP Phase 1 PR 1; the navigator's
 * control-API endpoint wires it in PR 2): ONE strict DTO discriminated by
 * `action` with the cross-field companion rule on top — the same style as
 * BrowserActInputDto. Every surface that accepts operator input validates
 * against this class so the Hub relay and the navigator cannot drift.
 *
 * Decorator order is TC39 bottom-up: @IsOptional sits closest to each
 * companion field so an absent value short-circuits before the shape checks,
 * and the companion predicate sits at the TOP of the `action` stack (it runs
 * last, after @IsString/@IsIn have accepted the action).
 *
 * STRICT options: unknown keys are rejected, not stripped. Coordinate bounds
 * are the wire shape; the runtime viewport bounds stay in the navigator.
 */
export class OperatorInputDto extends Validator {
  @ValidateBy({
    name: "operatorCompanions",
    validator: operatorCompanionsPredicate,
    defaultMessage: OPERATOR_COMPANIONS_MESSAGE,
  })
  @IsIn(OPERATOR_INPUT_ACTIONS, OPERATOR_INPUT_ACTIONS_MESSAGE)
  @IsString(OPERATOR_INPUT_ACTIONS_MESSAGE)
  action: OperatorInputAction;

  @JsonSchema({
    description: "CSS viewport pixel x (top-left origin); required for the mouse actions and wheel",
  })
  @Max(MAX_OPERATOR_COORD, OPERATOR_COORD_MESSAGE)
  @Min(0, OPERATOR_COORD_MESSAGE)
  @IsNumber({}, OPERATOR_COORD_MESSAGE)
  @IsOptional()
  x?: number;

  @JsonSchema({
    description: "CSS viewport pixel y (top-left origin); required for the mouse actions and wheel",
  })
  @Max(MAX_OPERATOR_COORD, OPERATOR_COORD_MESSAGE)
  @Min(0, OPERATOR_COORD_MESSAGE)
  @IsNumber({}, OPERATOR_COORD_MESSAGE)
  @IsOptional()
  y?: number;

  @JsonSchema({
    description:
      "Mouse button for mouse_down/mouse_up/click/dblclick (default left); forbidden for mouse_move/wheel/key/text",
  })
  @IsIn(OPERATOR_MOUSE_BUTTONS, OPERATOR_MOUSE_BUTTON_MESSAGE)
  @IsString(OPERATOR_MOUSE_BUTTON_MESSAGE)
  @IsOptional()
  button?: OperatorMouseButton;

  @JsonSchema({
    description: "Horizontal wheel delta; required for wheel, forbidden otherwise",
  })
  @Max(MAX_OPERATOR_WHEEL_DELTA, OPERATOR_WHEEL_DELTA_MESSAGE)
  @Min(-MAX_OPERATOR_WHEEL_DELTA, OPERATOR_WHEEL_DELTA_MESSAGE)
  @IsNumber({}, OPERATOR_WHEEL_DELTA_MESSAGE)
  @IsOptional()
  deltaX?: number;

  @JsonSchema({
    description: "Vertical wheel delta; required for wheel, forbidden otherwise",
  })
  @Max(MAX_OPERATOR_WHEEL_DELTA, OPERATOR_WHEEL_DELTA_MESSAGE)
  @Min(-MAX_OPERATOR_WHEEL_DELTA, OPERATOR_WHEEL_DELTA_MESSAGE)
  @IsNumber({}, OPERATOR_WHEEL_DELTA_MESSAGE)
  @IsOptional()
  deltaY?: number;

  @JsonSchema({
    description: "Key name for key_down/key_up/key_press (1-64 chars, no NUL); forbidden otherwise",
    minLength: 1,
    maxLength: OPERATOR_KEY_MAX_LENGTH,
    pattern: "^[^\\u0000]+$",
  })
  @Matches(OPERATOR_KEY_NO_NUL_RE, OPERATOR_KEY_MESSAGE)
  @MaxLength(OPERATOR_KEY_MAX_LENGTH, OPERATOR_KEY_MESSAGE)
  @MinLength(1, OPERATOR_KEY_MESSAGE)
  @IsString(OPERATOR_KEY_MESSAGE)
  @IsOptional()
  key?: string;

  @JsonSchema({
    description: "Text to insert for insert_text (1-512 chars, no NUL); forbidden otherwise",
    minLength: 1,
    maxLength: OPERATOR_TEXT_MAX_LENGTH,
    pattern: "^[^\\u0000]+$",
  })
  @Matches(OPERATOR_TEXT_NO_NUL_RE, OPERATOR_TEXT_MESSAGE)
  @MaxLength(OPERATOR_TEXT_MAX_LENGTH, OPERATOR_TEXT_MESSAGE)
  @MinLength(1, OPERATOR_TEXT_MESSAGE)
  @IsString(OPERATOR_TEXT_MESSAGE)
  @IsOptional()
  text?: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

// --- live-frame (navigator POST /sessions/:id/live-frame, PR 2) -----------------

/** JPEG quality bounds for a live frame (wire shape). */
export const LIVE_FRAME_QUALITY_MIN = 20;
export const LIVE_FRAME_QUALITY_MAX = 85;
/**
 * The quality applied when the request omits it (handled by the caller as
 * `value ?? LIVE_FRAME_DEFAULT_QUALITY` — @Default is deliberately NOT used,
 * per the AGENTS.md absent-case guidance).
 */
export const LIVE_FRAME_DEFAULT_QUALITY = 65;
export const LIVE_FRAME_QUALITY_MESSAGE = `quality must be an integer between ${LIVE_FRAME_QUALITY_MIN} and ${LIVE_FRAME_QUALITY_MAX}`;
export const LIVE_FRAME_LAST_SHA256_MESSAGE =
  "lastSha256 must be 64 lowercase hex characters (a sha256 digest)";

/**
 * The shared live-frame request body (HITP Phase 1 PR 1; the navigator's
 * control-API endpoint wires it in PR 2): an optional JPEG `quality`
 * (20..85; the caller applies LIVE_FRAME_DEFAULT_QUALITY when absent) and an
 * optional `lastSha256` (the digest of the last frame the requester already
 * holds — an unchanged frame answers "unchanged" instead of re-sending the
 * JPEG bytes). STRICT options: unknown keys are rejected, not stripped.
 */
export class LiveFrameDto extends Validator {
  @JsonSchema({
    description: `JPEG quality ${LIVE_FRAME_QUALITY_MIN}..${LIVE_FRAME_QUALITY_MAX}; default ${LIVE_FRAME_DEFAULT_QUALITY} when absent`,
  })
  @Max(LIVE_FRAME_QUALITY_MAX, LIVE_FRAME_QUALITY_MESSAGE)
  @Min(LIVE_FRAME_QUALITY_MIN, LIVE_FRAME_QUALITY_MESSAGE)
  @IsInt(LIVE_FRAME_QUALITY_MESSAGE)
  @IsOptional()
  quality?: number;

  @JsonSchema({
    description:
      "sha256 of the last frame the requester already holds (64 lowercase hex); omit to always receive a frame",
    pattern: "^[0-9a-f]{64}$",
  })
  @Matches(SHA256_HEX_RE, LIVE_FRAME_LAST_SHA256_MESSAGE)
  @IsString(LIVE_FRAME_LAST_SHA256_MESSAGE)
  @IsOptional()
  lastSha256?: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

// --- takeover-state (navigator POST /sessions/:id/takeover-state, PR 2) --------

export const TAKEOVER_STATE_ACTIVE_MESSAGE = "active must be a boolean";

/**
 * The shared takeover-state request body (HITP Phase 1 PR 1; the navigator's
 * control-API endpoint wires it in PR 2): `active: true` suppresses recording
 * fail-closed for the rest of the session; `active: false` releases every
 * held key/button (stuck-input release). STRICT options: unknown keys are
 * rejected, not stripped.
 */
export class TakeoverStateDto extends Validator {
  @IsBoolean(TAKEOVER_STATE_ACTIVE_MESSAGE)
  active: boolean;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

// --- binary live-frame codec (Hub relay + web console, PR 4) ---------------------
//
// Dependency-free (no Node APIs — this package stays browser-safe): a live
// frame is ONE binary WebSocket frame = a fixed 12-byte big-endian header +
// the raw JPEG bytes:
//
//   bytes 0..3   uint32  seq       (monotonic frame sequence)
//   bytes 4..5   uint16  width     (CSS px)
//   bytes 6..7   uint16  height    (CSS px)
//   bytes 8..11  uint32  reserved  (must be 0)
//   bytes 12..N  raw JPEG bytes
//
// The browser consumer parses the header via DataView and decodes
// `createImageBitmap(new Blob([buf.slice(12)], { type: "image/jpeg" }))`.

/** The fixed live-frame header size, in bytes. */
export const LIVE_FRAME_HEADER_BYTES = 12;

/** The parsed live-frame header (reserved is validated, never surfaced). */
export interface LiveFrameHeader {
  /** Monotonic frame sequence number (uint32). */
  seq: number;
  /** Frame width in CSS pixels (uint16, at least 1). */
  width: number;
  /** Frame height in CSS pixels (uint16, at least 1). */
  height: number;
}

/** The decoded live frame: the header plus the raw JPEG payload. */
export interface LiveFrame {
  header: LiveFrameHeader;
  /** The raw JPEG bytes (possibly empty for a header-only probe). */
  jpeg: Uint8Array;
}

const UINT16_MAX = 0xffff;
const UINT32_MAX = 0xffffffff;

function assertUint32(value: number, field: string): void {
  if (!Number.isInteger(value) || value < 0 || value > UINT32_MAX) {
    throw new RangeError(`live frame ${field} must be an integer between 0 and ${UINT32_MAX}`);
  }
}

function assertUint16Dimension(value: number, field: string): void {
  if (!Number.isInteger(value) || value < 1 || value > UINT16_MAX) {
    throw new RangeError(`live frame ${field} must be an integer between 1 and ${UINT16_MAX}`);
  }
}

/**
 * Encode one full live frame (header + JPEG) for a binary WebSocket send.
 * Validates the header ranges (seq uint32; width/height uint16, at least 1)
 * and always writes reserved = 0. Throws RangeError on an out-of-range
 * header — a malformed frame must never reach the wire.
 */
export function encodeLiveFrame(header: LiveFrameHeader, jpeg: Uint8Array): Uint8Array {
  assertUint32(header.seq, "seq");
  assertUint16Dimension(header.width, "width");
  assertUint16Dimension(header.height, "height");
  const frame = new Uint8Array(LIVE_FRAME_HEADER_BYTES + jpeg.length);
  const view = new DataView(frame.buffer);
  view.setUint32(0, header.seq);
  view.setUint16(4, header.width);
  view.setUint16(6, header.height);
  view.setUint32(8, 0); // reserved — must be 0
  frame.set(jpeg, LIVE_FRAME_HEADER_BYTES);
  return frame;
}

/**
 * Decode and validate the 12-byte header of a live frame (header-only
 * helper). Throws on a truncated buffer (< 12 bytes), a non-zero reserved
 * field, or a zero width/height — a malformed frame is rejected before any
 * JPEG byte is touched.
 */
export function decodeLiveFrameHeader(bytes: Uint8Array): LiveFrameHeader {
  if (bytes.length < LIVE_FRAME_HEADER_BYTES) {
    throw new Error(
      `malformed live frame: expected at least ${LIVE_FRAME_HEADER_BYTES} header bytes, got ${bytes.length}`,
    );
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const reserved = view.getUint32(8);
  if (reserved !== 0) {
    throw new Error(`malformed live frame: reserved header field must be 0, got ${reserved}`);
  }
  const header: LiveFrameHeader = {
    seq: view.getUint32(0),
    width: view.getUint16(4),
    height: view.getUint16(6),
  };
  assertUint16Dimension(header.width, "width");
  assertUint16Dimension(header.height, "height");
  return header;
}

/**
 * Decode and validate a full live frame: the header (via
 * decodeLiveFrameHeader) plus the raw JPEG payload (every byte after the
 * 12-byte header; possibly empty).
 */
export function decodeLiveFrame(bytes: Uint8Array): LiveFrame {
  const header = decodeLiveFrameHeader(bytes);
  return { header, jpeg: bytes.subarray(LIVE_FRAME_HEADER_BYTES) };
}
