import {
  BROWSER_AUTO_SCREENSHOT_MESSAGE,
  BROWSER_AUTO_SCREENSHOT_MODES,
  BROWSER_LOCALE_MESSAGE,
  BROWSER_REF_RE,
  BROWSER_TIMEZONE_MESSAGE,
  BrowserActInputDto,
  type BrowserAutoScreenshotMode,
  BrowserNavigateFieldsDto,
  BrowserReloadFieldsDto,
  BrowserSnapshotFieldsDto,
  isValidIanaTimezone,
  LOCALE_BCP47_RE,
  MAX_LOCALE_LENGTH,
  MAX_TIMEZONE_LENGTH,
} from "@muzzle/protocol/browser-dto";
import { EgressGrantIdentityDto } from "@muzzle/protocol/egress-dto";
import { MEDIA_ARTIFACT_ID_RE } from "@muzzle/protocol/egress-policy";
import {
  ID_SEGMENT_RE,
  SHA256_HEX_RE,
  NAVIGATE_URL_RE as SHARED_NAVIGATE_URL_RE,
  UUID_RE,
} from "@muzzle/protocol/wire-shapes";
import {
  Custom,
  IsArrayOf,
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
 *
 * The browser_act body (ActDto) is NOT declared here: it extends the shared
 * @muzzle/protocol/browser-dto contract (action whitelist, ref shape,
 * coordinate caps, field constraints and the companion rule), so the
 * navigator cannot drift from the Hub's op params and the exclave client's
 * tool input. The optional Range header is likewise the shared
 * @muzzle/protocol/egress-dto MediaRangeHeaderDto.
 */

/**
 * Session id shape; also the /sessions/:id path-segment shape and the
 * exclaveId shape. MUST start with an alphanumeric: a leading dot would
 * make ".", ".." or ".staging" valid ids, and the profile store joins ids
 * into filesystem paths for rmSync (arbitrary directory deletion). This is
 * the shared @muzzle/protocol/wire-shapes ID_SEGMENT_RE — the Hub ops DTOs,
 * the exclave client and the profile store import the same constant.
 * Minted ids (bs_<uuid>, ex_<hex>) all start alphanumeric.
 */
export const SESSION_ID_RE = ID_SEGMENT_RE;
/** Navigation target: https origin (host[:port]) with optional path/query/fragment; no credentials, whitespace, C0 controls or DEL (WHATWG URL parsing would silently strip them). The shared @muzzle/protocol/wire-shapes NAVIGATE_URL_RE — the Hub op params and the exclave client tool import the same constant. */
export const NAVIGATE_URL_RE = SHARED_NAVIGATE_URL_RE;
/** Per-session egress token: 256 bits, hex-encoded (the shared SHA256_HEX_RE wire shape). */
export const EGRESS_TOKEN_RE = SHA256_HEX_RE;
/** Hub boot id: randomUUID() generated once per Hub process (the shared UUID_RE wire shape). */
export const HUB_BOOT_ID_RE = UUID_RE;
/** Profile id path segment (Hub-minted opaque id, e.g. bp_<uuid>; the shared ID_SEGMENT_RE wire shape, alnum-first — see SESSION_ID_RE). */
export const PROFILE_ID_RE = ID_SEGMENT_RE;

/** The shared browser_act action union (re-exported for local consumers). */
export type { BrowserActAction as ActAction } from "@muzzle/protocol/browser-dto";

export const SECRET_FIELDS = ["username", "password"] as const;
export type SecretField = (typeof SECRET_FIELDS)[number];

/**
 * The control-API open-session body. The grant identity fields
 * (sessionId/exclaveId/token/grantExpiresAt/hubBootId) are INHERITED from
 * the shared @muzzle/protocol/egress-dto EgressGrantIdentityDto (SSOT F04)
 * — the same shapes the exclave client's grant parser enforces, so the
 * navigator cannot drift from the Hub's open call. The navigator IS the
 * egress ingress, so no ingressHost/ingressPort/ingressSpkiPins/
 * allowedPorts ride this body (they would be rejected as unknown keys).
 * Only the navigator transport-specific optional open fields stay local.
 * sessionId keeps its exact current contract: it arrives in this body,
 * supplied by the caller (the Hub's openSession POST /sessions).
 */
export class OpenSessionDto extends EgressGrantIdentityDto {
  @IsBoolean()
  @IsOptional()
  ignoreHTTPSErrors?: boolean;

  /**
   * 0.9.3: per-session automatic inline-screenshot mode for navigate/act
   * ("off" default / "on_change"). The Hub resolves its configured default
   * (MUZZLE_BROWSER_AUTO_SCREENSHOT) when the agent's browser_open omits
   * the field; absent here means "off". fill_secret never captures.
   */
  @IsIn(BROWSER_AUTO_SCREENSHOT_MODES, BROWSER_AUTO_SCREENSHOT_MESSAGE)
  @IsString(BROWSER_AUTO_SCREENSHOT_MESSAGE)
  @IsOptional()
  autoScreenshot?: BrowserAutoScreenshotMode;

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

  /**
   * Phase 1 persistent profile: the Hub-minted opaque profile id. When
   * present, the session stages the saved profile into
   * .staging/<sessionId> and launches a PERSISTENT context there; a normal
   * close saves it back. Absent keeps the existing ephemeral behavior.
   * The navigator fails closed with profile_storage_disabled when no
   * profile volume is configured (NAVIGATOR_PROFILES_DIR unset).
   */
  @Matches(PROFILE_ID_RE)
  @IsString()
  @IsOptional()
  profileId?: string;

  /**
   * 0.9.18 egress identity: the calling exclave's resolved BCP-47 locale for
   * THIS session (one navigator serves many exclaves in different regions,
   * so these are per-session, never navigator-global). Passed to Camoucat at
   * geoip: false as `locale`; on a restored persistent profile the profile's
   * own frozen meta.json value wins over this incoming one. Absent keeps the
   * Camoucat en-US default. Validated with the shared @muzzle/protocol
   * helpers so a malformed value is refused HERE (422), never surfacing as a
   * camoucore launch_failed.
   */
  @Matches(LOCALE_BCP47_RE, BROWSER_LOCALE_MESSAGE)
  @MaxLength(MAX_LOCALE_LENGTH, BROWSER_LOCALE_MESSAGE)
  @IsString(BROWSER_LOCALE_MESSAGE)
  @IsOptional()
  locale?: string;

  /**
   * 0.9.18 egress identity: the calling exclave's resolved IANA timezone for
   * THIS session, passed to Camoucat at geoip: false as
   * `config: { timezone }`. Same restore-precedence and absent-semantics as
   * `locale` above. Validated as a real IANA zone via Intl.DateTimeFormat
   * (the shared helper) — a shape regex alone would accept "Mars/Olympus".
   */
  @Custom(isValidIanaTimezone, BROWSER_TIMEZONE_MESSAGE)
  @MaxLength(MAX_TIMEZONE_LENGTH, BROWSER_TIMEZONE_MESSAGE)
  @IsString(BROWSER_TIMEZONE_MESSAGE)
  @IsOptional()
  timezone?: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * The control-API navigate body: the SHARED browser_navigate contract
 * (@muzzle/protocol/browser-dto BrowserNavigateFieldsDto — the https URL
 * shape plus the SpeedUp Phase 2 options: optional waitUntil
 * ("load" default / "domcontentloaded" opt-in) and opt-in includeSnapshot),
 * so the navigator cannot drift from the Hub's op params and the exclave
 * client's tool input. No local fields: the session id comes from the URL
 * path.
 */
export class NavigateDto extends BrowserNavigateFieldsDto {}

/**
 * The control-API reload body (0.9.19): the SHARED browser_reload contract
 * (@muzzle/protocol/browser-dto BrowserReloadFieldsDto — optional waitUntil,
 * opt-in includeSnapshot/includeScreenshot and the snapshotMode companion
 * rule, WITHOUT the target url), so the navigator cannot drift from the
 * Hub's op params and the exclave client's tool input. STRICT options:
 * unknown keys are rejected, not stripped — `url` is deliberately NOT a
 * reload field (reload reloads the CURRENT document in place). No local
 * fields: the session id comes from the URL path.
 */
export class ReloadDto extends BrowserReloadFieldsDto {}

/**
 * The control-API snapshot body (0.9.2): the SHARED browser_snapshot contract
 * (@muzzle/protocol/browser-dto BrowserSnapshotFieldsDto - optional `mode`
 * ("full" default / "compact" / "interactive") and optional `maxDepth`
 * 1..32), so the navigator cannot drift from the Hub's op params and the
 * exclave client's tool input. `{}` remains valid (the backward-compatible
 * "full" default). No local fields: the session id comes from the URL path.
 */
export class SnapshotDto extends BrowserSnapshotFieldsDto {}

/**
 * The control-API act body: the SHARED browser_act contract
 * (@muzzle/protocol/browser-dto BrowserActInputDto — action whitelist,
 * aria-ref shape, click_at coordinate caps, text/key length caps, the
 * cross-field companion rule, the single-or-batch mode rule for actions []
 * and the opt-in includeSnapshot), enforced here at the DTO so a companion
 * or mode violation fails with 422 instead of a late runtime error. The
 * live-viewport bound stays a runtime domain check in sessions.ts act().
 * No local fields: the session id comes from the URL path.
 */
export class ActDto extends BrowserActInputDto {}

/**
 * HITP Phase 1 PR 2 bodies — the SHARED @muzzle/protocol/browser-dto
 * contracts, re-exported unchanged (no local fields: the session id comes
 * from the URL path) so the navigator cannot drift from the Hub relay and
 * the web console:
 * - LiveFrameDto: POST /sessions/:id/live-frame — optional quality
 *   (20..85; the service applies LIVE_FRAME_DEFAULT_QUALITY when absent)
 *   and optional lastSha256 (the dedup baseline; {} is valid — every field
 *   is optional).
 * - OperatorInputDto: POST /sessions/:id/operator-input — one strict
 *   action-discriminated low-level input with the cross-field companion
 *   rule.
 * - TakeoverStateDto: POST /sessions/:id/takeover-state — { active: boolean }.
 */
export {
  LiveFrameDto,
  OperatorInputDto,
  TakeoverStateDto,
} from "@muzzle/protocol/browser-dto";

export class FillSecretDto extends Validator {
  @MaxLength(1024)
  @IsString()
  @IsOptional()
  username?: string;

  @MaxLength(1024)
  @IsString()
  @IsOptional()
  password?: string;

  @Matches(BROWSER_REF_RE)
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
 * Body-less POST routes still run their (empty object) body through a DTO, so
 * a non-object body is rejected with 422 like any other malformed input.
 * One shared class for the body-less routes (screenshot, screenshot-artifact,
 * close, kill, url) - the copies this replaces were identical. (snapshot has
 * its own SnapshotDto since 0.9.2: it carries the optional mode/maxDepth.)
 */
export class EmptyBodyDto extends Validator {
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

/**
 * Phase 1 persistent-profile close body. `saveProfile` is FAIL-CLOSED:
 * absent reads as false (no save) — only an explicit true commits a
 * profile-bound session's staging dir back to its saved profile. The Hub
 * always sends an explicit value (true only for the agent's browser.close;
 * false for every forced path), so an absent flag means a caller that did
 * not ask for a save.
 */
export class CloseSessionDto extends Validator {
  @IsBoolean()
  @IsOptional()
  saveProfile?: boolean;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** Path-segment DTO for DELETE /profiles/:id (structured input, not a body). */
export class ProfilePathDto extends Validator {
  @Matches(PROFILE_ID_RE)
  @IsString()
  profileId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * Hub startup orphan GC: the live profile id list the Hub's registry holds.
 * The navigator deletes every saved profile NOT in the list and wipes
 * .staging leftovers (crash remnants) — but never a live or in-flight
 * session's staging dir or profile (gcSavedProfiles passes those through).
 * Strict: unknown keys rejected.
 * Every item must be a well-formed profile id (the store re-validates
 * defensively too) and the list is size-capped.
 */
function keepProfileIdsWellFormed(value: unknown): boolean | string {
  if (!Array.isArray(value)) return true; // array shape owned by @IsArrayOf
  for (const id of value) {
    if (typeof id !== "string" || !PROFILE_ID_RE.test(id)) {
      return "keepProfileIds items must be profile ids (1-64 chars of letters, numbers, dots, dashes or underscores, starting with a letter or number)";
    }
  }
  return true;
}

export class GcProfilesDto extends Validator {
  @Custom(keepProfileIdsWellFormed)
  @IsArrayOf("string", {
    maxSize: 10_000,
    maxSizeMessage: "keepProfileIds must list at most 10000 profile ids",
    itemMessage: "keepProfileIds items must be profile id strings",
  })
  keepProfileIds: string[];

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}
