/**
 * Navigator control-API wire contract: the request/response shapes the Hub
 * exchanges with the navigator, plus the @muzzle/validator DTO classes and
 * type guards that validate them (AGENTS.md: structured wire input goes
 * through Validator DTOs, never handwritten checks).
 *
 * Extracted from navigator-client.ts (ticket 8e4e5) so the transport client
 * depends on this module one-way — nothing here imports the client. Response
 * DTOs use the DEFAULT (tolerant) validate options: a newer navigator may
 * add fields this client does not know — they are stripped, not rejected,
 * so version skew stays compatible — while a malformed KNOWN field fails
 * the parse closed (malformed_response) instead of flowing on as an
 * unchecked `as T` cast. Path-segment DTOs (SessionIdPathDto,
 * ArtifactIdPathDto) use STRICT options. Decorator order and error
 * semantics are unchanged from the original definitions; navigator-client.ts
 * re-exports the public shapes so its existing import paths keep working.
 */

import {
  BROWSER_ACT_ACTIONS,
  BROWSER_CHALLENGE_KINDS,
  BROWSER_FILL_STATUSES,
  BROWSER_PROFILE_STATUSES,
  BROWSER_SNAPSHOT_MODE_MESSAGE,
  BROWSER_SNAPSHOT_MODES,
  type BrowserActAction,
  type BrowserAutoScreenshotMode,
  type BrowserChallengeKind,
  BrowserDragEndpointDto,
  type BrowserFillStatus,
  type BrowserProfileStatus,
  type BrowserSnapshotMode,
} from "@muzzle/protocol/browser-dto";
import { DownloadArtifactDescriptorDto } from "@muzzle/protocol/egress-dto";
import {
  type DownloadArtifactDescriptor,
  MEDIA_ARTIFACT_ID_RE,
  type MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import { ID_SEGMENT_RE, SHA256_HEX_RE } from "@muzzle/protocol/wire-shapes";
import {
  CoerceNumber,
  IsArrayOf,
  IsBoolean,
  IsIn,
  IsInt,
  IsNullable,
  IsNumber,
  IsOptional,
  IsString,
  Matches,
  Max,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Type,
  ValidateNested,
  Validator,
} from "@muzzle/validator";

export interface NavigatorSessionOpen {
  sessionId: string;
  exclaveId: string;
  /** Per-session 256-bit egress token (hex) from the grant. */
  token: string;
  grantExpiresAt: number;
  hubBootId: string;
  ignoreHTTPSErrors?: boolean;
  /**
   * Per-result size budget in bytes (ops frame cap minus envelope headroom)
   * the navigator enforces for snapshot/screenshot results.
   */
  maxResultBytes?: number;
  /**
   * Phase 1 opt-in: record the session with Playwright recordVideo (.webm).
   * The navigator finalizes the video on context close and returns its
   * descriptor in the close answer.
   */
  recordVideo?: boolean;
  /**
   * Phase 1 persistent profile: the Hub-minted opaque profile id. The
   * navigator stages the saved profile and launches a persistent context;
   * the agent-facing profile NAME never leaves the Hub.
   */
  profileId?: string;
  /**
   * 0.9.3: per-session automatic inline-screenshot mode for navigate/act
   * ("off" / "on_change"). Only sent when non-default (version-skew safe
   * against an older navigator's STRICT open DTO).
   */
  autoScreenshot?: BrowserAutoScreenshotMode;
  /**
   * 0.9.18: the calling exclave's resolved egress identity, per session
   * (BCP-47 locale / IANA timezone — validated by the navigator's
   * OpenSessionDto with the shared @muzzle/protocol helpers). The navigator
   * passes them to Camoucat at geoip: false; absent keeps the en-US/UTC
   * defaults and freezes nothing into a persistent profile.
   */
  locale?: string;
  timezone?: string;
}

/**
 * 0.9.3: one bounded inline JPEG attached to a navigate/act answer.
 * `bytes` is the raw JPEG byte length (metadata only — the base64 itself
 * never reaches Hub logs or audit rows).
 */
export interface NavigatorInlineScreenshot {
  imageBase64: string;
  mimeType: "image/jpeg";
  bytes: number;
}

/** 0.9.3: the structured reasons an inline screenshot can be omitted. */
export type NavigatorScreenshotOmittedReason =
  | "too_large"
  | "sensitive_page"
  | "screenshot_blocked_sensitive"
  | "screenshot_unmaskable"
  | "screenshot_timeout"
  | "screenshot_failed";

/** 0.9.3: the inline-screenshot answer fields shared by navigate/act. */
export interface NavigatorInlineScreenshotFields {
  screenshot?: NavigatorInlineScreenshot;
  screenshotOmitted?: NavigatorScreenshotOmittedReason;
  screenshotUnchanged?: boolean;
}

export interface NavigatorNavigateResult extends NavigatorInlineScreenshotFields {
  url: string;
  title: string;
  /** Challenge/interstitial state of the final page (see the navigator). */
  challenge: NavigatorChallengeState;
  /**
   * Round-5 finding 9: the HTTP status of the main-frame response, when
   * available. A 4xx/5xx error page is a successful navigation (the page
   * rendered); the status lets the agent distinguish it from a normal page.
   */
  httpStatus?: number;
  /**
   * SpeedUp Phase 2 (includeSnapshot opt-in): the bounded post-navigation
   * snapshot, present only when requested and captured within budget.
   */
  snapshot?: string;
  /**
   * SpeedUp Phase 2 (includeSnapshot opt-in): structured omission reason
   * when the requested snapshot was skipped (never a navigation failure).
   */
  snapshotOmitted?: string;
  /**
   * 0.9.21: the EFFECTIVE mode of the included snapshot — "diff" when a
   * diff was emitted, "compact" when a requested diff fell back (no usable
   * baseline or the diff would exceed the size budget), otherwise the
   * requested mode. Optional for version skew (an older navigator never
   * sends it); the Hub records the effective mode in the audit observation.
   */
  snapshotModeEffective?: BrowserSnapshotMode;
  /**
   * Navigator file download support: when the navigation triggered a file
   * download, its metadata-only descriptor (never bytes). The exclave
   * fetches the bytes separately over the direct :9444 media path.
   */
  download?: DownloadArtifactDescriptor;
}

/**
 * Challenge/interstitial recognition state, produced by the navigator's
 * in-page scan. `detected: true, kind: null` means UNVERIFIABLE (the scan
 * could not run) — fail-closed, never a false "clean".
 */
export interface NavigatorChallengeState {
  detected: boolean;
  kind: BrowserChallengeKind | null;
}

export interface NavigatorActResult extends NavigatorInlineScreenshotFields {
  url: string;
  title: string | null;
  urlChanged: boolean;
  /**
   * SpeedUp Phase 2 batch mode: per-action statuses of the executed items.
   * Absent in single-action mode (which keeps the throw-on-failure contract).
   */
  actions?: NavigatorActActionStatus[];
  /** SpeedUp Phase 2 batch mode: why the batch stopped early, when it did. */
  stoppedReason?: "error" | "dialog" | "popup";
  /** SpeedUp Phase 2 (includeSnapshot opt-in): the bounded post-op snapshot. */
  snapshot?: string;
  /** SpeedUp Phase 2 (includeSnapshot opt-in): structured omission reason. */
  snapshotOmitted?: string;
  /**
   * 0.9.21: the EFFECTIVE mode of the included snapshot — "diff" when a
   * diff was emitted, "compact" when a requested diff fell back, otherwise
   * the requested mode. Optional for version skew (an older navigator never
   * sends it); the Hub records the effective mode in the audit observation.
   */
  snapshotModeEffective?: BrowserSnapshotMode;
  /**
   * Navigator file download support: when the action triggered a file
   * download, its metadata-only descriptor (never bytes).
   */
  download?: DownloadArtifactDescriptor;
}

/** One executed item of a batched browser_act call (SpeedUp Phase 2). */
export interface NavigatorActActionStatus {
  action: BrowserActAction;
  ok: boolean;
  code?: string;
  message?: string;
}

/**
 * 0.9.19: one drag endpoint (`from` / `to`) on the navigator act body. This
 * is the SHARED @muzzle/protocol BrowserDragEndpointDto contract (STRICT;
 * exactly one of `ref` — frame-qualified `fNeN` allowed — or `x`+`y`,
 * integer viewport pixels wire-capped at MAX_CLICK_COORD; the navigator
 * fail-closes against the live viewport at runtime), declared under the
 * navigator contract's own name so the Hub client and the navigator cannot
 * drift. The Hub validates the shape with this same shared DTO at the op
 * input surface (ActParamsDto) before forwarding.
 */
export class NavigatorDragEndpointDto extends BrowserDragEndpointDto {}

/** One item of a batched browser_act actions[] array (SpeedUp Phase 2). */
export interface NavigatorActItem {
  action: BrowserActAction;
  ref?: string;
  text?: string;
  key?: string;
  /** Viewport pixel x coordinate (click_at only; the navigator bounds-checks it against the live viewport). */
  x?: number;
  /** Viewport pixel y coordinate (click_at only). */
  y?: number;
  /** 0.9.19 drag source endpoint (drag only; exactly one of ref or x+y). */
  from?: NavigatorDragEndpointDto;
  /** 0.9.19 drag destination endpoint (drag only; exactly one of ref or x+y). */
  to?: NavigatorDragEndpointDto;
  /** 0.9.19 optional drag trajectory hint, integer 1..64 (runtime default 8). */
  steps?: number;
}

export type NavigatorFillStatus = BrowserFillStatus;

export interface NavigatorFillSecretResult {
  filled: string[];
  status: NavigatorFillStatus;
  challenge?: NavigatorChallengeState;
}

export interface NavigatorAct {
  /**
   * The single action. Optional at the type level because a batched call
   * carries `actions` instead — the shared DTO (BrowserActInputDto) enforces
   * exactly-one-of on the wire.
   */
  action?: BrowserActAction;
  ref?: string;
  text?: string;
  key?: string;
  /** Viewport pixel x coordinate (click_at only; the navigator bounds-checks it against the live viewport). */
  x?: number;
  /** Viewport pixel y coordinate (click_at only). */
  y?: number;
  /** 0.9.19 drag source endpoint (drag only; exactly one of ref or x+y). */
  from?: NavigatorDragEndpointDto;
  /** 0.9.19 drag destination endpoint (drag only; exactly one of ref or x+y). */
  to?: NavigatorDragEndpointDto;
  /** 0.9.19 optional drag trajectory hint, integer 1..64 (runtime default 8). */
  steps?: number;
  /**
   * SpeedUp Phase 2: batched actions — mutually exclusive with the
   * single-action fields; executed in order, fail-fast on the first
   * error/dialog/popup.
   */
  actions?: NavigatorActItem[];
  /** SpeedUp Phase 2: opt-in post-op snapshot in the result (default false). */
  includeSnapshot?: boolean;
  /**
   * 0.9.2: optional mode for the included snapshot ("full" default /
   * "compact" / "interactive"; companion-ruled at the DTO surfaces to
   * require includeSnapshot: true).
   */
  snapshotMode?: BrowserSnapshotMode;
  /** 0.9.3: opt-in inline screenshot in the result (default false). */
  includeScreenshot?: boolean;
}

export interface NavigatorFillSecret {
  username?: string;
  password?: string;
  ref?: string;
  field?: "username" | "password";
  /**
   * The live page host the Hub validated at fill time (HTTPS, and the
   * secret's own `allowed_domains` policy in the Hub fill policy). REQUIRED:
   * the navigator re-checks the live page URL against this host immediately
   * before filling (TOCTOU protection). The navigator DTO rejects requests
   * without it.
   */
  expectedHost: string;
}

export interface NavigatorScreenshot {
  imageBase64: string;
  mimeType: string;
}

/**
 * The media artifact descriptor the navigator returns from
 * `POST /sessions/:id/screenshot-artifact` (Phase 0 binary streaming).
 * Metadata ONLY — never bytes/base64. Validated with the SHARED DTO
 * (@muzzle/protocol/egress-dto, AGENTS.md): a malformed descriptor fails the
 * op closed instead of reaching the exclave.
 */
export interface NavigatorScreenshotArtifact {
  ok: true;
  artifact: MediaArtifactDescriptor;
}

/**
 * Session id path-segment shape — the shared @muzzle/protocol/wire-shapes
 * ID_SEGMENT_RE (the navigator's SessionPathDto imports the same constant).
 * Alnum-first: a leading dot would make "."/".." valid path segments.
 * Minted session ids (bs_<uuid>) start alphanumeric.
 */
const SESSION_ID_RE = ID_SEGMENT_RE;

export class SessionIdPathDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

export class ArtifactIdPathDto extends Validator {
  @Matches(MEDIA_ARTIFACT_ID_RE)
  @IsString()
  artifactId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * The close answer's Phase 1 profile flag. Tolerant (default) options: a
 * newer navigator may add fields this client does not know; a malformed
 * profileSaved fails the parse closed.
 */
export class NavigatorCloseAnswerDto extends Validator {
  @IsBoolean()
  @IsOptional()
  profileSaved?: boolean;
}

/**
 * F14: the nested `challenge` object of a navigate/reload/snapshot/
 * fill-secret answer. `detected: true, kind: null` is the UNVERIFIABLE
 * state (the in-page scan could not run) — fail-closed, never a false
 * "clean", and VALID. Tolerant (default) options like the enclosing answer
 * DTOs: unknown keys are stripped for version skew, a malformed known
 * field fails the parse closed.
 */
class NavigatorChallengeStateDto extends Validator {
  @IsBoolean()
  detected: boolean;

  @IsIn(BROWSER_CHALLENGE_KINDS)
  @IsString()
  @IsNullable()
  kind: BrowserChallengeKind | null;
}

/**
 * F14: shared guard for the nested `challenge` object — delegates to
 * NavigatorChallengeStateDto so the guard and the answer DTOs cannot
 * drift; kept as an export for existing import paths.
 */
export function isNavigatorChallengeState(value: unknown): value is NavigatorChallengeState {
  return NavigatorChallengeStateDto.validate(value).ok;
}

/**
 * F14 response DTOs for the navigator control API. All use the DEFAULT
 * (tolerant) validate options: a newer navigator may add fields this client
 * does not know — they are stripped, not rejected, so version skew stays
 * compatible — while a malformed KNOWN field fails the parse closed
 * (malformed_response) instead of flowing on as an unchecked `as T` cast.
 */
export class NavigatorHealthDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsNumber()
  @IsOptional()
  sessions?: number;

  @IsString()
  @IsOptional()
  version?: string;
}

export class NavigatorOpenAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsString()
  sessionId: string;

  @IsIn(BROWSER_PROFILE_STATUSES)
  @IsOptional()
  profileStatus?: BrowserProfileStatus;
}

/**
 * 0.9.3: the nested inline screenshot payload of a navigate/act answer.
 * Optional for version skew — an older navigator never sends it; when
 * present it must be well-formed. Tolerant (default) options like the
 * other answer DTOs.
 */
class NavigatorInlineScreenshotDto extends Validator {
  @IsString()
  imageBase64: string;

  @IsIn(["image/jpeg"])
  @IsString()
  mimeType: "image/jpeg";

  @Min(0)
  @IsInt()
  bytes: number;
}

/** The 0.9.3 screenshotOmitted reason vocabulary (shared wire shape). */
const NAVIGATOR_SCREENSHOT_OMITTED_REASONS = [
  "too_large",
  "sensitive_page",
  "screenshot_blocked_sensitive",
  "screenshot_unmaskable",
  "screenshot_timeout",
  "screenshot_failed",
] as const;

export class NavigatorNavigateAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsString()
  url: string;

  @IsString()
  title: string;

  @IsNumber()
  @IsOptional()
  httpStatus?: number;

  // SpeedUp Phase 2 (includeSnapshot opt-in): optional for version skew — an
  // older navigator never sends these; when present they must be well-formed.
  @IsString()
  @IsOptional()
  snapshot?: string;

  @IsString()
  @IsOptional()
  snapshotOmitted?: string;

  // 0.9.21: the EFFECTIVE snapshot mode ("diff" when a diff was emitted,
  // "compact" when a requested diff fell back, otherwise the requested
  // mode) — optional for version skew; when present it must be a
  // well-formed mode.
  @IsIn(BROWSER_SNAPSHOT_MODES, BROWSER_SNAPSHOT_MODE_MESSAGE)
  @IsString()
  @IsOptional()
  snapshotModeEffective?: BrowserSnapshotMode;

  // 0.9.3 inline screenshot: optional for version skew; mutually exclusive
  // with screenshotOmitted/screenshotUnchanged by the navigator's contract.
  @ValidateNested()
  @Type(() => NavigatorInlineScreenshotDto)
  @IsOptional()
  screenshot?: NavigatorInlineScreenshot;

  @IsIn(NAVIGATOR_SCREENSHOT_OMITTED_REASONS)
  @IsString()
  @IsOptional()
  screenshotOmitted?: NavigatorScreenshotOmittedReason;

  @IsBoolean()
  @IsOptional()
  screenshotUnchanged?: boolean;
  /**
   * Navigator file download support: optional for version skew — an older
   * navigator never sends it; when present it must be a well-formed
   * descriptor (validated with the shared @muzzle/protocol/egress-dto DTO).
   * @IsOptional sits at the bottom so an absent field short-circuits before
   * the nested validation runs.
   */
  @ValidateNested()
  @Type(() => DownloadArtifactDescriptorDto)
  @IsOptional()
  download?: DownloadArtifactDescriptor;

  // F14: the challenge/interstitial state of the final page. Declared LAST
  // so a malformed known field above still reports before a malformed
  // challenge (the pre-nested-DTO precedence: enclosing parse, then the
  // challenge guard). Required — the navigator always answers it.
  @ValidateNested()
  @Type(() => NavigatorChallengeStateDto)
  challenge: NavigatorChallengeState;
}

/**
 * 0.9.19: the POST /sessions/:id/reload answer — the same NavigateResult
 * shape as the navigate answer (a reload returns the post-reload page
 * state: url/title/challenge/httpStatus plus the opt-in snapshot/screenshot
 * fields and the download descriptor). Declared as a subclass of
 * NavigatorNavigateAnswerDto so the two answer contracts cannot drift;
 * tolerant (default) options like the other answer DTOs.
 */
export class NavigatorReloadAnswerDto extends NavigatorNavigateAnswerDto {}

export class NavigatorSnapshotAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsString()
  snapshot: string;

  // 0.9.21: the EFFECTIVE mode of the returned snapshot ("diff" when a diff
  // was emitted, "compact" when a requested diff fell back, otherwise the
  // requested mode) — optional for version skew; when present it must be a
  // well-formed mode.
  @IsIn(BROWSER_SNAPSHOT_MODES, BROWSER_SNAPSHOT_MODE_MESSAGE)
  @IsString()
  @IsOptional()
  modeEffective?: BrowserSnapshotMode;

  // F14: the challenge/interstitial state of the snapshotted page.
  // Required — the navigator always answers it.
  @ValidateNested()
  @Type(() => NavigatorChallengeStateDto)
  challenge: NavigatorChallengeState;
}

export class NavigatorUrlAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsString()
  url: string;
}

/** One executed item of a batched act answer (SpeedUp Phase 2). */
class NavigatorActActionStatusDto extends Validator {
  @IsIn(BROWSER_ACT_ACTIONS)
  @IsString()
  action: BrowserActAction;

  @IsBoolean()
  ok: boolean;

  @IsString()
  @IsOptional()
  code?: string;

  @IsString()
  @IsOptional()
  message?: string;
}

export class NavigatorActAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsString()
  url: string;

  @IsString()
  @IsNullable()
  title: string | null;

  @IsBoolean()
  urlChanged: boolean;

  // SpeedUp Phase 2 batch mode: optional for version skew (single-action
  // answers never carry these); when present they must be well-formed.
  @IsArrayOf(() => NavigatorActActionStatusDto)
  @IsOptional()
  actions?: NavigatorActActionStatus[];

  @IsIn(["error", "dialog", "popup"])
  @IsString()
  @IsOptional()
  stoppedReason?: "error" | "dialog" | "popup";

  @IsString()
  @IsOptional()
  snapshot?: string;

  @IsString()
  @IsOptional()
  snapshotOmitted?: string;

  // 0.9.21: the EFFECTIVE snapshot mode ("diff" when a diff was emitted,
  // "compact" when a requested diff fell back, otherwise the requested
  // mode) — optional for version skew; when present it must be a
  // well-formed mode.
  @IsIn(BROWSER_SNAPSHOT_MODES, BROWSER_SNAPSHOT_MODE_MESSAGE)
  @IsString()
  @IsOptional()
  snapshotModeEffective?: BrowserSnapshotMode;

  // 0.9.3 inline screenshot: optional for version skew.
  @ValidateNested()
  @Type(() => NavigatorInlineScreenshotDto)
  @IsOptional()
  screenshot?: NavigatorInlineScreenshot;

  @IsIn(NAVIGATOR_SCREENSHOT_OMITTED_REASONS)
  @IsString()
  @IsOptional()
  screenshotOmitted?: NavigatorScreenshotOmittedReason;

  @IsBoolean()
  @IsOptional()
  screenshotUnchanged?: boolean;
  /**
   * Navigator file download support: optional for version skew; when
   * present it must be a well-formed descriptor (the shared
   * @muzzle/protocol/egress-dto DTO).
   */
  @ValidateNested()
  @Type(() => DownloadArtifactDescriptorDto)
  @IsOptional()
  download?: DownloadArtifactDescriptor;
}

export class NavigatorFillSecretAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsArrayOf("string")
  filled: string[];

  @IsIn(BROWSER_FILL_STATUSES)
  status: NavigatorFillStatus;

  // F14: optional for version skew — an older navigator never sends it;
  // when present it must be well-formed. @IsOptional sits at the bottom so
  // an absent field short-circuits before the nested validation runs.
  @ValidateNested()
  @Type(() => NavigatorChallengeStateDto)
  @IsOptional()
  challenge?: NavigatorChallengeState;
}

export class NavigatorScreenshotAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsString()
  imageBase64: string;

  @IsString()
  mimeType: string;
}

export class NavigatorDeletedAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsBoolean()
  deleted: boolean;
}

/**
 * Navigator file download support: the POST /sessions/:id/downloads answer —
 * the session's completed download descriptors (metadata only, chronological
 * order, oldest first). Each item is validated with the shared
 * @muzzle/protocol/egress-dto DownloadArtifactDescriptorDto.
 */
export class NavigatorDownloadsAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsArrayOf(() => DownloadArtifactDescriptorDto)
  downloads: DownloadArtifactDescriptor[];
}

export class NavigatorRemovedAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsNumber()
  removed: number;
}

export class NavigatorRevokedAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsNumber()
  revoked: number;
}

/**
 * HITP Phase 1 PR 2/3: the POST /sessions/:id/takeover-state answer —
 * `{ ok: true, active }` echoing the applied state. `active: true`
 * suppresses recording fail-closed (irreversible); `active: false` releases
 * every held key/button.
 */
export class NavigatorTakeoverStateAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsBoolean()
  active: boolean;
}

// --- live-frame / operator-input answers (HITP Phase 1 PR 2/4) ------------------

/** The suppression reasons the navigator's live-frame answer carries. */
export const LIVE_FRAME_SUPPRESSED_REASONS = ["sensitive", "unmaskable"] as const;
export type LiveFrameSuppressedReason = (typeof LIVE_FRAME_SUPPRESSED_REASONS)[number];

/** A live-frame dimension (CSS px) — the uint16 range the binary header carries. */
const LIVE_FRAME_DIMENSION_MESSAGE = "frame width/height must be an integer between 1 and 65535";

/**
 * The discriminator of the navigator's JSON live-frame answers (`unchanged`
 * vs `suppressed`; a new frame is a binary image/jpeg answer, not JSON).
 * Tolerant options like every answer DTO here.
 */
export class NavigatorLiveFrameKindDto extends Validator {
  @IsIn(["unchanged", "suppressed"])
  @IsString()
  kind: "unchanged" | "suppressed";
}

/**
 * The `unchanged` live-frame answer: the requester's lastSha256 matched the
 * current frame, so the navigator returns metadata only (zero pixel bytes).
 */
export class NavigatorLiveFrameUnchangedDto extends Validator {
  @IsIn(["unchanged"])
  @IsString()
  kind: "unchanged";

  @Matches(SHA256_HEX_RE)
  @IsString()
  sha256: string;

  @Max(65_535, LIVE_FRAME_DIMENSION_MESSAGE)
  @Min(1, LIVE_FRAME_DIMENSION_MESSAGE)
  @IsInt(LIVE_FRAME_DIMENSION_MESSAGE)
  width: number;

  @Max(65_535, LIVE_FRAME_DIMENSION_MESSAGE)
  @Min(1, LIVE_FRAME_DIMENSION_MESSAGE)
  @IsInt(LIVE_FRAME_DIMENSION_MESSAGE)
  height: number;
}

/**
 * The `suppressed` live-frame answer: the disclosure protection refused the
 * capture. The reason only — never an error, never pixels.
 */
export class NavigatorLiveFrameSuppressedDto extends Validator {
  @IsIn(["suppressed"])
  @IsString()
  kind: "suppressed";

  @IsIn(LIVE_FRAME_SUPPRESSED_REASONS)
  @IsString()
  reason: LiveFrameSuppressedReason;
}

/**
 * The X-Frame-* metadata headers of a binary (image/jpeg) live-frame answer.
 * Header values arrive as strings, so the dimensions are coerced before the
 * integer/range checks (decorator order is bottom-up: @CoerceNumber sits
 * closest to the field and runs first).
 */
export class LiveFrameHeadersDto extends Validator {
  @Matches(SHA256_HEX_RE)
  @IsString()
  sha256: string;

  @Max(65_535, LIVE_FRAME_DIMENSION_MESSAGE)
  @Min(1, LIVE_FRAME_DIMENSION_MESSAGE)
  @IsInt(LIVE_FRAME_DIMENSION_MESSAGE)
  @CoerceNumber()
  width: number;

  @Max(65_535, LIVE_FRAME_DIMENSION_MESSAGE)
  @Min(1, LIVE_FRAME_DIMENSION_MESSAGE)
  @IsInt(LIVE_FRAME_DIMENSION_MESSAGE)
  @CoerceNumber()
  height: number;
}

/** The operator-input answer (`{ ok: true }`). */
export class NavigatorOperatorInputAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;
}

/**
 * The validated result of one live-frame request (HITP Phase 1 PR 4): a new
 * binary frame (raw JPEG bytes + metadata), an `unchanged` answer (the
 * requester's digest matched — metadata only, zero pixel bytes) or a
 * `suppressed` answer (the disclosure protection refused — reason only).
 */
export type NavigatorLiveFrameResult =
  | { kind: "frame"; jpeg: Uint8Array; sha256: string; width: number; height: number }
  | { kind: "unchanged"; sha256: string; width: number; height: number }
  | { kind: "suppressed"; reason: LiveFrameSuppressedReason };

export interface NavigatorHealth {
  ok: boolean;
  sessions: number;
  version: string;
}
