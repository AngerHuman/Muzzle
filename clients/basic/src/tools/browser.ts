/**
 * Browser tools — the MCP face of the action-only `browser.*` ops plane
 * (`docs/design/navigator.md`).
 *
 * Thirteen tools: twelve wrap the twelve Hub ops one-to-one, and
 * `browser_download_save` is client-local (no Hub op — the downloaded bytes
 * move over the direct :9444 media path, never through the Hub). The Hub owns
 * the session lifecycle, target URL shape (HTTPS scheme) and the secret
 * resolution (local vault or external provider); the exclave policy dialer
 * is the single owner of port 443 + SSRF/public-IP enforcement on every
 * CONNECT; the navigator only ever
 * receives the fields a fill needs. The tools themselves ride the same mTLS
 * ops plane as the secrets tools — the only client->navigator traffic in the
 * whole client is the egress DATA path: after `browser.open` the EgressManager
 * dials the navigator ingress (:9444) directly with the grant (per-stream
 * TLS, READY pool); no control op ever goes there.
 *
 * Fail-closed listing: the tools are always present in `tools/list` (the
 * catalog is static, like `sudo_exec` on Linux). A Hub that did not advertise
 * the browser.* capabilities rejects the call locally before any round-trip;
 * a Hub with the feature disabled answers `browser_disabled`. No tool exists
 * for cookies, CDP, evaluate, network interception, file:// or arbitrary
 * selectors — the whitelist is the product.
 *
 * Input validation goes through @muzzle/validator DTOs (AGENTS.md); the Hub
 * re-validates everything, so a client-side miss is a bad_request, never a
 * policy bypass.
 */

import {
  BROWSER_PROFILE_NAME_MESSAGE,
  BROWSER_REF_MESSAGE,
  BROWSER_REF_RE,
  BrowserActInputDto,
  BrowserNavigateFieldsDto,
  BrowserOpenProfileFieldsDto,
  BrowserProfileNameFieldsDto,
  BrowserReloadFieldsDto,
  BrowserRequestTakeoverFieldsDto,
  BrowserSnapshotFieldsDto,
  type BrowserSnapshotMode,
  MAX_DRAG_STEPS,
  normalizeSnapshotCompanion,
} from "@muzzle/protocol/browser-dto";
import {
  type DownloadArtifactDescriptor,
  MEDIA_ARTIFACT_ID_RE,
} from "@muzzle/protocol/egress-policy";
import { isRecord } from "@muzzle/protocol/guards";
import { KEY_RE, MAX_KEY_LENGTH } from "@muzzle/protocol/vocabulary";
import { ID_SEGMENT_RE } from "@muzzle/protocol/wire-shapes";
import {
  type CompileOptions,
  Custom,
  IsBoolean,
  IsIn,
  IsOptional,
  IsString,
  isAbsolutePath,
  JsonSchema,
  Matches,
  MaxLength,
  STRICT_VALIDATE_OPTIONS,
  Validator,
  type ValidatorClass,
} from "@muzzle/validator";
import type {
  BrowserActActionItem,
  BrowserAction,
  BrowserCloseResult,
  BrowserDownloadSaveResult,
  BrowserDragEndpoint,
  BrowserOpenResult,
  BrowserProfilesListResult,
  BrowserRequestTakeoverResult,
  BrowserScreenshotResult,
  BrowserSnapshotResult,
} from "../api";
import { type Api, isWaitingHumanResult } from "../api";
import {
  DEST_PATH_MAX_LENGTH,
  isConfinedDownloadDestShape,
  NO_CONTROL_RE,
} from "../api/download-root";
import { MCP_CONTENT_KEY } from "../mcp";
import { Tool } from ".";
import {
  claimOperationOnce,
  INLINE_APPROVAL_WAIT_MS,
  type InlineWaitOptions,
  type OperationContinuation,
  type OperationContinuationRegistry,
  operationConsumedResult,
  operationTerminalResult,
  readBrowserTakeoverClaim,
  readSecretBrowserClaim,
  waitInlineForOperation,
} from "./operations";

// --- shared DTO shapes (the Hub's op param DTOs import the same wire shapes) ---
//
// The browser_act contract itself (action whitelist, ref shape, coordinate
// caps, text/key caps, the companion rule, the single-or-batch mode rule and
// includeSnapshot) is NOT declared here: ActDto extends the shared
// @muzzle/protocol/browser-dto BrowserActInputDto, the same contract the
// Hub's browser.act op params and the navigator's control-API act body
// validate against, so the three surfaces cannot drift. The navigate url
// shape likewise lives in the shared BrowserNavigateFieldsDto.

// The shared @muzzle/protocol/wire-shapes ID_SEGMENT_RE — the navigator's
// SESSION_ID_RE and the Hub ops DTOs import the same constant.
const SESSION_ID_RE = ID_SEGMENT_RE;
const SESSION_ID_MESSAGE =
  "sessionId must be 1-64 chars of letters, numbers, dots, dashes or underscores, starting with a letter or number";
const SECRET_KEY_MESSAGE = `secretKey must be 1-${MAX_KEY_LENGTH} chars of letters, numbers, dots, dashes or underscores`;

const ROOT_MESSAGE = "arguments must be an object";

/**
 * The strict validate options shared by every browser tool input DTO
 * (CR16-02): unknown keys are rejected — a typo must fail loudly, never
 * silently change policy — and a non-object root answers the MCP wording.
 * One constant so the DTOs cannot drift apart.
 */
const BROWSER_VALIDATE_OPTIONS: CompileOptions = {
  ...STRICT_VALIDATE_OPTIONS,
  rootMessage: ROOT_MESSAGE,
};

@JsonSchema({
  note: "Strict DTO (SessionIdDto): unknown keys and malformed sessionId are rejected.",
})
export class SessionIdDto extends Validator {
  @JsonSchema({ description: "Session id from browser_open" })
  @Matches(SESSION_ID_RE, SESSION_ID_MESSAGE)
  @IsString(SESSION_ID_MESSAGE)
  sessionId: string;

  static override readonly validateOptions: CompileOptions = BROWSER_VALIDATE_OPTIONS;
}

@JsonSchema({
  fields: {
    sessionId: { description: "Session id from browser_open" },
    url: { description: "https:// URL to navigate to" },
    waitUntil: {
      description:
        'Optional wait condition: "load" (default) or "domcontentloaded" (faster on heavy pages — resolves when the HTML is parsed)',
    },
    includeSnapshot: {
      description:
        'Optional (default true with snapshotMode "compact" when both includeSnapshot and includeScreenshot are omitted): the post-navigation aria snapshot rides in the result so refs arrive in the same round-trip — opt out with includeSnapshot: false (zero snapshot overhead). includeScreenshot: true suppresses the default snapshot unless includeSnapshot: true is passed explicitly; snapshotMode alone implies includeSnapshot. If the capture fails, the result carries snapshotOmitted with a reason code (snapshot_too_large / snapshot_timeout / snapshot_blocked_sensitive / snapshot_unredactable / snapshot_not_settled / snapshot_capture_failed / snapshot_failed) instead of failing the navigation',
    },
    snapshotMode: {
      description:
        'Optional mode for the included snapshot: "compact" (the default for both the default capture and an explicit includeSnapshot: true), "interactive", "full" or "diff" (0.9.21 opt-in: only the lines changed since the previous snapshot in this session, auto-falling back to "compact" when no baseline exists or the diff would not save bytes) — same values as the standalone browser_snapshot mode parameter (maxDepth is standalone-only). The inline snapshot is capped at ~128 KiB (the standalone browser_snapshot gets the full ~256 KiB result budget); "compact"/"interactive" fit large pages to that cap, truncating the tail with an explicit \'- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]\' marker when needed (refs and challenge iframes preserved); "full" gives the complete tree or fails with snapshot_too_large. Implies includeSnapshot when omitted; rejects an explicit includeSnapshot: false',
    },
    includeScreenshot: {
      description:
        "Optional (default false): also attach a bounded inline JPEG (<= 96 KiB base64, password inputs masked) as an image content block — a one-round-trip visual check that suppresses the default compact snapshot unless includeSnapshot: true is passed explicitly. Never fails the navigation — screenshotOmitted carries a reason code (too_large / sensitive_page / screenshot_blocked_sensitive / screenshot_unmaskable / screenshot_timeout / screenshot_failed)",
    },
  },
  note: "Strict DTO over the shared BrowserNavigateFieldsDto: unknown keys rejected; the snapshotMode companion rule (an explicit includeSnapshot:false with a mode) is rejected by the shared DTO. The compact-snapshot default (0.9.13) is resolved in the tool's execute() on the MCP client layer only — the DTO and the Hub/Navigator wire contract keep includeSnapshot opt-in.",
})
export class NavigateDto extends BrowserNavigateFieldsDto {
  @Matches(SESSION_ID_RE, SESSION_ID_MESSAGE)
  @IsString(SESSION_ID_MESSAGE)
  sessionId: string;

  static override readonly validateOptions: CompileOptions = BROWSER_VALIDATE_OPTIONS;
}

/**
 * `browser_reload` input (0.9.19): the SHARED browser_reload contract
 * (@muzzle/protocol/browser-dto BrowserReloadFieldsDto — the SpeedUp Phase 2
 * navigation options WITHOUT a target `url`: optional `waitUntil`, opt-in
 * `includeSnapshot`, the 0.9.2 `snapshotMode` companion rule and the 0.9.3
 * opt-in `includeScreenshot`) plus this surface's sessionId. `url` is
 * deliberately NOT a reload field — the strict unknown-key policy rejects
 * it; the reload re-fetches the CURRENT document. The MCP tool layer applies
 * the same capture defaults as browser_navigate (resolveInlineSnapshotDefaults
 * in execute()); the wire contract keeps includeSnapshot opt-in.
 */
@JsonSchema({
  fields: {
    sessionId: { description: "Session id from browser_open" },
    waitUntil: {
      description:
        'Optional wait condition: "load" (default) or "domcontentloaded" (faster on heavy pages — resolves when the HTML is parsed)',
    },
    includeSnapshot: {
      description:
        'Optional (default true with snapshotMode "compact" when both includeSnapshot and includeScreenshot are omitted): the post-reload aria snapshot rides in the result so refs arrive in the same round-trip — opt out with includeSnapshot: false (zero snapshot overhead). includeScreenshot: true suppresses the default snapshot unless includeSnapshot: true is passed explicitly; snapshotMode alone implies includeSnapshot. If the capture fails, the result carries snapshotOmitted with a reason code (snapshot_too_large / snapshot_timeout / snapshot_blocked_sensitive / snapshot_unredactable / snapshot_not_settled / snapshot_capture_failed / snapshot_failed) instead of failing the reload',
    },
    snapshotMode: {
      description:
        'Optional mode for the included snapshot: "compact" (the default for both the default capture and an explicit includeSnapshot: true), "interactive", "full" or "diff" (0.9.21 opt-in: only the lines changed since the previous snapshot in this session, auto-falling back to "compact" when no baseline exists or the diff would not save bytes) — same values as the standalone browser_snapshot mode parameter (maxDepth is standalone-only). The inline snapshot is capped at ~128 KiB (the standalone browser_snapshot gets the full ~256 KiB result budget); "compact"/"interactive" fit large pages to that cap, truncating the tail with an explicit \'- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]\' marker when needed (refs and challenge iframes preserved); "full" gives the complete tree or fails with snapshot_too_large. Implies includeSnapshot when omitted; rejects an explicit includeSnapshot: false',
    },
    includeScreenshot: {
      description:
        "Optional (default false): also attach a bounded inline JPEG (<= 96 KiB base64, password inputs masked) as an image content block — a one-round-trip visual check that suppresses the default compact snapshot unless includeSnapshot: true is passed explicitly. Never fails the reload — screenshotOmitted carries a reason code (too_large / sensitive_page / screenshot_blocked_sensitive / screenshot_unmaskable / screenshot_timeout / screenshot_failed)",
    },
  },
  note: "Strict DTO over the shared BrowserReloadFieldsDto (0.9.19): unknown keys rejected — url is deliberately NOT a reload field (the reload re-fetches the CURRENT document; the Hub rejects a non-HTTPS current document with not_allowed before reloading). The snapshotMode companion rule (an explicit includeSnapshot:false with a mode) is rejected by the shared DTO. The compact-snapshot default mirrors browser_navigate (0.9.13) and is resolved in the tool's execute() on the MCP client layer only — the DTO and the Hub/Navigator wire contract keep includeSnapshot opt-in. NOT retryable: a timeout may mean the reload already applied — take a fresh snapshot before retrying.",
})
export class ReloadDto extends BrowserReloadFieldsDto {
  @Matches(SESSION_ID_RE, SESSION_ID_MESSAGE)
  @IsString(SESSION_ID_MESSAGE)
  sessionId: string;

  static override readonly validateOptions: CompileOptions = BROWSER_VALIDATE_OPTIONS;
}

/**
 * `browser_snapshot` input (0.9.2): the SHARED browser_snapshot contract
 * (@muzzle/protocol/browser-dto BrowserSnapshotFieldsDto - optional `mode`
 * ("full" wire default / "compact" / "interactive" / 0.9.21 opt-in "diff")
 * and optional `maxDepth` 1..32) plus this surface's sessionId. 0.9.16: the
 * TOOL layer (execute() below) defaults an omitted mode to "compact" - the shared DTO and the
 * Hub/Navigator wire contract keep "full" as their default. The compaction
 * runs navigator-side on the already-redacted snapshot, so the client cannot
 * drift from the Hub's op params and the navigator's control-API body.
 */
@JsonSchema({
  fields: {
    sessionId: { description: "Session id from browser_open" },
    mode: {
      description:
        'Optional snapshot mode (default "compact" at this MCP tool layer; the Hub/Navigator wire default remains "full"). "compact" (prunes empty wrappers/chains, truncates long static text) and "interactive" (only actionable controls plus minimal named context; empty when the page has no interactive elements — fall back to "compact"/"full" for static content) FIT large pages to the budget: they tighten further and, when still over, truncate the tail with an explicit \'- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]\' marker, always preserving refs and ref-carrying challenge iframes. "full" is the verbatim opt-in and stays strict: on large pages it can exceed the size budget and fail with snapshot_too_large. "diff" (0.9.21, opt-in) returns only the lines changed since the previous snapshot in this session — unchanged runs collapse to \'- ... [N unchanged lines]\', removed lines are never shown (no stale refs), an unchanged page answers a short no-changes header, and it auto-falls back to "compact" on the first capture, after a navigation or URL change, or when the diff would not save bytes. Refs are preserved verbatim in every mode',
    },
    maxDepth: {
      description:
        "Optional depth cap (top-level nodes are depth 1); clipped children are replaced by a '- ... [truncated]' marker",
    },
  },
  note: 'Strict DTO over the shared BrowserSnapshotFieldsDto: maxDepth outside 1..MAX_SNAPSHOT_DEPTH is rejected at the DTO, matching the advertised bounds. The compact-mode default (0.9.16) is resolved in the tool\'s execute() on the MCP client layer only — the DTO and the Hub/Navigator wire contract keep "full" as their default.',
})
export class SnapshotDto extends BrowserSnapshotFieldsDto {
  @Matches(SESSION_ID_RE, SESSION_ID_MESSAGE)
  @IsString(SESSION_ID_MESSAGE)
  sessionId: string;

  static override readonly validateOptions: CompileOptions = BROWSER_VALIDATE_OPTIONS;
}

/**
 * `browser_act` input: the SHARED browser_act contract
 * (@muzzle/protocol/browser-dto BrowserActInputDto — action whitelist, ref
 * shape, coordinate caps, text/key caps, the 0.9.19 drag from/to/steps
 * fields with their endpoint and companion rules, the companion rule, the
 * single-or-batch mode rule for actions[] and the opt-in includeSnapshot)
 * plus this surface's sessionId. The companion and mode rules run inside the
 * shared DTO, so a missing/conflicting companion or a mixed single+batch
 * body fails here with the shared message instead of a late Hub/navigator
 * error. 0.9.21: the MCP tool layer resolves the capture defaults in
 * execute() (resolveInlineSnapshotDefaults — the same compact-snapshot
 * default browser_navigate/browser_reload use); the shared DTO and the
 * Hub/Navigator wire contract keep includeSnapshot opt-in.
 */
@JsonSchema({
  fields: {
    sessionId: { description: "Session id from browser_open" },
    action: {
      description:
        "The action to perform (single-action mode; mutually exclusive with actions[]). Browser-chrome shortcuts are refused with act_native_shortcut, native picker controls with act_native_control",
    },
    ref: {
      description:
        "Snapshot ref from browser_snapshot (e12, possibly frame-qualified like f1e2); required for click/fill/type/press, not allowed for click_at or drag",
    },
    text: { description: "Text for fill/type actions" },
    key: { description: "Key name for press (e.g. Enter, Tab)" },
    x: {
      description: "Viewport pixel x for click_at (top-left origin); required for click_at only",
    },
    y: {
      description: "Viewport pixel y for click_at (top-left origin); required for click_at only",
    },
    from: {
      description:
        "Drag source endpoint (drag action only, 0.9.19): an object with exactly one of ref or x+y; forbidden for every other action",
    },
    to: {
      description:
        "Drag destination endpoint (drag action only, 0.9.19): an object with exactly one of ref or x+y; forbidden for every other action",
    },
    steps: {
      description: `Optional drag trajectory hint (drag action only, 0.9.19), 1..${MAX_DRAG_STEPS} (runtime default 8); forbidden for every other action`,
    },
    actions: {
      // Effectively optional (the @ValidateIf-guarded mode rule), so the
      // emitter-consumed marker keeps it out of the advertised required list.
      optional: true,
      description:
        "Batched mode (mutually exclusive with the single-action fields): 1-16 actions executed in order in one round-trip, stopping at the first error, dialog or popup; the result carries per-action statuses plus the final page state. Items follow the single-action companion rules (click needs ref; fill/type need ref+text; press needs ref+key; click_at needs x+y only; drag needs from+to and no top-level ref/text/key/x/y)",
    },
    includeSnapshot: {
      description:
        'Optional (default true with snapshotMode "compact" when both includeSnapshot and includeScreenshot are omitted): the bounded post-action aria snapshot rides in the result so fresh refs arrive in the same round-trip — opt out with includeSnapshot: false (zero snapshot overhead, e.g. fire-and-forget actions). includeScreenshot: true suppresses the default snapshot unless includeSnapshot: true is passed explicitly; snapshotMode alone implies includeSnapshot. A capture problem never fails the action; the result carries snapshotOmitted with a reason code (snapshot_too_large / snapshot_timeout / snapshot_blocked_sensitive / snapshot_unredactable / snapshot_not_settled / snapshot_capture_failed / snapshot_failed)',
    },
    snapshotMode: {
      description:
        'Optional mode for the included snapshot: "compact" (the default for both the default capture and an explicit includeSnapshot: true), "interactive", "full" or "diff" (0.9.21 opt-in: only the lines changed since the previous snapshot in this session, auto-falling back to "compact" when no baseline exists or the diff would not save bytes) — same values as the standalone browser_snapshot mode parameter (maxDepth is standalone-only). The inline snapshot is capped at ~128 KiB; "compact"/"interactive" fit large pages to that cap, truncating the tail with an explicit \'- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]\' marker when needed (refs and challenge iframes preserved). Implies includeSnapshot when omitted; rejects an explicit includeSnapshot: false',
    },
    includeScreenshot: {
      description:
        "Optional (default false): also attach a bounded inline JPEG (<= 96 KiB base64, password inputs masked) as an image content block after the final action — a one-round-trip visual check that suppresses the default compact snapshot unless includeSnapshot: true is passed explicitly. Never fails the action — screenshotOmitted carries a reason code (too_large / sensitive_page / screenshot_blocked_sensitive / screenshot_unmaskable / screenshot_timeout / screenshot_failed)",
    },
  },
  note: "Strict DTO over the shared BrowserActInputDto. Rules the flat schema cannot express, all enforced by the DTO: exactly one of action/actions (the mode rule), the per-action companion rules (click needs ref and no x/y; fill/type need ref+text; press needs ref+key; click_at needs x+y only; drag needs from+to endpoints with exactly one of ref or x+y each, plus no top-level ref/text/key/x/y; every other action forbids from/to/steps), the 1..MAX_BATCH_ACTIONS batch cap, the 0..MAX_CLICK_COORD coordinate bounds and the 1..MAX_DRAG_STEPS steps bound (CR16-12: the emitter now also derives the coordinate bounds on the top-level x/y and batch-item x/y from the DTO's @Min/@Max — the old hand-written schema omitted them there). The compact-snapshot default (0.9.21) is resolved in the tool's execute() on the MCP client layer only — the DTO and the Hub/Navigator wire contract keep includeSnapshot opt-in.",
})
export class ActDto extends BrowserActInputDto {
  @Matches(SESSION_ID_RE, SESSION_ID_MESSAGE)
  @IsString(SESSION_ID_MESSAGE)
  sessionId: string;

  static override readonly validateOptions: CompileOptions = BROWSER_VALIDATE_OPTIONS;
}

/**
 * `browser_fill_secret` input: the shared `sessionId` shape (SessionIdDto
 * base — base-first field order keeps sessionId validated first, identical
 * to the previous declaration order) plus the secret key and the optional
 * ref/field targeting. The strict options are inherited from SessionIdDto.
 */
@JsonSchema({
  fields: {
    secretKey: {
      description: "Key of the login secret to fill from (see list_secrets)",
    },
    ref: {
      description: "Optional snapshot ref to target a specific input; requires field",
    },
    field: {
      description: "Which field to fill when ref is given (username or password)",
    },
  },
  note: "Strict DTO; the ref-requires-field companion rule is enforced in execute() (after DTO validation), not by the DTO itself.",
})
export class FillSecretDto extends SessionIdDto {
  @Matches(KEY_RE, SECRET_KEY_MESSAGE)
  @IsString(SECRET_KEY_MESSAGE)
  secretKey: string;

  @Matches(BROWSER_REF_RE, BROWSER_REF_MESSAGE)
  @IsString(BROWSER_REF_MESSAGE)
  @IsOptional()
  ref?: string;

  @IsIn(["username", "password"], "field must be username or password")
  @IsString("field must be username or password")
  @IsOptional()
  field?: "username" | "password";
}

/**
 * `browser_request_takeover` input (HITP Phase 1 PR 3): the SHARED
 * browser.request_takeover contract
 * (@muzzle/protocol/browser-dto BrowserRequestTakeoverFieldsDto — the
 * optional trimmed `reason`, at most 240 chars, no control characters) plus
 * this surface's sessionId, so the client tool and the Hub's op params
 * cannot drift. STRICT options: unknown keys are rejected, not stripped.
 */
@JsonSchema({
  fields: {
    sessionId: { description: "Session id from browser_open" },
  },
  note: "Strict DTO over the shared BrowserRequestTakeoverFieldsDto: unknown keys and malformed sessionId/reason are rejected. Duplicate calls while a takeover is requested or active return the SAME operation (the Hub's in-memory state is the primary idempotency layer).",
})
export class BrowserRequestTakeoverInputDto extends BrowserRequestTakeoverFieldsDto {
  @Matches(SESSION_ID_RE, SESSION_ID_MESSAGE)
  @IsString(SESSION_ID_MESSAGE)
  sessionId: string;

  static override readonly validateOptions: CompileOptions = BROWSER_VALIDATE_OPTIONS;
}

/**
 * `browser_download_save` input (navigator file download support):
 * sessionId + artifactId wire shapes, and `destPath` — absolute and
 * `..`-free via the shared `isAbsolutePath` predicate (@muzzle/validator),
 * composed with a control-character ban, a length cap and the 0.10.4 T26a
 * confinement shape (no dotfile components like `.ssh`/`.bashrc`, no
 * muzzle-internal basenames like `muzzle-mcp`/`activate.json` — the shared
 * `isConfinedDownloadDestShape` predicate from the api layer, so the tool
 * DTO and the write path cannot drift). The live filesystem checks (root
 * containment, symlink / existing-file / executable refusals) are domain
 * logic in the Api layer's confined atomic write, not DTO shape validation.
 */
const ARTIFACT_ID_MESSAGE = "artifactId must be 32 lowercase hex characters";
const DEST_PATH_MESSAGE =
  "destPath must be an absolute path without .. segments or control characters " +
  `(at most ${DEST_PATH_MAX_LENGTH} chars)`;
const DEST_PATH_CONFINED_MESSAGE =
  "destPath must not contain dotfile components (like .ssh or .bashrc) or muzzle-internal " +
  "file names (muzzle-mcp, muzzle-mcp.prev, activate.json), and must stay inside the safe " +
  "download root (MUZZLE_DOWNLOAD_DIR, default <workspace>/muzzle-downloads)";

@JsonSchema({
  fields: {
    artifactId: {
      description:
        "Download artifact id (32 lowercase hex) from browser_downloads or a navigate/act result",
    },
    destPath: {
      description:
        "Absolute local destination path (no .. segments) inside the safe download root (MUZZLE_DOWNLOAD_DIR, default <workspace>/muzzle-downloads); dotfiles and muzzle-internal files refused; symlinks refused, an existing file needs overwrite: true",
    },
    overwrite: {
      description: "Optional (default false): replace an existing regular file at destPath",
    },
  },
  note: "Strict DTO: unknown keys rejected; destPath must be absolute, ..-free, control-char-free, at most 4096 chars, free of dotfile components and muzzle-internal basenames (the root containment, live symlink/existing-file/executable checks are domain logic in the Api layer, not DTO shape).",
})
export class BrowserDownloadSaveDto extends SessionIdDto {
  @Matches(MEDIA_ARTIFACT_ID_RE, ARTIFACT_ID_MESSAGE)
  @IsString(ARTIFACT_ID_MESSAGE)
  artifactId: string;

  // TC39 bottom-up: @IsString runs first, then the length cap, the
  // control-char ban, the absolute/`..`-free predicate and finally the
  // confinement shape (dotfile components / muzzle-internal basenames).
  @Custom(isConfinedDownloadDestShape, DEST_PATH_CONFINED_MESSAGE)
  @Custom(isAbsolutePath, DEST_PATH_MESSAGE)
  @Matches(NO_CONTROL_RE, DEST_PATH_MESSAGE)
  @MaxLength(DEST_PATH_MAX_LENGTH, DEST_PATH_MESSAGE)
  @IsString(DEST_PATH_MESSAGE)
  destPath: string;

  @IsBoolean()
  @IsOptional()
  overwrite?: boolean;
}

/**
 * Domain logic note: the act companion rule (which of ref/text/key/x/y/
 * from/to/steps must be present or absent per action) is NOT re-checked
 * here — it lives in the shared BrowserActFieldsDto this tool's ActDto
 * extends (one contract across the client tool, the Hub op params and the
 * navigator control DTO).
 * click_at is the coordinate fallback for elements rendered but absent from
 * the aria snapshot (shadow-DOM / unevaluable challenge widgets): it needs
 * x+y and no ref/text/key. drag (0.9.19) needs from+to endpoint objects
 * (each exactly one of ref or x+y) and no top-level ref/text/key/x/y; every
 * other action forbids from/to/steps. The ref actions must not carry x/y
 * (they were unknown keys — rejected by the strict options — before
 * click_at existed).
 */
/**
 * Rebuild one validated drag endpoint (a nested BrowserDragEndpointDto
 * instance) as the plain wire shape for the op params — nothing beyond the
 * validated fields rides the op. Post-validation the shared DTO guarantees
 * exactly one of ref or x+y, so the fallthrough is unreachable; it fails
 * closed anyway rather than silently sending a partial endpoint.
 */
function dragEndpointWire(endpoint: { ref?: string; x?: number; y?: number }): BrowserDragEndpoint {
  const { ref, x, y } = endpoint;
  if (ref !== undefined) return { ref };
  if (x !== undefined && y !== undefined) return { x, y };
  throw new Error("muzzle: a validated drag endpoint carries neither ref nor x+y");
}

/**
 * Rebuild one validated batch item (a BrowserActFieldsDto instance) as the
 * plain BrowserActActionItem wire shape, converting the nested drag
 * endpoints (0.9.19) the same way — field-by-field, so no DTO instance
 * itself rides the op params.
 */
function actActionItemWire(item: {
  action: BrowserAction;
  ref?: string;
  text?: string;
  key?: string;
  x?: number;
  y?: number;
  from?: { ref?: string; x?: number; y?: number };
  to?: { ref?: string; x?: number; y?: number };
  steps?: number;
}): BrowserActActionItem {
  return {
    action: item.action,
    ...(item.ref !== undefined ? { ref: item.ref } : {}),
    ...(item.text !== undefined ? { text: item.text } : {}),
    ...(item.key !== undefined ? { key: item.key } : {}),
    ...(item.x !== undefined ? { x: item.x } : {}),
    ...(item.y !== undefined ? { y: item.y } : {}),
    ...(item.from !== undefined ? { from: dragEndpointWire(item.from) } : {}),
    ...(item.to !== undefined ? { to: dragEndpointWire(item.to) } : {}),
    ...(item.steps !== undefined ? { steps: item.steps } : {}),
  };
}

function withInlineScreenshotContent(result: Record<string, unknown>): unknown {
  const shot = result.screenshot;
  if (!isRecord(shot) || typeof shot.imageBase64 !== "string") return result;
  const { screenshot: _stripped, ...metadata } = result;
  return {
    [MCP_CONTENT_KEY]: [
      {
        type: "text",
        text: JSON.stringify(
          {
            ...metadata,
            screenshotAttached: true,
            ...(typeof shot.bytes === "number" ? { screenshotBytes: shot.bytes } : {}),
          },
          null,
          2,
        ),
      },
      {
        type: "image",
        data: shot.imageBase64,
        ...(typeof shot.mimeType === "string" ? { mimeType: shot.mimeType } : {}),
      },
    ],
  };
}

// --- the thirteen tools -----------------------------------------------------

/**
 * The shared browser-tool skeleton (CR16-02): DTO validate -> throw the
 * first issue -> run(validated, signal). Centralizing the validate/throw
 * pair keeps the error wording identical across all thirteen tools (the first
 * issue's message, falling back to "Invalid input."). The DTO is passed as
 * a class — never an unbound validate reference (AGENTS.md) — and
 * validateOrThrow keeps `this` bound.
 *
 * `acceptsUndefinedInput` marks the two tools whose input DTO tolerates a
 * missing arguments object (browser_open and browser_profiles_list validate
 * `input ?? {}`); every other tool validates the raw input, so a missing
 * object fails with the strict root message.
 */
export abstract class BrowserTool<Input, Output> extends Tool {
  /** The input DTO class of this tool. */
  protected abstract readonly inputDto: ValidatorClass<Input>;

  /** True when a missing arguments object validates as `{}`. */
  readonly acceptsUndefinedInput: boolean = false;

  async execute(input: unknown, signal?: AbortSignal): Promise<Output> {
    const raw = this.acceptsUndefinedInput ? (input ?? {}) : input;
    const value = this.inputDto.validateOrThrow<Input>(
      raw,
      (issues) => new Error(issues[0]?.message ?? "Invalid input."),
    );
    return await this.run(value, signal);
  }

  /** The tool body, running on the validated input. */
  protected abstract run(input: Input, signal?: AbortSignal): Promise<Output>;
}

/**
 * Client-layer inline-snapshot capture defaults (MCP tool layer only — the
 * Hub/Navigator wire contract keeps `includeSnapshot` opt-in and is
 * untouched). Shared by browser_navigate (0.9.13), browser_reload (0.9.19)
 * and browser_act (0.9.21). Runs AFTER the tool's DTO validate, so the shared
 * DTO's rejection of `includeSnapshot: false` + `snapshotMode` still fires
 * first. Resolution:
 * - both `includeSnapshot` and `includeScreenshot` omitted (no mode): send
 *   `includeSnapshot: true, snapshotMode: "compact"` — refs arrive in the
 *   same round-trip;
 * - `includeSnapshot: false`: opt-out, sent as-is with no snapshotMode (0
 *   snapshot overhead);
 * - `includeSnapshot` omitted + `includeScreenshot: true` (no mode): no
 *   default snapshot — the visual check was requested instead;
 * - `includeSnapshot: true` with no mode: the mode defaults to "compact"
 *   (an explicit "full" requires snapshotMode: "full");
 * - `snapshotMode` without `includeSnapshot`: normalizeSnapshotCompanion
 *   semantics preserved (`includeSnapshot: true` + the given mode).
 */
function resolveInlineSnapshotDefaults(value: {
  includeSnapshot?: boolean;
  snapshotMode?: BrowserSnapshotMode;
  includeScreenshot?: boolean;
}): { includeSnapshot?: boolean; snapshotMode?: BrowserSnapshotMode } {
  const { includeSnapshot, snapshotMode, includeScreenshot } = normalizeSnapshotCompanion(value);
  if (includeSnapshot === false) return { includeSnapshot: false };
  if (includeSnapshot === true) {
    return { includeSnapshot: true, snapshotMode: snapshotMode ?? "compact" };
  }
  if (includeScreenshot === true) return {};
  return { includeSnapshot: true, snapshotMode: "compact" };
}

/**
 * `browser_open` input: the SHARED optional `profile` field
 * (@muzzle/protocol/browser-dto BrowserOpenProfileFieldsDto — the same name
 * constraint the Hub's `browser.open` params enforce, so the two surfaces
 * cannot drift) plus this surface's `recordVideo` opt-in (Phase 1). The
 * STRICT unknown-key policy is inherited from the shared base class.
 */
@JsonSchema({
  fields: {
    recordVideo: {
      description:
        "Opt-in (default off): record the session as a .webm artifact; browser_close returns a metadata-only descriptor (bytes never fetchable by the agent over MCP). Discarded at close when a password was filled via browser_fill_secret",
    },
    profile: {
      description: `Optional persistent profile name (${BROWSER_PROFILE_NAME_MESSAGE}). Browsing data survives browser_close and is restored on the next open with the same name. Recommended: one profile per credential set or site identity.`,
    },
    autoScreenshot: {
      description:
        'Optional (default "off"): "on_change" attaches a bounded inline JPEG (<= 96 KiB base64, password inputs masked) to navigate/act results — deduplicated by frame hash (screenshotUnchanged) and suppressed with screenshotOmitted "sensitive_page" while a filled password is armed',
    },
  },
  note: "Strict DTO (policy inherited from the shared BrowserOpenProfileFieldsDto base): unknown keys and malformed profile/autoScreenshot values are rejected.",
})
export class BrowserOpenInputDto extends BrowserOpenProfileFieldsDto {
  @IsBoolean()
  @IsOptional()
  recordVideo?: boolean;
}

/**
 * `browser_open` — launch a Hub/Navigator browser session bound to this
 * exclave and Hub tunnel session. Returns the `sessionId` every other
 * browser tool needs. Sessions stay open across turns until closed with
 * `browser_close` or reaped after the idle timeout.
 *
 * Agent-facing contract (kept in the MCP description/schema): optional
 * `recordVideo` records the session as a .webm artifact finalized at close
 * (bounded quota; discarded when a password was filled into the session — a
 * username-only fill does not suppress it); `browser_close` returns only its
 * metadata-only descriptor — the video bytes are never downloaded over MCP
 * and are not fetchable by the agent; retrieval is operator/admin-only via
 * the Hub artifact relay during the bounded post-close retention window.
 * Optional `profile` attaches the session to a named profile whose
 * cookies/storage survive `browser_close` and are restored on the next open
 * with the same name. Optional `autoScreenshot: "on_change"` attaches a
 * bounded inline JPEG to navigate/act results (deduplicated by frame hash,
 * suppressed on sensitive pages) so visual tasks avoid a separate
 * browser_screenshot call after every step. Operator notes (plaintext profile
 * storage on the navigator host volume, host-disk encryption, volume
 * monitoring) live here in the source docs, not in the agent-facing
 * description.
 */
export class BrowserOpenTool extends BrowserTool<BrowserOpenInputDto, BrowserOpenResult> {
  name = "browser_open";
  override readonly annotations = {
    title: "Open browser session",
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: true,
  } as const;
  description =
    "Open an isolated browser session on the Hub's navigator; returns {sessionId} used by all other browser_* tools (plus profile/profileStatus when a profile is given). " +
    "A session stays open across turns until closed with browser_close or automatically reaped after idle timeout. " +
    "Optional profile attaches a named persistent profile whose cookies/storage survive browser_close; optional recordVideo records the session to a .webm artifact whose bytes are never returned over MCP. " +
    'For visual tasks, optional autoScreenshot: "on_change" attaches a bounded inline JPEG to navigate/act results, avoiding a separate browser_screenshot call after every step.';
  // The advertised schema is DERIVED from the DTO above (CR16-12:
  // Dto.toJsonSchema) — one source of truth for shape and validation.
  inputSchema = BrowserOpenInputDto.toJsonSchema();
  protected readonly inputDto = BrowserOpenInputDto;
  override readonly acceptsUndefinedInput = true;

  protected async run(
    { recordVideo, profile, autoScreenshot }: BrowserOpenInputDto,
    signal?: AbortSignal,
  ): Promise<BrowserOpenResult> {
    // Default behavior unchanged: no arguments → no recording, no profile.
    // T21: the cancellation signal rides into TcpApi.browserOpen and covers
    // the FULL open wait — the bounded egress-identity wait, the op
    // round-trip and the egress tunnel ready wait (never the shared probe).
    return await this.api.browserOpen(
      {
        ...(recordVideo === true ? { recordVideo: true } : {}),
        ...(profile !== undefined ? { profile } : {}),
        ...(autoScreenshot !== undefined ? { autoScreenshot } : {}),
      },
      signal,
    );
  }
}

/**
 * `browser_navigate` — navigate a session to an HTTPS URL. The Hub validates
 * the URL shape (https scheme, no credentials) before the navigator sees it.
 * There is no host allowlist and no Hub-side port check — the exclave policy
 * dialer is the single owner of port 443 + SSRF/public-IP enforcement on
 * every egress CONNECT (redirects and subresources included); a refused
 * CONNECT surfaces back as `not_allowed`.
 *
 * Options (source-doc detail; the agent-facing summary lives in the MCP
 * description/schema): `waitUntil` ("load" default — backward-compatible;
 * "domcontentloaded" opt-in resolves as soon as the HTML is parsed) and
 * `includeSnapshot` (the post-navigation snapshot rides in the result,
 * bounded by the ops frame budget; a snapshot failure never fails the
 * navigation — the result carries a structured `snapshotOmitted` reason
 * instead). 0.9.7: `snapshotMode` implies the snapshot — an omitted
 * `includeSnapshot` is normalized to true at every surface, so interactive
 * flows get refs in the same round-trip without remembering the flag.
 * 0.9.13: the MCP client layer defaults THIS tool to a compact inline
 * snapshot (`includeSnapshot: true` + `snapshotMode: "compact"`) when the
 * caller omits both `includeSnapshot` and `includeScreenshot` — the
 * Hub/Navigator wire contract keeps `includeSnapshot` opt-in; the default
 * lives only in `resolveInlineSnapshotDefaults` below (execute()).
 *
 * Navigator file download support: when the navigation triggers a file
 * download, the result carries a metadata-only `download` descriptor
 * ({artifactId, filename, mimeType, byteLength, sha256, expiresAt} — never
 * the bytes). List a session's downloads with `browser_downloads` and save
 * the bytes to a local path with `browser_download_save`.
 */
export class BrowserNavigateTool extends BrowserTool<NavigateDto, unknown> {
  name = "browser_navigate";
  override readonly annotations = {
    title: "Navigate browser session",
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: true,
  } as const;
  description =
    "Navigate a browser session to an https:// URL. Returns {url, title, httpStatus} of the final page plus challenge state {detected, kind} when an anti-bot interstitial is showing — on a challenge page, use the returned snapshot refs (or take a browser_snapshot if the snapshot was omitted) and complete the challenge with browser_act instead of retrying. " +
    'By default the result includes a compact post-navigation aria snapshot (includeSnapshot: true with snapshotMode "compact"), so refs arrive in the same round-trip with no separate browser_snapshot call; opt out with includeSnapshot: false, or pass snapshotMode "interactive"/"full" for a different detail level (snapshotMode alone implies includeSnapshot). ' +
    'The inline snapshot is capped at ~128 KiB: on very large pages compact/interactive modes fit it to the cap, truncating the tail with an explicit \'- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]\' marker (refs and challenge iframes are preserved) instead of omitting it; mode "full" stays strict and can omit with snapshot_too_large. ' +
    "includeScreenshot: true attaches a bounded inline JPEG (<= 96 KiB base64) for a one-round-trip visual check and suppresses the default snapshot unless includeSnapshot: true is passed explicitly; a snapshot/screenshot problem never fails the navigation (snapshotOmitted/screenshotOmitted carries a reason code). " +
    "A navigation-triggered file download returns a metadata-only download descriptor (never the bytes) — save it with browser_download_save.";
  inputSchema = NavigateDto.toJsonSchema();
  protected readonly inputDto = NavigateDto;

  protected async run(value: NavigateDto, signal?: AbortSignal): Promise<unknown> {
    // 0.9.7 + 0.9.13: a snapshotMode with includeSnapshot omitted implies the
    // snapshot (normalizeSnapshotCompanion), then the client-layer defaults
    // resolve the compact default / opt-out / screenshot suppression (an
    // explicit false + mode was already rejected by the DTO).
    const { sessionId, url, waitUntil, includeScreenshot } = value;
    const { includeSnapshot, snapshotMode } = resolveInlineSnapshotDefaults(value);
    const result = await this.api.browserNavigate(
      sessionId,
      url,
      {
        ...(waitUntil !== undefined ? { waitUntil } : {}),
        ...(includeSnapshot !== undefined ? { includeSnapshot } : {}),
        ...(snapshotMode !== undefined ? { snapshotMode } : {}),
        ...(includeScreenshot !== undefined ? { includeScreenshot } : {}),
      },
      signal,
    );
    // 0.9.3: mixed [text, image] content when an inline screenshot rode along.
    return withInlineScreenshotContent(result as unknown as Record<string, unknown>);
  }
}

/**
 * `browser_reload` (0.9.19) — reload the CURRENT page of a session
 * (page.reload — never goto(currentUrl), never a navigate flag). Cookies and
 * storage survive; the document and JS heap are fresh. There is NO `url`
 * field: the strict DTO rejects it as an unknown key, and the Hub rejects a
 * non-HTTPS current document (about:blank, about:srcdoc, data:, file:, http)
 * with not_allowed BEFORE reloading.
 *
 * The options and the MCP capture defaults mirror `browser_navigate`
 * (resolveInlineSnapshotDefaults): both includeSnapshot/includeScreenshot
 * omitted -> includeSnapshot: true with snapshotMode "compact"; an explicit
 * includeSnapshot: false opts out; includeScreenshot: true alone suppresses
 * the default snapshot; snapshotMode implies includeSnapshot (an explicit
 * false + mode is rejected by the shared DTO). The Hub/Navigator wire
 * contract keeps includeSnapshot opt-in — the defaults live only in this
 * tool's execute().
 *
 * NOT retryable: a timeout may mean the reload already applied — take a
 * fresh browser_snapshot (or pass includeSnapshot on the retry) before
 * retrying. A reload-triggered file download returns a metadata-only
 * download descriptor, same contract as navigate/act.
 */
export class BrowserReloadTool extends BrowserTool<ReloadDto, unknown> {
  name = "browser_reload";
  override readonly annotations = {
    title: "Reload current page",
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: true,
  } as const;
  description =
    "Reload the current page of a browser session (like pressing F5): cookies and storage survive, but the document and JavaScript heap are fresh. Returns {url, title, httpStatus} of the reloaded page plus challenge state {detected, kind} — same result shape as browser_navigate. " +
    "There is no url argument: the reload re-fetches the CURRENT document, and a non-HTTPS page (about:blank, data:, file:, http) is refused with not_allowed before reloading. " +
    'By default the result includes a compact post-reload aria snapshot (includeSnapshot: true with snapshotMode "compact"), so fresh refs arrive in the same round-trip; opt out with includeSnapshot: false, or pass snapshotMode "interactive"/"full" (snapshotMode alone implies includeSnapshot). includeScreenshot: true attaches a bounded inline JPEG and suppresses the default snapshot unless includeSnapshot: true is passed explicitly. ' +
    "A reload is NOT safely retryable after a timeout — the timed-out attempt may have applied; take a fresh browser_snapshot before retrying.";
  inputSchema = ReloadDto.toJsonSchema();
  protected readonly inputDto = ReloadDto;

  protected async run(value: ReloadDto, signal?: AbortSignal): Promise<unknown> {
    // Same capture defaults as browser_navigate (0.9.13), resolved on the
    // MCP client layer only — the wire contract keeps includeSnapshot
    // opt-in. An explicit false + mode was already rejected by the DTO.
    const { sessionId, waitUntil, includeScreenshot } = value;
    const { includeSnapshot, snapshotMode } = resolveInlineSnapshotDefaults(value);
    const result = await this.api.browserReload(
      sessionId,
      {
        ...(waitUntil !== undefined ? { waitUntil } : {}),
        ...(includeSnapshot !== undefined ? { includeSnapshot } : {}),
        ...(snapshotMode !== undefined ? { snapshotMode } : {}),
        ...(includeScreenshot !== undefined ? { includeScreenshot } : {}),
      },
      signal,
    );
    // 0.9.3: mixed [text, image] content when an inline screenshot rode along.
    return withInlineScreenshotContent(result as unknown as Record<string, unknown>);
  }
}

/**
 * `browser_snapshot` — the aria snapshot of the current page with `eN` refs
 * (main-frame refs may carry an `fN` prefix like `f1e12` after navigations;
 * iframe refs are frame-qualified `fNeN`) for `browser_act` /
 * `browser_fill_secret`. Input values are redacted by the
 * navigator before the snapshot is returned; cookies never appear.
 *
 * Optional `mode` compacts the REDACTED snapshot navigator-side
 * (after every security gate; refs are preserved verbatim):
 * - "compact" (0.9.16 default at this MCP tool layer): prunes empty
 *   structural wrappers, collapses single-child chains, truncates long
 *   static text; scopes to the topmost [modal] dialog only when one is
 *   explicitly reflected.
 * - "full": the complete redacted aria tree - the explicit verbatim opt-in
 *   (the Hub/Navigator wire default remains "full" for backward
 *   compatibility; this tool now sends "compact" when mode is omitted).
 * - "interactive": keeps only actionable controls plus minimal named
 *   ancestor context (row/listitem/form/dialog/region/navigation/main) that
 *   disambiguates duplicate controls; drops static text and unnamed
 *   wrappers. A page with zero interactive elements returns an empty
 *   snapshot - fall back to "compact" or "full" to read static content.
 * - "diff" (0.9.21, opt-in): only the lines changed since the previous
 *   snapshot in this session; unchanged runs collapse to a
 *   `- ... [N unchanged lines]` marker, removed lines are never shown (no
 *   stale refs), an unchanged page answers a short no-changes header, and
 *   the mode auto-falls back to "compact" on the first capture, after a
 *   navigation or URL change, or when the diff would not save bytes.
 * Optional `maxDepth` (1..32) caps the emitted tree depth; clipped children
 * are replaced by a `- ... [truncated]` marker line.
 */
export class BrowserSnapshotTool extends BrowserTool<SnapshotDto, BrowserSnapshotResult> {
  name = "browser_snapshot";
  override readonly annotations = {
    title: "Get page aria snapshot",
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  } as const;
  description =
    "Get the aria snapshot of the current page: roles, names and refs for browser_act/browser_fill_secret, plus the challenge state {detected, kind}. " +
    "Refs look like e12 and may carry a frame prefix (f1e12 after navigations; fNeN inside an iframe) — accept the f?eN shape everywhere. " +
    "Prefer this over browser_screenshot for reading page content and finding actionable controls — use browser_screenshot only for visual layout or non-ARIA widgets. " +
    'The default mode is "compact": it fits large pages to the budget (up to ~256 KiB here), truncating the tail with an explicit "- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]" marker while always preserving refs and ref-carrying challenge iframes — prefer it over falling back to browser_screenshot. Mode "interactive" keeps only actionable controls plus minimal named context; mode "full" is the verbatim opt-in and stays strict — on large pages it can exceed the size budget and fail with snapshot_too_large. ' +
    'Mode "diff" (0.9.21, opt-in) returns only the lines changed since the previous snapshot in this session: unchanged runs collapse to \'- ... [N unchanged lines]\', removed lines are never shown (no stale refs), an unchanged page answers a short no-changes header, and it auto-falls back to "compact" on the first capture, after a navigation or URL change, or when the diff would not save bytes. ' +
    "Input values are redacted and cookies never appear; while a filled password is visible in plain text the snapshot is refused with snapshot_blocked_sensitive (hide it or navigate away first).";
  inputSchema = SnapshotDto.toJsonSchema();
  protected readonly inputDto = SnapshotDto;

  protected async run(
    { sessionId, mode, maxDepth }: SnapshotDto,
    signal?: AbortSignal,
  ): Promise<BrowserSnapshotResult> {
    // 0.9.16: the MCP tool layer defaults an omitted mode to "compact" (like
    // browser_navigate's inline snapshot since 0.9.13), so a follow-up
    // snapshot after a truncated navigate fits the budget instead of failing
    // snapshot_too_large. An explicit "full"/"interactive" passes through
    // unchanged; the Hub/Navigator wire default stays "full".
    return await this.api.browserSnapshot(
      sessionId,
      {
        mode: mode ?? "compact",
        ...(maxDepth !== undefined ? { maxDepth } : {}),
      },
      signal,
    );
  }
}

/**
 * `browser_act` — one whitelisted action (click/fill/type/press on a snapshot
 * ref, click_at at viewport pixel coordinates, or drag between two
 * endpoints), or a BATCH of actions in one call. No arbitrary selectors, no
 * evaluate, no raw CDP.
 * When the action triggers a file download, the result carries a
 * metadata-only `download` descriptor (see `browser_downloads` /
 * `browser_download_save`).
 *
 * Source-doc detail behind the agent-facing summary: browser-chrome
 * shortcuts (new/close tab or window, tab switching, zoom, address-bar
 * focus) are refused fast with act_native_shortcut, and clicks on native
 * picker controls (date/time/color/file inputs) with act_native_control —
 * neither waits on the browser's native UI. A stale or missing ref fails
 * fast with act_target_unresolvable instead of waiting out the full action
 * timeout. click_at is the coordinate fallback for elements rendered but
 * absent from the aria snapshot (shadow-DOM / unevaluable challenge
 * widgets). drag (0.9.19) takes from/to endpoint objects — each exactly one
 * of {ref} or {x, y} — plus an optional steps hint (1..64, runtime default
 * 8); it forbids the top-level ref/text/key/x/y companions, and every other
 * action forbids from/to/steps. A click-initiated navigation may still be
 * in flight when urlChanged is read — take a browser_snapshot to observe
 * the result.
 *
 * 0.9.21: the MCP capture defaults mirror `browser_navigate` /
 * `browser_reload` (resolveInlineSnapshotDefaults in execute()) — both
 * includeSnapshot/includeScreenshot omitted -> includeSnapshot: true with
 * snapshotMode "compact" (single-action AND batch mode; the navigator
 * captures once after the final action); an explicit includeSnapshot: false
 * opts out; includeScreenshot: true alone suppresses the default snapshot;
 * snapshotMode implies includeSnapshot. The Hub/Navigator wire contract
 * keeps includeSnapshot opt-in — the defaults live only in this tool's
 * execute().
 */
export class BrowserActTool extends BrowserTool<ActDto, unknown> {
  name = "browser_act";
  override readonly annotations = {
    title: "Perform browser action",
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: true,
  } as const;
  description =
    "Perform one whitelisted action on a browser session — click/fill/type/press on a snapshot ref from browser_snapshot, click_at at viewport pixel coordinates, or drag from one endpoint to another — or a batch of 1-16 actions via actions[] in one round-trip. " +
    'Example: {action: "click", ref: "e12"}; drag: {action: "drag", from: {ref: "e3"}, to: {x: 400, y: 300}, steps: 12}; batch: {actions: [{action: "fill", ref: "e3", text: "alice"}, {action: "press", ref: "e3", key: "Enter"}]}. ' +
    "No arbitrary selectors or JavaScript evaluation; complete anti-bot challenges yourself (e.g. click the Turnstile checkbox), or request an operator takeover with browser_request_takeover — the operator completes the challenge in the live view. " +
    "Returns {ok, url, title, urlChanged} plus per-action statuses in batch mode; a stale ref fails fast with act_target_unresolvable (take a fresh browser_snapshot and retry). " +
    "Prefer ref clicks; use click_at only for elements rendered but absent from the aria snapshot (e.g. shadow-DOM challenge widgets) — read its position from a browser_screenshot. " +
    "drag takes from/to endpoint objects, each exactly one of {ref} (preferred) or {x, y} viewport pixels read from a browser_screenshot for canvas/closed shadow-DOM content, plus an optional steps hint (1-64, default 8); drag forbids top-level ref/text/key/x/y and every other action forbids from/to/steps. After a stale ref or a drag timeout, take a fresh browser_snapshot before retrying. " +
    'By default the result includes a compact post-action aria snapshot (includeSnapshot: true with snapshotMode "compact", matching browser_navigate/browser_reload), so fresh refs arrive in the same round-trip instead of a separate browser_snapshot call; opt out with includeSnapshot: false (zero snapshot overhead, e.g. fire-and-forget actions). ' +
    'includeScreenshot: true alone attaches a bounded inline JPEG for a one-round-trip visual check and suppresses the default snapshot unless includeSnapshot: true is passed explicitly. snapshotMode "interactive"/"full"/"diff" selects a different detail level ("diff" returns only the lines changed since the previous snapshot in this session, auto-falling back to "compact"); snapshotMode alone implies includeSnapshot. A capture problem never fails the action — snapshotOmitted carries a reason code.';
  inputSchema = ActDto.toJsonSchema();
  protected readonly inputDto = ActDto;

  protected async run(value: ActDto, signal?: AbortSignal): Promise<unknown> {
    // 0.9.7 + 0.9.21: a snapshotMode with includeSnapshot omitted implies the
    // snapshot (normalizeSnapshotCompanion, applied inside the shared
    // resolver), then the client-layer capture defaults resolve the compact
    // default / opt-out / screenshot suppression exactly like
    // browser_navigate/browser_reload (an explicit false + mode was already
    // rejected by the DTO). Batch mode resolves the same way — the navigator
    // captures once after the final action.
    const { sessionId, action, ref, text, key, x, y, from, to, steps, actions, includeScreenshot } =
      value;
    const { includeSnapshot, snapshotMode } = resolveInlineSnapshotDefaults(value);
    const result = await this.api.browserAct(
      sessionId,
      {
        ...(action !== undefined ? { action } : {}),
        ...(ref !== undefined ? { ref } : {}),
        ...(text !== undefined ? { text } : {}),
        ...(key !== undefined ? { key } : {}),
        ...(x !== undefined ? { x } : {}),
        ...(y !== undefined ? { y } : {}),
        // 0.9.19: drag endpoints + the optional steps hint ride the same op
        // (rebuilt as plain wire shapes — no DTO instance rides the params).
        ...(from !== undefined ? { from: dragEndpointWire(from) } : {}),
        ...(to !== undefined ? { to: dragEndpointWire(to) } : {}),
        ...(steps !== undefined ? { steps } : {}),
        ...(actions !== undefined ? { actions: actions.map(actActionItemWire) } : {}),
        ...(includeSnapshot !== undefined ? { includeSnapshot } : {}),
        ...(snapshotMode !== undefined ? { snapshotMode } : {}),
        ...(includeScreenshot !== undefined ? { includeScreenshot } : {}),
      },
      signal,
    );
    // 0.9.3: mixed [text, image] content when an inline screenshot rode along.
    return withInlineScreenshotContent(result as unknown as Record<string, unknown>);
  }
}

/**
 * `browser_fill_secret` — fill a login form from a vault secret, addressed by
 * its key name. The Hub resolves the secret (local vault or external
 * provider-bound), checks the secret's own `allowed_domains` policy against
 * the session's live host, and sends only the username/password fields to the
 * navigator. Values are never
 * returned — only the list of filled field names plus a status. Secrets
 * carrying MFA/TOTP material are refused with human_required — the agent
 * cannot fill those itself; an operator can complete the challenge after a
 * browser_request_takeover (the operator finishes it in the live view).
 * Anti-bot challenges are otherwise completed by the agent itself
 * via browser_act on the snapshot refs.
 *
 * 0.10.0 PR 3: a secret whose row carries `require_approval = 1` is NOT
 * filled synchronously — the Hub creates a `secret.browser` operation and
 * answers waiting_human; the tool waits briefly for the human decision and,
 * once approved, claims the operation (the Hub executes the fill itself at
 * claim time; the claim result is value-free). When no decision arrives in
 * the inline window the tool returns the structured waiting_human result —
 * poll wait_for_operation with the operationId.
 */
export class BrowserFillSecretTool extends BrowserTool<FillSecretDto, unknown> {
  name = "browser_fill_secret";
  override readonly annotations = {
    title: "Fill login form from secret",
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: false,
  } as const;
  description =
    "Fill a login form from a vault secret addressed by its key name (secretKey); the Hub checks the secret's allowed_domains policy against the session's live host and fills matching username/password inputs — values are never returned. " +
    'Returns {filled: [field names], status}: "filled", "no_form" (no matching input on the page), or "challenge" (an anti-bot interstitial is showing — complete it with browser_act on the snapshot refs, then retry the fill). ' +
    "Optionally target a specific snapshot input with ref+field. " +
    "Secrets carrying MFA/TOTP material are refused with human_required — the agent cannot complete those itself; request an operator takeover with browser_request_takeover and the operator completes the challenge in the live view. Other challenges are completed by the agent itself via browser_act. " +
    "If the secret requires human approval, the tool waits briefly for a decision; when none arrives it returns a structured waiting_human result with the operationId — poll wait_for_operation with it; the approved fill executes on the Hub at claim time and returns the same value-free {filled, status} shape.";
  inputSchema = FillSecretDto.toJsonSchema();
  protected readonly inputDto = FillSecretDto;

  /** The inline approval-wait budget (default ~5 s; test seam overrides it). */
  private readonly inlineWaitMs: number;

  constructor(api: Api, options: InlineWaitOptions = {}) {
    super(api);
    this.inlineWaitMs = options.inlineWaitMs ?? INLINE_APPROVAL_WAIT_MS;
  }

  /**
   * The `secret.browser` continuation registered in the
   * OperationContinuationRegistry (0.10.0 PR 3): the wait_for_operation ready
   * path claims the operation and this adapter hands back the VALUE-FREE
   * fill result — the Hub executed the fill, so the claim carries field
   * names and the fill status only, never secret values. No local state is
   * needed, so there is no beforeClaim hook.
   */
  readonly continuation: OperationContinuation = {
    kind: "secret.browser",
    afterClaim: (ctx) => {
      const claim = readSecretBrowserClaim(ctx.claim);
      return {
        filled: claim.filled,
        status: claim.status,
        ...(claim.challenge !== undefined ? { challenge: claim.challenge } : {}),
      };
    },
  };

  protected async run(
    { sessionId, secretKey, ref, field }: FillSecretDto,
    signal?: AbortSignal,
  ): Promise<unknown> {
    if (ref !== undefined && field === undefined) {
      throw new Error("Invalid input: field is required when ref is given.");
    }
    const result = await this.api.browserFillSecret(sessionId, secretKey, ref, field, signal);
    if (!isWaitingHumanResult(result)) {
      // Sync fast-path unchanged: the value-free fill answer.
      return result;
    }
    // Approval-gated secret (0.10.0 PR 3): a short abortable inline wait
    // over operations.wait slices; a decision inside the window continues
    // seamlessly through the one-shot operations.claim, where the Hub
    // executes the fill itself.
    const waited = await waitInlineForOperation(this.api, result.operationId, {
      totalMs: this.inlineWaitMs,
      signal,
    });
    if (waited.outcome === "still_waiting") {
      return {
        status: "waiting_human",
        operationId: result.operationId,
        expiresAt: result.expiresAt,
        summary: result.summary,
      };
    }
    if (waited.outcome === "consumed") return operationConsumedResult(waited.snapshot);
    if (waited.outcome === "terminal") return operationTerminalResult(waited.snapshot);
    const claimed = await claimOperationOnce(this.api, result.operationId, signal);
    if (claimed.outcome === "error") return claimed.result;
    const claim = readSecretBrowserClaim(claimed.claim);
    return {
      filled: claim.filled,
      status: claim.status,
      ...(claim.challenge !== undefined ? { challenge: claim.challenge } : {}),
    };
  }
}

/**
 * `browser_request_takeover` (HITP Phase 1 PR 3) — ask a human operator to
 * take exclusive control of the session (e.g. to solve a CAPTCHA, MFA or
 * other challenge the agent cannot complete itself). The Hub creates a
 * `browser.takeover` operation (waiting_human, requires_approval = 0) and
 * answers its id; the agent waits through wait_for_operation. While the
 * operator holds the lease, every other browser_* call on the session fails
 * with takeover_active (browser_close still works and cancels the
 * takeover). When the operator releases control, the operation becomes
 * ready and the claim returns VALUE-FREE release metadata — then
 * browser_snapshot observes the current page state.
 *
 * Duplicate calls while a takeover is requested or active return the SAME
 * operation (the Hub's synchronous in-memory state check is the primary
 * idempotency layer). If the operator already holds the session without a
 * linked operation (operator-initiated takeover), the request attaches a
 * new operation to the existing lease instead of minting a second one.
 *
 * Like browser_fill_secret, the tool waits briefly inline for the operator
 * (default ~5 s); when no release arrives in that window it returns the
 * structured waiting_human answer and the agent polls wait_for_operation.
 */
export class BrowserRequestTakeoverTool extends BrowserTool<
  BrowserRequestTakeoverInputDto,
  unknown
> {
  name = "browser_request_takeover";
  override readonly annotations = {
    title: "Request operator takeover",
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  } as const;
  description =
    "Ask a human operator to take over this browser session (e.g. to solve a CAPTCHA or MFA challenge you cannot complete yourself). " +
    'Returns {operationId, status: "waiting_human", expiresAt, sessionId} — wait for the operator with wait_for_operation(operationId). ' +
    "While the operator holds control, other browser_* calls on this session fail with takeover_active (browser_close still works and ends the takeover). " +
    "When the operator releases control, wait_for_operation claims the operation and returns a value-free released result — then call browser_snapshot to observe the current page state. " +
    "Duplicate calls while a takeover is pending or active return the same operation.";
  inputSchema = BrowserRequestTakeoverInputDto.toJsonSchema();
  protected readonly inputDto = BrowserRequestTakeoverInputDto;

  /** The inline operator-wait budget (default ~5 s; test seam overrides it). */
  private readonly inlineWaitMs: number;

  constructor(api: Api, options: InlineWaitOptions = {}) {
    super(api);
    this.inlineWaitMs = options.inlineWaitMs ?? INLINE_APPROVAL_WAIT_MS;
  }

  /**
   * The VALUE-FREE released answer shared by the inline claim path and the
   * wait_for_operation continuation: the session id plus a safe hint — never
   * input, pixels or page content.
   */
  private releasedResult(claim: Parameters<typeof readBrowserTakeoverClaim>[0]): unknown {
    const parsed = readBrowserTakeoverClaim(claim);
    return {
      sessionId: parsed.sessionId,
      released: true,
      hint: "Operator released control. Call browser_snapshot to observe the current page state.",
    };
  }

  /**
   * The `browser.takeover` continuation registered in the
   * OperationContinuationRegistry: wait_for_operation's ready path claims
   * the operation and this adapter hands back the value-free released
   * result with the browser_snapshot hint.
   */
  readonly continuation: OperationContinuation = {
    kind: "browser.takeover",
    afterClaim: (ctx) => this.releasedResult(ctx.claim),
  };

  protected async run(
    { sessionId, reason }: BrowserRequestTakeoverInputDto,
    signal?: AbortSignal,
  ): Promise<unknown> {
    const result: BrowserRequestTakeoverResult = await this.api.browserRequestTakeover(
      sessionId,
      reason,
      signal,
    );
    // Short abortable inline wait over operations.wait slices (same pattern
    // as browser_fill_secret): an operator who releases inside the window
    // continues seamlessly through the one-shot claim; otherwise the
    // structured waiting_human answer returns and the agent polls
    // wait_for_operation with the operationId.
    const waited = await waitInlineForOperation(this.api, result.operationId, {
      totalMs: this.inlineWaitMs,
      signal,
    });
    if (waited.outcome === "still_waiting") {
      return {
        status: "waiting_human",
        operationId: result.operationId,
        expiresAt: result.expiresAt,
        sessionId: result.sessionId,
        hint: "Call wait_for_operation with the same operationId to keep waiting for the operator.",
      };
    }
    if (waited.outcome === "consumed") return operationConsumedResult(waited.snapshot);
    if (waited.outcome === "terminal") return operationTerminalResult(waited.snapshot);
    const claimed = await claimOperationOnce(this.api, result.operationId, signal);
    if (claimed.outcome === "error") return claimed.result;
    return this.releasedResult(claimed.claim);
  }
}

/**
 * `browser_screenshot` — a screenshot of the current page as a native MCP
 * `image` content block (not JSON text). This client advertises
 * `browser_direct_media_v1` in HELLO, so the Hub answers a metadata-only
 * artifact descriptor and TcpApi fetches the raw bytes over the direct
 * :9444 media path (EgressManager.fetchArtifact, sha256-validated, 2 MiB
 * cap) and base64-codes them locally; against an older Hub the answer stays
 * inline base64 within the ops frame budget (`screenshot_too_large` when
 * even the minimum quality cannot fit).
 *
 * Disclosure protection: password inputs are masked (solid black boxes) in
 * every capture. After a fill_secret, the navigator also scans the page for
 * the injected password rendered in plain text (a Show-password toggle or
 * page JS copying the value into visible text) and refuses the screenshot
 * with `screenshot_blocked_sensitive` until the password is hidden or the
 * page navigates away. An operator can also take over the session
 * (browser_request_takeover) — the live view applies the same suppression,
 * so no pixel channel leaks the password either way.
 */
export class BrowserScreenshotTool extends BrowserTool<SessionIdDto, unknown> {
  name = "browser_screenshot";
  override readonly annotations = {
    title: "Capture page screenshot",
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  } as const;
  description =
    "Capture a screenshot of the current page as a native MCP image content block (JPEG). " +
    'If you just called browser_navigate or browser_act, prefer includeScreenshot: true on that call (or autoScreenshot: "on_change" on browser_open) — the visual arrives in the same round-trip instead of this extra call. ' +
    "Use only for visual layout, images or non-ARIA widgets (e.g. canvas or shadow-DOM challenge widgets you need to click_at) — prefer browser_snapshot for reading page content and finding actionable refs. " +
    "Password inputs are always masked; after a fill_secret, a filled password visible in plain text fails the call with screenshot_blocked_sensitive (hide it or navigate away, then retry), and an oversized capture fails with artifact_too_large.";
  inputSchema = SessionIdDto.toJsonSchema();
  protected readonly inputDto = SessionIdDto;

  protected async run({ sessionId }: SessionIdDto, signal?: AbortSignal): Promise<unknown> {
    const result: BrowserScreenshotResult = await this.api.browserScreenshot(sessionId, signal);
    // Return native MCP image content — the handler picks up $mcpContent and
    // sends it as an image block instead of JSON text.
    return {
      [MCP_CONTENT_KEY]: [
        {
          type: "image",
          data: result.imageBase64,
          mimeType: result.mimeType,
        },
      ],
    };
  }
}

/**
 * `browser_downloads` — list a session's recent file-download descriptors
 * (navigator file download support). Metadata ONLY: {artifactId, filename,
 * mimeType: "application/octet-stream", byteLength, sha256, expiresAt} per
 * download, chronological oldest first, from the Hub's bounded per-session
 * ring buffer (async JS-triggered downloads that fired after browser_act
 * returned are included). The bytes are never relayed over MCP or the Hub —
 * save them with `browser_download_save`, which fetches them over the
 * direct :9444 media path (sha256-verified, 20 MiB per-download cap).
 */
export class BrowserDownloadsTool extends BrowserTool<SessionIdDto, DownloadArtifactDescriptor[]> {
  name = "browser_downloads";
  override readonly annotations = {
    title: "List session downloads",
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  } as const;
  description =
    "List a browser session's recent file downloads (metadata only): {artifactId, filename, mimeType, byteLength, sha256, expiresAt} each, oldest first, including downloads that fired asynchronously after browser_navigate/browser_act returned. " +
    "The bytes are never included — save a download to a local path with browser_download_save. " +
    "navigate/act results also carry a download descriptor directly when that call triggered the download.";
  inputSchema = SessionIdDto.toJsonSchema();
  protected readonly inputDto = SessionIdDto;

  protected async run(
    { sessionId }: SessionIdDto,
    signal?: AbortSignal,
  ): Promise<DownloadArtifactDescriptor[]> {
    return await this.api.browserDownloads(sessionId, signal);
  }
}

/**
 * `browser_download_save` — save one downloaded file to a local path
 * (navigator file download support; CLIENT-LOCAL, no Hub op). The descriptor
 * comes from `browser_downloads` or a navigate/act result; the bytes are
 * fetched over the direct :9444 media path via the session's egress tunnel
 * (sha256-verified against the descriptor, 20 MiB per-download cap) and
 * written atomically: a unique temp file in the same directory is renamed
 * over the destination.
 *
 * Path safety (0.10.4 T26a): destPath must be absolute and `..`-free
 * (validated here), must stay inside the safe download root
 * (`MUZZLE_DOWNLOAD_DIR`, default `<workspace>/muzzle-downloads`), and must
 * not contain dotfile components (`.ssh`, `.bashrc`, …) or muzzle-internal
 * file names (`muzzle-mcp`, `activate.json`); a symbolic-link destination
 * is ALWAYS refused (even with overwrite: true), an existing regular file
 * is refused unless overwrite: true, and an executable target is refused
 * even then — a download never replaces an executable.
 */
export class BrowserDownloadSaveTool extends BrowserTool<
  BrowserDownloadSaveDto,
  BrowserDownloadSaveResult
> {
  name = "browser_download_save";
  override readonly annotations = {
    title: "Save downloaded file",
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: false,
  } as const;
  description =
    "Save a downloaded file to a local path; artifactId comes from browser_downloads or the download descriptor in a browser_navigate/browser_act result. " +
    "The bytes are fetched over the direct media path (sha256-verified, 20 MiB cap) and written atomically to destPath (absolute, no .. segments). Returns {path, byteLength, sha256}. " +
    "destPath must stay inside the safe download root (MUZZLE_DOWNLOAD_DIR, default <workspace>/muzzle-downloads); dotfile paths (.ssh, .bashrc, ...) and muzzle-internal files (muzzle-mcp, activate.json) are refused. " +
    "A symbolic-link destination is always refused; an existing file is refused unless overwrite: true; an executable target is refused even then; an unknown artifactId fails with download_not_found (list the session's downloads with browser_downloads first).";
  inputSchema = BrowserDownloadSaveDto.toJsonSchema();
  protected readonly inputDto = BrowserDownloadSaveDto;

  protected async run(
    value: BrowserDownloadSaveDto,
    signal?: AbortSignal,
  ): Promise<BrowserDownloadSaveResult> {
    // runPlan already answers a fresh object with only the defined fields,
    // and the validated shape is exactly BrowserDownloadSaveParams — the
    // field-by-field rebuild was redundant.
    return await this.api.browserDownloadSave(value, signal);
  }
}

/**
 * `browser_close` — destroy the browser context. Also accepts
 * already-terminated sessions so local state can always be torn down. For a
 * recordVideo session the answer carries a metadata-only recording descriptor
 * (Phase 1); the video bytes are never downloaded over MCP — retrieval is
 * operator/admin-only via the Hub artifact relay during the bounded
 * post-close retention window. For a profile-bound session (persistent
 * sessions, Phase 1) the answer carries `profileSaved: true` when the
 * session's cookies/storage were saved into the named profile.
 */
export class BrowserCloseTool extends BrowserTool<SessionIdDto, BrowserCloseResult> {
  name = "browser_close";
  override readonly annotations = {
    title: "Close browser session",
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  } as const;
  description =
    "Close a browser session, destroy its context, and free its slot and profile lock. Returns {ok: true}; a recordVideo session also returns a metadata-only recording descriptor (the video bytes are never fetchable by the agent over MCP). " +
    "A profile-bound session returns profileSaved: true when its cookies/storage were saved into the named profile (restored on the next browser_open with the same name); unnamed sessions keep cookies in RAM only, wiped at close.";
  inputSchema = SessionIdDto.toJsonSchema();
  protected readonly inputDto = SessionIdDto;

  protected async run(
    { sessionId }: SessionIdDto,
    signal?: AbortSignal,
  ): Promise<BrowserCloseResult> {
    // The close answer may carry a recording descriptor (metadata only,
    // Phase 1 recordVideo) and profileSaved (Phase 1 persistent profiles) —
    // passed through to the caller. The video bytes are never fetched over
    // MCP: retrieval is operator-only via the Hub artifact relay during the
    // bounded post-close retention window.
    return await this.api.browserClose(sessionId, signal);
  }
}

/**
 * `browser_profiles_list` input: no properties — any key is rejected by the
 * STRICT options (the op takes `{}`).
 */
export class BrowserProfilesListInputDto extends Validator {
  static override readonly validateOptions: CompileOptions = BROWSER_VALIDATE_OPTIONS;
}

/**
 * `browser_profiles_list` — list the calling exclave's saved persistent
 * browser profiles (Phase 1). Scoped to this exclave by the Hub.
 */
export class BrowserProfilesListTool extends BrowserTool<
  BrowserProfilesListInputDto,
  BrowserProfilesListResult
> {
  name = "browser_profiles_list";
  override readonly annotations = {
    title: "List browser profiles",
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  } as const;
  description =
    "List this exclave's saved browser profiles: {name, lastUsedAt, expiresAt, inUse} each (epoch ms); inUse is true while a live session is bound to the profile (browser_profile_delete refuses it then). " +
    "Profiles expire after 30 days idle, limited to 10 per exclave. Pass a name to browser_open's profile argument to restore that profile's cookies/storage.";
  inputSchema = BrowserProfilesListInputDto.toJsonSchema();
  protected readonly inputDto = BrowserProfilesListInputDto;
  override readonly acceptsUndefinedInput = true;

  protected async run(
    _input: BrowserProfilesListInputDto,
    signal?: AbortSignal,
  ): Promise<BrowserProfilesListResult> {
    return await this.api.browserProfilesList(signal);
  }
}

/**
 * `browser_profile_delete` input: the SHARED required `profile` field
 * (@muzzle/protocol/browser-dto BrowserProfileNameFieldsDto — the same name
 * constraint the Hub's `browser.profile.delete` params enforce).
 */
@JsonSchema({
  fields: {
    profile: {
      description: `Name of the saved profile to delete (${BROWSER_PROFILE_NAME_MESSAGE})`,
    },
  },
  note: "Strict DTO over the shared BrowserProfileNameFieldsDto: unknown keys and malformed profile names are rejected.",
})
export class BrowserProfileDeleteInputDto extends BrowserProfileNameFieldsDto {
  static override readonly validateOptions: CompileOptions = BROWSER_VALIDATE_OPTIONS;
}

/**
 * `browser_profile_delete` — delete one saved persistent browser profile by
 * name (Phase 1). Fails with `profile_in_use` while a live session is bound
 * to it and `not_found` when the name is unknown.
 */
export class BrowserProfileDeleteTool extends BrowserTool<
  BrowserProfileDeleteInputDto,
  { ok: boolean }
> {
  name = "browser_profile_delete";
  override readonly annotations = {
    title: "Delete browser profile",
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: true,
    openWorldHint: false,
  } as const;
  description =
    "Delete a saved browser profile by name. Fails with profile_in_use while a session is using it (close that session with browser_close first) and not_found when the name is unknown (see browser_profiles_list). " +
    "Usually only needed to free a slot (10 per exclave) or drop a credential set's stored cookies/storage for good.";
  inputSchema = BrowserProfileDeleteInputDto.toJsonSchema();
  protected readonly inputDto = BrowserProfileDeleteInputDto;

  protected async run(
    { profile }: BrowserProfileDeleteInputDto,
    signal?: AbortSignal,
  ): Promise<{ ok: boolean }> {
    return await this.api.browserProfileDelete(profile, signal);
  }
}

/** All thirteen browser tools, in wire order (browser_download_save is client-local). */
export const BROWSER_TOOLS = [
  BrowserOpenTool,
  BrowserNavigateTool,
  BrowserReloadTool,
  BrowserSnapshotTool,
  BrowserActTool,
  BrowserFillSecretTool,
  BrowserRequestTakeoverTool,
  BrowserScreenshotTool,
  BrowserDownloadsTool,
  BrowserDownloadSaveTool,
  BrowserCloseTool,
  BrowserProfilesListTool,
  BrowserProfileDeleteTool,
] as const;

/**
 * The real tool registration loop of the MCP client (src/index.ts): instantiate
 * the thirteen tools from the BROWSER_TOOLS catalog so the listed set cannot
 * drift from the tool definitions, and register the approval-gated fill
 * tool's and the takeover tool's continuations so wait_for_operation claims
 * a ready secret.browser / browser.takeover operation through them.
 * Extracted here (CR16-02) so the loop itself is unit-testable — the entry
 * script cannot be imported. Fail-closed listing: the tools are always
 * present; a Hub without the browser.* capabilities rejects the calls
 * locally.
 */
export function registerBrowserTools(
  api: Api,
  continuations: OperationContinuationRegistry,
): BrowserTool<unknown, unknown>[] {
  const tools = BROWSER_TOOLS.map((ToolClass) => new ToolClass(api));
  for (const tool of tools) {
    if (tool instanceof BrowserFillSecretTool || tool instanceof BrowserRequestTakeoverTool) {
      continuations.register(tool.continuation);
    }
  }
  return tools;
}
