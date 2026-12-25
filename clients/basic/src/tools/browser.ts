/**
 * Browser tools — the MCP face of the action-only `browser.*` ops plane
 * (`docs/design/navigator.md`).
 *
 * Eleven tools: ten wrap the ten Hub ops one-to-one, and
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
  BrowserSnapshotFieldsDto,
  MAX_SNAPSHOT_DEPTH,
  normalizeSnapshotCompanion,
} from "@muzzle/protocol/browser-dto";
import { MEDIA_ARTIFACT_ID_RE } from "@muzzle/protocol/egress-policy";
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
  Matches,
  MaxLength,
  STRICT_VALIDATE_OPTIONS,
  Validator,
} from "@muzzle/validator";
import type { BrowserProfilesListResult, BrowserScreenshotResult } from "../api";
import { MCP_CONTENT_KEY } from "../mcp";
import { Tool } from ".";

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

class SessionIdDto extends Validator {
  @Matches(SESSION_ID_RE, SESSION_ID_MESSAGE)
  @IsString(SESSION_ID_MESSAGE)
  sessionId: string;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: ROOT_MESSAGE,
  };
}

class NavigateDto extends BrowserNavigateFieldsDto {
  @Matches(SESSION_ID_RE, SESSION_ID_MESSAGE)
  @IsString(SESSION_ID_MESSAGE)
  sessionId: string;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: ROOT_MESSAGE,
  };
}

/**
 * `browser_snapshot` input (0.9.2): the SHARED browser_snapshot contract
 * (@muzzle/protocol/browser-dto BrowserSnapshotFieldsDto - optional `mode`
 * ("full" default / "compact" / "interactive") and optional `maxDepth`
 * 1..32) plus this surface's sessionId. The compaction runs navigator-side
 * on the already-redacted snapshot, so the client cannot drift from the
 * Hub's op params and the navigator's control-API body.
 */
class SnapshotDto extends BrowserSnapshotFieldsDto {
  @Matches(SESSION_ID_RE, SESSION_ID_MESSAGE)
  @IsString(SESSION_ID_MESSAGE)
  sessionId: string;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: ROOT_MESSAGE,
  };
}

/**
 * `browser_act` input: the SHARED browser_act contract
 * (@muzzle/protocol/browser-dto BrowserActInputDto — action whitelist, ref
 * shape, coordinate caps, text/key caps, the companion rule, the
 * single-or-batch mode rule for actions[] and the opt-in includeSnapshot)
 * plus this surface's sessionId. The companion and mode rules run inside the
 * shared DTO, so a missing/conflicting companion or a mixed single+batch
 * body fails here with the shared message instead of a late Hub/navigator
 * error.
 */
class ActDto extends BrowserActInputDto {
  @Matches(SESSION_ID_RE, SESSION_ID_MESSAGE)
  @IsString(SESSION_ID_MESSAGE)
  sessionId: string;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: ROOT_MESSAGE,
  };
}

class FillSecretDto extends Validator {
  @Matches(SESSION_ID_RE, SESSION_ID_MESSAGE)
  @IsString(SESSION_ID_MESSAGE)
  sessionId: string;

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

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: ROOT_MESSAGE,
  };
}

/**
 * `browser_download_save` input (navigator file download support):
 * sessionId + artifactId wire shapes, and `destPath` — absolute and
 * `..`-free via the shared `isAbsolutePath` predicate (@muzzle/validator),
 * composed with a control-character ban and a length cap. The live
 * filesystem checks (symlink / existing-file refusal) are domain logic in
 * TcpApi's atomic write, not DTO shape validation.
 */
const ARTIFACT_ID_MESSAGE = "artifactId must be 32 lowercase hex characters";
const DEST_PATH_MAX_LENGTH = 4096;
const DEST_PATH_MESSAGE =
  "destPath must be an absolute path without .. segments or control characters " +
  `(at most ${DEST_PATH_MAX_LENGTH} chars)`;
// biome-ignore lint/suspicious/noControlCharactersInRegex: matching control characters is the point — they must be rejected
const DEST_PATH_NO_CONTROL_RE = /^[^\x00-\x1f\x7f]+$/;

class BrowserDownloadSaveDto extends Validator {
  @Matches(SESSION_ID_RE, SESSION_ID_MESSAGE)
  @IsString(SESSION_ID_MESSAGE)
  sessionId: string;

  @Matches(MEDIA_ARTIFACT_ID_RE, ARTIFACT_ID_MESSAGE)
  @IsString(ARTIFACT_ID_MESSAGE)
  artifactId: string;

  // TC39 bottom-up: @IsString runs first, then the length cap, the
  // control-char ban and finally the absolute/`..`-free predicate.
  @Custom(isAbsolutePath, DEST_PATH_MESSAGE)
  @Matches(DEST_PATH_NO_CONTROL_RE, DEST_PATH_MESSAGE)
  @MaxLength(DEST_PATH_MAX_LENGTH, DEST_PATH_MESSAGE)
  @IsString(DEST_PATH_MESSAGE)
  destPath: string;

  @IsBoolean()
  @IsOptional()
  overwrite?: boolean;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: ROOT_MESSAGE,
  };
}

/**
 * Domain logic note: the act companion rule (which of ref/text/key/x/y must
 * be present or absent per action) is NOT re-checked here — it lives in the
 * shared BrowserActFieldsDto this tool's ActDto extends (one contract across
 * the client tool, the Hub op params and the navigator control DTO).
 * click_at is the coordinate fallback for elements rendered but absent from
 * the aria snapshot (shadow-DOM / unevaluable challenge widgets): it needs
 * x+y and no ref/text/key. The ref actions must not carry x/y (they were
 * unknown keys — rejected by the strict options — before click_at existed).
 */
function firstIssue(result: { ok: boolean; issues?: { message: string }[] }): Error {
  return new Error(result.issues?.[0]?.message ?? "Invalid input.");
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

// --- the eleven tools --------------------------------------------------------

/**
 * `browser_open` input: the SHARED optional `profile` field
 * (@muzzle/protocol/browser-dto BrowserOpenProfileFieldsDto — the same name
 * constraint the Hub's `browser.open` params enforce, so the two surfaces
 * cannot drift) plus this surface's `recordVideo` opt-in (Phase 1). The
 * STRICT unknown-key policy is inherited from the shared base class.
 */
class BrowserOpenInputDto extends BrowserOpenProfileFieldsDto {
  @IsBoolean()
  @IsOptional()
  recordVideo?: boolean;
}

/**
 * `browser_open` — launch a Hub/Navigator browser session bound to this
 * exclave and Hub tunnel session. Returns the `sessionId` every other
 * browser tool needs. Close the session with `browser_close` when done.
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
 * with the same name. Operator notes (plaintext profile storage on the
 * navigator host volume, host-disk encryption, volume monitoring) live here
 * in the source docs, not in the agent-facing description.
 */
export class BrowserOpenTool extends Tool {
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
    "Use it once at the start of a browsing task and close the session with browser_close when done. " +
    "Optional profile attaches a named persistent profile whose cookies/storage survive browser_close; optional recordVideo records the session to a .webm artifact whose bytes are never returned over MCP.";
  inputSchema = {
    type: "object",
    properties: {
      recordVideo: {
        type: "boolean",
        description:
          "Opt-in (default off): record the session as a .webm artifact; browser_close returns a metadata-only descriptor (bytes never fetchable by the agent over MCP). Discarded at close when a password was filled via browser_fill_secret",
      },
      profile: {
        type: "string",
        description: `Optional persistent profile name (${BROWSER_PROFILE_NAME_MESSAGE}). Browsing data survives browser_close and is restored on the next open with the same name. Recommended: one profile per credential set or site identity.`,
      },
      autoScreenshot: {
        type: "string",
        enum: ["off", "on_change"],
        description:
          'Optional (default "off"): "on_change" attaches a bounded inline JPEG (<= 48 KiB base64, password inputs masked) to navigate/act results — deduplicated by frame hash (screenshotUnchanged) and suppressed with screenshotOmitted "sensitive_page" while a filled password is armed',
      },
    },
    additionalProperties: false,
  };

  async execute(input: unknown) {
    // Default behavior unchanged: no arguments → no recording, no profile.
    const validated = BrowserOpenInputDto.validate(input ?? {});
    if (!validated.ok) throw firstIssue(validated);
    const { recordVideo, profile, autoScreenshot } = validated.value;
    return await this.api.browserOpen({
      ...(recordVideo === true ? { recordVideo: true } : {}),
      ...(profile !== undefined ? { profile } : {}),
      ...(autoScreenshot !== undefined ? { autoScreenshot } : {}),
    });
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
 * `includeSnapshot` (opt-in, default false: the post-navigation snapshot
 * rides in the result, bounded by the ops frame budget; a snapshot failure
 * never fails the navigation — the result carries a structured
 * `snapshotOmitted` reason instead). 0.9.7: `snapshotMode` implies the
 * snapshot — an omitted `includeSnapshot` is normalized to true at every
 * surface, so interactive flows get refs in the same round-trip without
 * remembering the flag.
 *
 * Navigator file download support: when the navigation triggers a file
 * download, the result carries a metadata-only `download` descriptor
 * ({artifactId, filename, mimeType, byteLength, sha256, expiresAt} — never
 * the bytes). List a session's downloads with `browser_downloads` and save
 * the bytes to a local path with `browser_download_save`.
 */
export class BrowserNavigateTool extends Tool {
  name = "browser_navigate";
  override readonly annotations = {
    title: "Navigate browser session",
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: true,
  } as const;
  description =
    "Navigate a browser session to an https:// URL. Returns {url, title, httpStatus} of the final page plus challenge state {detected, kind} when an anti-bot interstitial is showing — on a challenge page, take a browser_snapshot and complete the challenge with browser_act instead of retrying. " +
    'For interactive flows prefer includeSnapshot: true with snapshotMode "interactive" or "compact" (snapshotMode alone implies includeSnapshot) — refs arrive in the same round-trip, no separate browser_snapshot or browser_screenshot call needed; a snapshot problem never fails the navigation (snapshotOmitted carries a reason code). ' +
    "A navigation-triggered file download returns a metadata-only download descriptor (never the bytes) — save it with browser_download_save.";
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
      url: {
        type: "string",
        description: "https:// URL to navigate to",
      },
      waitUntil: {
        type: "string",
        enum: ["load", "domcontentloaded"],
        description:
          'Optional wait condition: "load" (default) or "domcontentloaded" (faster on heavy pages — resolves when the HTML is parsed)',
      },
      includeSnapshot: {
        type: "boolean",
        description:
          'Optional (default false): also return the post-navigation aria snapshot in the result — pass true (or snapshotMode, which implies it) to get refs in the same round-trip; pair with snapshotMode "compact"/"interactive" on large pages to stay within the budget. If the capture fails, the result carries snapshotOmitted with a reason code (snapshot_too_large / snapshot_timeout / snapshot_blocked_sensitive / snapshot_unredactable / snapshot_not_settled / snapshot_capture_failed / snapshot_failed) instead of failing the navigation',
      },
      snapshotMode: {
        type: "string",
        enum: ["full", "compact", "interactive"],
        description:
          'Optional mode for the included snapshot: "full" (default), "compact" or "interactive" — same values as the standalone browser_snapshot mode parameter (maxDepth is standalone-only). "compact"/"interactive" keep large pages within the result budget. Implies includeSnapshot when omitted; rejects an explicit includeSnapshot: false',
      },
      includeScreenshot: {
        type: "boolean",
        description:
          "Optional (default false): also attach a bounded inline JPEG (<= 48 KiB base64, password inputs masked) as an image content block. Never fails the navigation — screenshotOmitted carries a reason code (too_large / sensitive_page / screenshot_blocked_sensitive / screenshot_unmaskable / screenshot_timeout / screenshot_failed)",
      },
    },
    required: ["sessionId", "url"],
    additionalProperties: false,
  };

  async execute(input: unknown) {
    const validated = NavigateDto.validate(input);
    if (!validated.ok) throw firstIssue(validated);
    // 0.9.7: a snapshotMode with includeSnapshot omitted implies the
    // snapshot — normalize to includeSnapshot: true so the mode reaches the
    // capture (an explicit false + mode was already rejected by the DTO).
    const { sessionId, url, waitUntil, includeSnapshot, snapshotMode, includeScreenshot } =
      normalizeSnapshotCompanion(validated.value);
    const result = await this.api.browserNavigate(sessionId, url, {
      ...(waitUntil !== undefined ? { waitUntil } : {}),
      ...(includeSnapshot !== undefined ? { includeSnapshot } : {}),
      ...(snapshotMode !== undefined ? { snapshotMode } : {}),
      ...(includeScreenshot !== undefined ? { includeScreenshot } : {}),
    });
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
 * - "full" (default): the complete redacted aria tree - backward-compatible.
 * - "compact": prunes empty structural wrappers, collapses single-child
 *   chains, truncates long static text; scopes to the topmost [modal]
 *   dialog only when one is explicitly reflected.
 * - "interactive": keeps only actionable controls plus minimal named
 *   ancestor context (row/listitem/form/dialog/region/navigation/main) that
 *   disambiguates duplicate controls; drops static text and unnamed
 *   wrappers. A page with zero interactive elements returns an empty
 *   snapshot - fall back to "compact" or "full" to read static content.
 * Optional `maxDepth` (1..32) caps the emitted tree depth; clipped children
 * are replaced by a `- ... [truncated]` marker line.
 */
export class BrowserSnapshotTool extends Tool {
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
    'On large pages the default "full" mode can exceed the size budget and fail with snapshot_too_large — retry with mode "compact" or "interactive" (smaller, refs preserved) instead of falling back to browser_screenshot. ' +
    "Input values are redacted and cookies never appear; while a filled password is visible in plain text the snapshot is refused with snapshot_blocked_sensitive (hide it or navigate away first).";
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
      mode: {
        type: "string",
        enum: ["full", "compact", "interactive"],
        description:
          'Optional snapshot mode (default "full"). "full" can exceed the size budget on large pages (fails with snapshot_too_large) — prefer "compact" (prunes empty wrappers/chains, truncates long static text) or "interactive" (only actionable controls plus minimal named context; empty when the page has no interactive elements — fall back to "compact"/"full" for static content). Refs are preserved verbatim in every mode',
      },
      maxDepth: {
        type: "integer",
        minimum: 1,
        maximum: MAX_SNAPSHOT_DEPTH,
        description:
          "Optional depth cap (top-level nodes are depth 1); clipped children are replaced by a '- ... [truncated]' marker",
      },
    },
    required: ["sessionId"],
    additionalProperties: false,
  };

  async execute(input: unknown) {
    const validated = SnapshotDto.validate(input);
    if (!validated.ok) throw firstIssue(validated);
    const { sessionId, mode, maxDepth } = validated.value;
    return await this.api.browserSnapshot(sessionId, {
      ...(mode !== undefined ? { mode } : {}),
      ...(maxDepth !== undefined ? { maxDepth } : {}),
    });
  }
}

/**
 * `browser_act` — one whitelisted action (click/fill/type/press on a snapshot
 * ref, or click_at at viewport pixel coordinates), or a BATCH of actions in
 * one call. No arbitrary selectors, no evaluate, no raw CDP.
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
 * widgets). A click-initiated navigation may still be in flight when
 * urlChanged is read — take a browser_snapshot to observe the result.
 */
export class BrowserActTool extends Tool {
  name = "browser_act";
  override readonly annotations = {
    title: "Perform browser action",
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: true,
  } as const;
  description =
    "Perform one whitelisted action on a browser session — click/fill/type/press on a snapshot ref from browser_snapshot, or click_at at viewport pixel coordinates — or a batch of 1-16 actions via actions[] in one round-trip. " +
    'Example: {action: "click", ref: "e12"}; batch: {actions: [{action: "fill", ref: "e3", text: "alice"}, {action: "press", ref: "e3", key: "Enter"}]}. ' +
    "No arbitrary selectors or JavaScript evaluation; complete anti-bot challenges yourself (e.g. click the Turnstile checkbox) — there is no human-takeover flow. " +
    "Returns {ok, url, title, urlChanged} plus per-action statuses in batch mode; a stale ref fails fast with act_target_unresolvable (take a fresh browser_snapshot and retry). " +
    "Prefer ref clicks; use click_at only for elements rendered but absent from the aria snapshot (e.g. shadow-DOM challenge widgets) — read its position from a browser_screenshot. " +
    'For interactive flows prefer includeSnapshot: true with snapshotMode "interactive" or "compact" (snapshotMode alone implies includeSnapshot) — fresh refs arrive in the same round-trip instead of a separate browser_snapshot call.';
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
      action: {
        type: "string",
        enum: ["click", "fill", "type", "press", "click_at"],
        description:
          "The action to perform (single-action mode; mutually exclusive with actions[]). Browser-chrome shortcuts are refused with act_native_shortcut, native picker controls with act_native_control",
      },
      ref: {
        type: "string",
        description:
          "Snapshot ref from browser_snapshot (e12, possibly frame-qualified like f1e2); required for click/fill/type/press, not allowed for click_at",
      },
      text: {
        type: "string",
        description: "Text for fill/type actions",
      },
      key: {
        type: "string",
        description: "Key name for press (e.g. Enter, Tab)",
      },
      x: {
        type: "integer",
        description: "Viewport pixel x for click_at (top-left origin); required for click_at only",
      },
      y: {
        type: "integer",
        description: "Viewport pixel y for click_at (top-left origin); required for click_at only",
      },
      actions: {
        type: "array",
        description:
          "Batched mode (mutually exclusive with the single-action fields): 1-16 actions executed in order in one round-trip, stopping at the first error, dialog or popup; the result carries per-action statuses plus the final page state. Items follow the single-action companion rules (click needs ref; fill/type need ref+text; press needs ref+key; click_at needs x+y only)",
        items: {
          type: "object",
          properties: {
            action: {
              type: "string",
              enum: ["click", "fill", "type", "press", "click_at"],
            },
            ref: { type: "string" },
            text: { type: "string" },
            key: { type: "string" },
            x: { type: "integer" },
            y: { type: "integer" },
          },
          required: ["action"],
          additionalProperties: false,
        },
      },
      includeSnapshot: {
        type: "boolean",
        description:
          'Optional (default false): also return the bounded post-op aria snapshot — pass true (or snapshotMode, which implies it) for fresh refs in the same round-trip; pair with snapshotMode "compact"/"interactive" on large pages to stay within the budget. A capture problem never fails the action; the result carries snapshotOmitted with a reason code (snapshot_too_large / snapshot_timeout / snapshot_blocked_sensitive / snapshot_unredactable / snapshot_not_settled / snapshot_capture_failed / snapshot_failed)',
      },
      snapshotMode: {
        type: "string",
        enum: ["full", "compact", "interactive"],
        description:
          'Optional mode for the included snapshot: "full" (default), "compact" or "interactive" — same values as the standalone browser_snapshot mode parameter (maxDepth is standalone-only). "compact"/"interactive" keep large pages within the result budget. Implies includeSnapshot when omitted; rejects an explicit includeSnapshot: false',
      },
      includeScreenshot: {
        type: "boolean",
        description:
          "Optional (default false): also attach a bounded inline JPEG (<= 48 KiB base64, password inputs masked) as an image content block after the final action. Never fails the action — screenshotOmitted carries a reason code (too_large / sensitive_page / screenshot_blocked_sensitive / screenshot_unmaskable / screenshot_timeout / screenshot_failed)",
      },
    },
    required: ["sessionId"],
    additionalProperties: false,
  };

  async execute(input: unknown) {
    const validated = ActDto.validate(input);
    if (!validated.ok) throw firstIssue(validated);
    // 0.9.7: a snapshotMode with includeSnapshot omitted implies the
    // snapshot — normalize to includeSnapshot: true so the mode reaches the
    // capture (an explicit false + mode was already rejected by the DTO).
    const {
      sessionId,
      action,
      ref,
      text,
      key,
      x,
      y,
      actions,
      includeSnapshot,
      snapshotMode,
      includeScreenshot,
    } = normalizeSnapshotCompanion(validated.value);
    const result = await this.api.browserAct(sessionId, {
      ...(action !== undefined ? { action } : {}),
      ...(ref !== undefined ? { ref } : {}),
      ...(text !== undefined ? { text } : {}),
      ...(key !== undefined ? { key } : {}),
      ...(x !== undefined ? { x } : {}),
      ...(y !== undefined ? { y } : {}),
      ...(actions !== undefined ? { actions } : {}),
      ...(includeSnapshot !== undefined ? { includeSnapshot } : {}),
      ...(snapshotMode !== undefined ? { snapshotMode } : {}),
      ...(includeScreenshot !== undefined ? { includeScreenshot } : {}),
    });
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
 * carrying MFA/TOTP material are refused with human_required; there is NO
 * human-takeover flow — anti-bot challenges are completed by the agent itself
 * via browser_act on the snapshot refs.
 */
export class BrowserFillSecretTool extends Tool {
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
    "Secrets carrying MFA/TOTP material are refused with human_required; challenges are completed by the agent itself via browser_act, never handed to a human.";
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
      secretKey: {
        type: "string",
        description: "Key of the login secret to fill from (see list_secrets)",
      },
      ref: {
        type: "string",
        description: "Optional snapshot ref to target a specific input; requires field",
      },
      field: {
        type: "string",
        enum: ["username", "password"],
        description: "Which field to fill when ref is given (username or password)",
      },
    },
    required: ["sessionId", "secretKey"],
    additionalProperties: false,
  };

  async execute(input: unknown) {
    const validated = FillSecretDto.validate(input);
    if (!validated.ok) throw firstIssue(validated);
    const { sessionId, secretKey, ref, field } = validated.value;
    if (ref !== undefined && field === undefined) {
      throw new Error("Invalid input: field is required when ref is given.");
    }
    return await this.api.browserFillSecret(sessionId, secretKey, ref, field);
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
 * page navigates away. There is no human-takeover flow.
 */
export class BrowserScreenshotTool extends Tool {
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
    "Use only for visual layout, images or non-ARIA widgets (e.g. canvas or shadow-DOM challenge widgets you need to click_at) — prefer browser_snapshot for reading page content and finding actionable refs. " +
    "Password inputs are always masked; after a fill_secret, a filled password visible in plain text fails the call with screenshot_blocked_sensitive (hide it or navigate away, then retry), and an oversized capture fails with artifact_too_large.";
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
    },
    required: ["sessionId"],
    additionalProperties: false,
  };

  async execute(input: unknown) {
    const validated = SessionIdDto.validate(input);
    if (!validated.ok) throw firstIssue(validated);
    const result: BrowserScreenshotResult = await this.api.browserScreenshot(
      validated.value.sessionId,
    );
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
export class BrowserDownloadsTool extends Tool {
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
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
    },
    required: ["sessionId"],
    additionalProperties: false,
  };

  async execute(input: unknown) {
    const validated = SessionIdDto.validate(input);
    if (!validated.ok) throw firstIssue(validated);
    return await this.api.browserDownloads(validated.value.sessionId);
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
 * Path safety: destPath must be absolute and `..`-free (validated here); a
 * symbolic-link destination is ALWAYS refused (even with overwrite: true);
 * an existing regular file is refused unless overwrite: true.
 */
export class BrowserDownloadSaveTool extends Tool {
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
    "A symbolic-link destination is always refused; an existing file is refused unless overwrite: true; an unknown artifactId fails with download_not_found (list the session's downloads with browser_downloads first).";
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
      artifactId: {
        type: "string",
        description:
          "Download artifact id (32 lowercase hex) from browser_downloads or a navigate/act result",
      },
      destPath: {
        type: "string",
        description:
          "Absolute local destination path (no .. segments); symlinks refused, an existing file needs overwrite: true",
      },
      overwrite: {
        type: "boolean",
        description: "Optional (default false): replace an existing regular file at destPath",
      },
    },
    required: ["sessionId", "artifactId", "destPath"],
    additionalProperties: false,
  };

  async execute(input: unknown) {
    const validated = BrowserDownloadSaveDto.validate(input);
    if (!validated.ok) throw firstIssue(validated);
    const { sessionId, artifactId, destPath, overwrite } = validated.value;
    return await this.api.browserDownloadSave({
      sessionId,
      artifactId,
      destPath,
      ...(overwrite !== undefined ? { overwrite } : {}),
    });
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
export class BrowserCloseTool extends Tool {
  name = "browser_close";
  override readonly annotations = {
    title: "Close browser session",
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  } as const;
  description =
    "Close a browser session and destroy its context — always close sessions when done. Returns {ok: true}; a recordVideo session also returns a metadata-only recording descriptor (the video bytes are never fetchable by the agent over MCP). " +
    "A profile-bound session returns profileSaved: true when its cookies/storage were saved into the named profile (restored on the next browser_open with the same name); unnamed sessions keep cookies in RAM only, wiped at close.";
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
    },
    required: ["sessionId"],
    additionalProperties: false,
  };

  async execute(input: unknown) {
    const validated = SessionIdDto.validate(input);
    if (!validated.ok) throw firstIssue(validated);
    // The close answer may carry a recording descriptor (metadata only,
    // Phase 1 recordVideo) and profileSaved (Phase 1 persistent profiles) —
    // passed through to the caller. The video bytes are never fetched over
    // MCP: retrieval is operator-only via the Hub artifact relay during the
    // bounded post-close retention window.
    return await this.api.browserClose(validated.value.sessionId);
  }
}

/**
 * `browser_profiles_list` input: no properties — any key is rejected by the
 * STRICT options (the op takes `{}`).
 */
class BrowserProfilesListInputDto extends Validator {
  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: ROOT_MESSAGE,
  };
}

/**
 * `browser_profiles_list` — list the calling exclave's saved persistent
 * browser profiles (Phase 1). Scoped to this exclave by the Hub.
 */
export class BrowserProfilesListTool extends Tool {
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
  inputSchema = {
    type: "object",
    properties: {},
    additionalProperties: false,
  };

  async execute(input: unknown) {
    const validated = BrowserProfilesListInputDto.validate(input ?? {});
    if (!validated.ok) throw firstIssue(validated);
    const result: BrowserProfilesListResult = await this.api.browserProfilesList();
    return result;
  }
}

/**
 * `browser_profile_delete` input: the SHARED required `profile` field
 * (@muzzle/protocol/browser-dto BrowserProfileNameFieldsDto — the same name
 * constraint the Hub's `browser.profile.delete` params enforce).
 */
class BrowserProfileDeleteInputDto extends BrowserProfileNameFieldsDto {
  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: ROOT_MESSAGE,
  };
}

/**
 * `browser_profile_delete` — delete one saved persistent browser profile by
 * name (Phase 1). Fails with `profile_in_use` while a live session is bound
 * to it and `not_found` when the name is unknown.
 */
export class BrowserProfileDeleteTool extends Tool {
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
  inputSchema = {
    type: "object",
    properties: {
      profile: {
        type: "string",
        description: `Name of the saved profile to delete (${BROWSER_PROFILE_NAME_MESSAGE})`,
      },
    },
    required: ["profile"],
    additionalProperties: false,
  };

  async execute(input: unknown) {
    const validated = BrowserProfileDeleteInputDto.validate(input);
    if (!validated.ok) throw firstIssue(validated);
    return await this.api.browserProfileDelete(validated.value.profile);
  }
}

/** All eleven browser tools, in wire order (browser_download_save is client-local). */
export const BROWSER_TOOLS = [
  BrowserOpenTool,
  BrowserNavigateTool,
  BrowserSnapshotTool,
  BrowserActTool,
  BrowserFillSecretTool,
  BrowserScreenshotTool,
  BrowserDownloadsTool,
  BrowserDownloadSaveTool,
  BrowserCloseTool,
  BrowserProfilesListTool,
  BrowserProfileDeleteTool,
] as const;
