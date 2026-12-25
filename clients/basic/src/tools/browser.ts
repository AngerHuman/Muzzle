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
  BROWSER_SNAPSHOT_MAX_DEPTH_MESSAGE,
  BROWSER_SNAPSHOT_MODE_MESSAGE,
  BrowserActInputDto,
  BrowserNavigateFieldsDto,
  BrowserOpenProfileFieldsDto,
  BrowserProfileNameFieldsDto,
  BrowserSnapshotFieldsDto,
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
 * Optional `recordVideo: true` (Phase 1) records the session as a .webm
 * artifact finalized at close (bounded quota; discarded when a password was
 * filled into the session — a username-only fill does not suppress it). `browser_close` returns only its metadata-only
 * descriptor — the video bytes are never downloaded over MCP and are not
 * fetchable by the agent; retrieval is operator/admin-only via the Hub
 * artifact relay during the bounded post-close retention window.
 * Optional `profile` (persistent sessions, Phase 1) attaches the session to
 * a named profile whose cookies/storage survive `browser_close` and are
 * restored on the next open with the same name.
 */
export class BrowserOpenTool extends Tool {
  name = "browser_open";
  description =
    "Open a browser session on the Hub's navigator (isolated container; browser traffic egresses through THIS exclave over per-stream TLS to the navigator ingress — never through the Hub). " +
    "Returns {sessionId} used by all other browser_* tools (plus profile/profileStatus when a profile is given). " +
    "Optional recordVideo:true records the session to a .webm artifact; browser_close returns its metadata-only descriptor — " +
    "the video bytes are NOT downloaded over MCP and not fetchable by the agent (operator/admin retrieval only, via the Hub artifact relay during the bounded post-close retention window). " +
    "Optional profile: attaches the session to a named persistent browser profile (cookies/storage survive browser_close and are restored on the next open with the same profile name; " +
    "the answer echoes profile and profileStatus created|restored). " +
    'Optional autoScreenshot: "off" (default) or "on_change" — when "on_change", browser_navigate and browser_act attach a bounded inline JPEG ' +
    "(<= 48 KiB base64) to their results, deduplicated by frame hash (screenshotUnchanged when the frame did not change) and suppressed with " +
    'screenshotOmitted "sensitive_page" while a filled password is armed on the page. browser_fill_secret never captures. ' +
    "Recommended: use one profile per credential set/site identity; profiles are stored plaintext on the navigator host volume — " +
    "the host disk and its backups must be encrypted, and operators should monitor the volume's disk usage (no per-profile size cap). " +
    "Close the session with browser_close when done — unnamed sessions hold cookies in RAM only; a profile session's state persists in the named profile.";
  inputSchema = {
    type: "object",
    properties: {
      recordVideo: {
        type: "boolean",
        description:
          "Opt-in (default off): record the session as a .webm video artifact (bounded 20 MiB cap within the 25 MiB session quota); browser_close returns a metadata-only descriptor — the bytes are not fetchable by the agent over MCP, retrieval is operator-only via the Hub artifact relay during the bounded post-close retention window. Suppressed (the recording is discarded at close) when a password was filled into the session via browser_fill_secret; a username-only fill does not suppress it.",
      },
      profile: {
        type: "string",
        description: `Optional persistent profile name (${BROWSER_PROFILE_NAME_MESSAGE}). Browsing data survives browser_close and is restored on the next open with the same name. Recommended: one profile per credential set/site identity; profiles are stored plaintext on the navigator host volume (host disk and backups must be encrypted; no per-profile size cap).`,
      },
      autoScreenshot: {
        type: "string",
        enum: ["off", "on_change"],
        description:
          'Optional (default "off", or the Hub\'s MUZZLE_BROWSER_AUTO_SCREENSHOT default): "on_change" makes browser_navigate and browser_act attach a bounded inline JPEG (<= 48 KiB base64, quality ladder, password inputs masked) to their results — deduplicated by frame hash (screenshotUnchanged: true when the frame did not change, 0 image bytes re-sent) and suppressed with screenshotOmitted "sensitive_page" while a filled password is armed on the page. browser_fill_secret never captures. An explicit includeScreenshot on navigate/act always returns the image.',
      },
    },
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
 * SpeedUp Phase 2 options: `waitUntil` ("load" default — backward-compatible;
 * "domcontentloaded" opt-in resolves as soon as the HTML is parsed, without
 * waiting for images/fonts/trackers — typically much faster on heavy pages)
 * and `includeSnapshot` (opt-in, default false: the post-navigation snapshot
 * rides in the result, bounded by the ops frame budget; a snapshot failure
 * never fails the navigation — the result carries a structured
 * `snapshotOmitted` reason instead). Keep includeSnapshot opt-in: large
 * snapshots bloat agent context.
 *
 * Navigator file download support: when the navigation triggers a file
 * download, the result carries a metadata-only `download` descriptor
 * ({artifactId, filename, mimeType, byteLength, sha256, expiresAt} — never
 * the bytes). List a session's downloads with `browser_downloads` and save
 * the bytes to a local path with `browser_download_save`.
 */
export class BrowserNavigateTool extends Tool {
  name = "browser_navigate";
  description =
    "Navigate a browser session to an https:// URL. Egress targets are enforced by the exclave policy dialer " +
    "(HTTPS port 443, public IPs only); a refused CONNECT surfaces back as not_allowed. " +
    "Returns {url, title} of the final page plus " +
    "challenge state: {detected, kind} when an anti-bot interstitial is showing (cloudflare / anubis / " +
    "generic; kind null with detected true means the scan could not verify the page). " +
    "On a challenge page, take a browser_snapshot and complete the challenge with browser_act " +
    "(e.g. click the Turnstile checkbox ref inside its iframe) instead of retrying the navigation. " +
    'Optional waitUntil: "load" (default, waits for all subresources) or "domcontentloaded" ' +
    "(faster on heavy pages — resolves when the HTML is parsed, without waiting for images/fonts/trackers). " +
    "Optional includeSnapshot: true (default false) also returns the post-navigation aria snapshot in the " +
    "result, bounded by the ops frame budget — keep it opt-in because large snapshots bloat context; " +
    "if the snapshot cannot be captured the result carries snapshotOmitted with a reason code instead of failing. " +
    'Optional snapshotMode ("full" default / "compact" / "interactive", requires includeSnapshot: true) ' +
    "compacts the included snapshot navigator-side on the already-redacted tree (refs preserved verbatim); " +
    '"interactive" keeps only actionable controls plus minimal named context - a page with zero interactive ' +
    "elements returns an empty snapshot (fall back to a standalone browser_snapshot with mode compact/full). " +
    "Optional includeScreenshot: true (default false) also attaches a bounded inline JPEG (<= 48 KiB base64, " +
    "password inputs masked) as a native image content block alongside the JSON metadata — when the session was " +
    'opened with autoScreenshot "on_change" the capture is automatic (screenshotUnchanged: true when the frame ' +
    'did not change; screenshotOmitted "sensitive_page" while a filled password is armed). A capture problem ' +
    "never fails the navigation — the result carries screenshotOmitted with a reason code instead. " +
    "If the navigation triggers a file download, the result carries a metadata-only download descriptor " +
    "({artifactId, filename, mimeType, byteLength, sha256, expiresAt} — never the bytes): list a session's " +
    "downloads with browser_downloads and save the bytes to a local path with browser_download_save.";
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
          'Optional navigation wait condition: "load" (default — waits for images/fonts/trackers) or "domcontentloaded" (faster on heavy pages — resolves when the HTML is parsed)',
      },
      includeSnapshot: {
        type: "boolean",
        description:
          "Optional (default false): also return the post-navigation aria snapshot in the result, bounded by the ops frame budget. Keep opt-in — large snapshots bloat agent context. If the snapshot cannot be captured, the result carries snapshotOmitted with a reason code instead of failing the navigation.",
      },
      snapshotMode: {
        type: "string",
        enum: ["full", "compact", "interactive"],
        description:
          'Optional mode for the included snapshot (requires includeSnapshot: true): "full" (default), "compact" (prunes empty wrappers/chains, truncates long static text) or "interactive" (only actionable controls plus minimal named context; empty snapshot when the page has zero interactive elements).',
      },
      includeScreenshot: {
        type: "boolean",
        description:
          "Optional (default false): also attach a bounded inline JPEG screenshot (<= 48 KiB base64, password inputs masked) as a native image content block next to the JSON metadata. Independent of includeSnapshot. A capture problem never fails the navigation — the result carries screenshotOmitted with a reason code (too_large / sensitive_page / screenshot_blocked_sensitive / screenshot_unmaskable / screenshot_timeout / screenshot_failed).",
      },
    },
    required: ["sessionId", "url"],
  };

  async execute(input: unknown) {
    const validated = NavigateDto.validate(input);
    if (!validated.ok) throw firstIssue(validated);
    const { sessionId, url, waitUntil, includeSnapshot, snapshotMode, includeScreenshot } =
      validated.value;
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
 * 0.9.2 optional `mode` compacts the REDACTED snapshot navigator-side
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
  description =
    "Get the aria snapshot of the current page: roles, names and refs for browser_act/browser_fill_secret. " +
    "Main-frame refs look like e12 and may carry a frame prefix (like f1e12) after navigations or reloads; " +
    "refs inside an iframe (e.g. a Cloudflare Turnstile checkbox) are frame-qualified, like f1e2 — accept the f?eN shape everywhere. " +
    "Input values are redacted by the navigator and editable (contenteditable) regions are captured " +
    "empty and restored afterwards — typed values never appear; cookies and secret values never appear. " +
    "While a filled password is visible in plain text on the page, the snapshot is refused with " +
    "snapshot_blocked_sensitive (hide it or navigate away first). " +
    "Also returns the challenge state of the page ({detected, kind}). " +
    'Optional mode (default "full"): "compact" prunes empty wrappers, collapses single-child chains and ' +
    'truncates long static text; "interactive" keeps only actionable controls plus minimal named ancestor ' +
    "context (row/listitem/form/dialog/region/navigation/main) that disambiguates duplicate controls, " +
    "dropping static text - a page with zero interactive elements returns an empty snapshot (fall back to " +
    '"compact" or "full" to read static content). Compaction runs navigator-side on the already-redacted ' +
    "snapshot after every security gate, and refs are preserved verbatim. A [modal] dialog scopes the " +
    "snapshot only when explicitly reflected; non-modal dialogs never hide the page. " +
    "Optional maxDepth (1..32) caps the tree depth; clipped children get a '- ... [truncated]' marker.";
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
      mode: {
        type: "string",
        enum: ["full", "compact", "interactive"],
        description: `Optional snapshot mode (default "full"): "compact" prunes empty wrappers/chains and truncates long static text; "interactive" keeps only actionable controls plus minimal named ancestor context (empty snapshot when the page has zero interactive elements - fall back to "compact" or "full" for static content). ${BROWSER_SNAPSHOT_MODE_MESSAGE}.`,
      },
      maxDepth: {
        type: "integer",
        description: `Optional depth cap (top-level nodes are depth 1); clipped children are replaced by a '- ... [truncated]' marker. ${BROWSER_SNAPSHOT_MAX_DEPTH_MESSAGE}.`,
      },
    },
    required: ["sessionId"],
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
 * one call (SpeedUp Phase 2). No arbitrary selectors, no evaluate, no raw CDP.
 * When the action triggers a file download, the result carries a
 * metadata-only `download` descriptor (see `browser_downloads` /
 * `browser_download_save`).
 */
export class BrowserActTool extends Tool {
  name = "browser_act";
  description =
    "Perform one whitelisted action on a browser session: " +
    "click (ref), fill (ref+text), type (ref+text), press (ref+key) on a snapshot ref " +
    "(eN from browser_snapshot, possibly with an fN prefix like f1e12 after navigations; fNeN inside an iframe), " +
    "or click_at (x+y) at viewport " +
    "pixel coordinates (top-left origin, within the current viewport). " +
    "Action-only whitelist — no arbitrary selectors, no JavaScript evaluation. " +
    "Browser-chrome shortcuts (new/close tab or window, tab switching, zoom, address-bar focus) are refused " +
    "fast with act_native_shortcut, and clicks on native picker controls (date/time/color/file inputs) with " +
    "act_native_control — neither waits on the browser's native UI. " +
    "A stale or missing ref fails fast with act_target_unresolvable (take a fresh browser_snapshot and retry) " +
    "instead of waiting out the full action timeout. " +
    "Prefer ref clicks; use click_at as the fallback when an element is rendered " +
    "(e.g. a challenge widget in a shadow DOM or an unevaluable iframe, like the " +
    "Cloudflare Turnstile checkbox) but absent from the aria snapshot, so no ref exists — " +
    "read its position from a browser_snapshot box or a browser_screenshot. " +
    "Returns {ok, url, title, urlChanged}: the page state after the action. " +
    "A click-initiated navigation may still be in flight when urlChanged is read — " +
    "take a browser_snapshot to observe the result. " +
    "Use this to complete anti-bot challenges yourself (e.g. click the Turnstile " +
    '"Verify you are human" checkbox) — there is no human-takeover flow. ' +
    "BATCHED MODE: pass actions[] (an array of 1-16 action objects, each shaped like a single action: " +
    "{action, ref?, text?, key?, x?, y?}) instead of the single-action fields — the actions execute in order " +
    "in ONE round-trip and stop at the first error, dialog or popup; the result carries per-action statuses " +
    "(actions: [{action, ok, code?, message?}]) plus the final page state, with ok:false and stoppedReason " +
    "when the batch stopped early. actions[] cannot be combined with action/ref/text/key/x/y. " +
    "Optional includeSnapshot: true (default false) also returns the bounded post-op snapshot in the result " +
    "(snapshotOmitted with a reason code when it cannot be captured) — keep it opt-in because large " +
    "snapshots bloat agent context. " +
    'Optional snapshotMode ("full" default / "compact" / "interactive", requires includeSnapshot: true) ' +
    "compacts the included snapshot navigator-side on the already-redacted tree (refs preserved " +
    'verbatim); "interactive" keeps only actionable controls plus minimal named context. ' +
    "Optional includeScreenshot: true (default false) also attaches a bounded inline JPEG (<= 48 KiB base64, " +
    "password inputs masked) as a native image content block alongside the JSON metadata — captured once " +
    "after the final action (or early-stop) in both single and batch mode; when the session was opened " +
    'with autoScreenshot "on_change" the capture is automatic (screenshotUnchanged: true when the frame ' +
    'did not change; screenshotOmitted "sensitive_page" while a filled password is armed). A capture ' +
    "problem never fails the action — the result carries screenshotOmitted with a reason code instead. " +
    "If the action triggers a file download, the result carries a metadata-only download descriptor " +
    "({artifactId, filename, mimeType, byteLength, sha256, expiresAt} — never the bytes): list a session's " +
    "downloads with browser_downloads and save the bytes to a local path with browser_download_save.";
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
      action: {
        type: "string",
        enum: ["click", "fill", "type", "press", "click_at"],
        description:
          "The action to perform (single-action mode; mutually exclusive with actions[])",
      },
      ref: {
        type: "string",
        description:
          "Snapshot ref from browser_snapshot; required for click/fill/type/press (not allowed for click_at). Main-frame refs look like e12 and may carry a frame prefix (like f1e12) after navigations or reloads; refs inside an iframe (e.g. a Cloudflare Turnstile checkbox) are frame-qualified, like f1e2 — accept the f?eN shape",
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
        description:
          "Viewport pixel x coordinate for click_at (top-left origin); required for click_at only, must be inside the current viewport",
      },
      y: {
        type: "integer",
        description:
          "Viewport pixel y coordinate for click_at (top-left origin); required for click_at only, must be inside the current viewport",
      },
      actions: {
        type: "array",
        description:
          "Batched mode (mutually exclusive with action/ref/text/key/x/y): 1-16 action objects executed in order in one round-trip, stopping at the first error, dialog or popup. Each item is shaped like a single action: {action, ref?, text?, key?, x?, y?} with the same companion rules (click needs ref; fill/type need ref+text; press needs ref+key; click_at needs x+y and no ref/text/key). The result carries per-action statuses plus the final page state.",
        items: {
          type: "object",
          properties: {
            action: {
              type: "string",
              enum: ["click", "fill", "type", "press", "click_at"],
              description: "The action to perform",
            },
            ref: { type: "string", description: "Snapshot ref (click/fill/type/press)" },
            text: { type: "string", description: "Text for fill/type" },
            key: { type: "string", description: "Key name for press" },
            x: { type: "integer", description: "Viewport x for click_at" },
            y: { type: "integer", description: "Viewport y for click_at" },
          },
          required: ["action"],
        },
      },
      includeSnapshot: {
        type: "boolean",
        description:
          "Optional (default false): also return the bounded post-op aria snapshot in the result (snapshotOmitted with a reason code when it cannot be captured — never a failure of the action itself). Keep opt-in — large snapshots bloat agent context.",
      },
      snapshotMode: {
        type: "string",
        enum: ["full", "compact", "interactive"],
        description:
          'Optional mode for the included snapshot (requires includeSnapshot: true): "full" (default), "compact" (prunes empty wrappers/chains, truncates long static text) or "interactive" (only actionable controls plus minimal named context; empty snapshot when the page has zero interactive elements).',
      },
      includeScreenshot: {
        type: "boolean",
        description:
          "Optional (default false): also attach a bounded inline JPEG screenshot (<= 48 KiB base64, password inputs masked) as a native image content block next to the JSON metadata — captured once after the final action (or early-stop) in both single and batch mode. A capture problem never fails the action — the result carries screenshotOmitted with a reason code (too_large / sensitive_page / screenshot_blocked_sensitive / screenshot_unmaskable / screenshot_timeout / screenshot_failed).",
      },
    },
    required: ["sessionId"],
  };

  async execute(input: unknown) {
    const validated = ActDto.validate(input);
    if (!validated.ok) throw firstIssue(validated);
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
    } = validated.value;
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
  description =
    "Fill a login form from a secret addressed by its key name (secretKey). " +
    "The Hub resolves the secret (local vault or external provider) and checks the secret's own " +
    "allowed_domains policy against the session's live host, " +
    "and fills matching username/password inputs — values are never returned. " +
    'Returns {filled: [field names], status}: status is "filled", "no_form" (no matching input on ' +
    'the page), or "challenge" (an anti-bot interstitial is showing — complete it with browser_act ' +
    "on the snapshot refs, then retry the fill). " +
    "Optionally target a specific snapshot input with ref+field. " +
    "Secrets carrying MFA/TOTP material are refused with human_required; CAPTCHA/challenge pages are " +
    "NOT handed to a human — the agent completes them itself via browser_act.";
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
        description:
          "Optional snapshot ref (eN, possibly with an fN prefix like f1e12 after navigations; fNeN inside an iframe) to target a specific input; requires field",
      },
      field: {
        type: "string",
        enum: ["username", "password"],
        description: "Which field to fill when ref is given (username or password)",
      },
    },
    required: ["sessionId", "secretKey"],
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
  description =
    "Capture a screenshot of the current page. Returns a native MCP image content block " +
    "(JPEG). Password inputs are always masked (solid black boxes). " +
    "After a fill_secret, if the filled password is visible in plain text (e.g. a Show-password " +
    "toggle was clicked), the call fails with screenshot_blocked_sensitive — hide the password " +
    "or navigate away, then retry. " +
    "If the capture exceeds the 2 MiB media artifact limit, the call fails with artifact_too_large " +
    "(inline fallback on an older Hub: screenshot_too_large).";
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
    },
    required: ["sessionId"],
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
  description =
    "List a browser session's recent file downloads (metadata only): each entry is " +
    "{artifactId, filename, mimeType, byteLength, sha256, expiresAt}, chronological oldest first. " +
    "Includes downloads that fired asynchronously after browser_navigate/browser_act returned " +
    "(a bounded per-session ring buffer, so the oldest entries roll off). " +
    "The bytes are NOT included and never ride the Hub ops plane: save a download to a local path " +
    "with browser_download_save, which fetches the bytes over the direct media path " +
    "(sha256-verified, 20 MiB per-download cap, 5-minute artifact TTL). " +
    "navigate/act results also carry a download descriptor directly when that call triggered the download.";
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
    },
    required: ["sessionId"],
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
  description =
    "Save a downloaded file to a local path. artifactId comes from browser_downloads or the " +
    "download descriptor in a browser_navigate/browser_act result. The bytes are fetched over the " +
    "direct media path (sha256-verified against the descriptor, 20 MiB cap) and written atomically " +
    "to destPath, which must be an absolute path without .. segments. Returns {path, byteLength, sha256}. " +
    "Safety: a symbolic-link destination is always refused; an existing file is refused unless " +
    "overwrite: true. Fails with download_not_found when the artifactId is not one of the session's " +
    "cached downloads (list them with browser_downloads first).";
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
      artifactId: {
        type: "string",
        description:
          "Download artifact id (32 lowercase hex) from browser_downloads or a navigate/act download descriptor",
      },
      destPath: {
        type: "string",
        description:
          "Absolute local destination path (no .. segments, no control characters); symlinks are always refused, an existing file needs overwrite: true",
      },
      overwrite: {
        type: "boolean",
        description: "Optional (default false): replace an existing regular file at destPath",
      },
    },
    required: ["sessionId", "artifactId", "destPath"],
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
  description =
    "Close a browser session and destroy its context. Always close sessions when done. Returns {ok: true}; for a recordVideo session it also returns " +
    "a metadata-only recording descriptor — the video bytes are NOT downloaded over MCP and not " +
    "fetchable by the agent (operator/admin retrieval only, via the Hub artifact relay during the " +
    "bounded post-close retention window). " +
    "For a session opened with a profile, returns profileSaved: true when the session's cookies/storage " +
    "were saved into that named profile (restored on the next browser_open with the same profile name); " +
    "unnamed sessions keep cookies in RAM only, wiped at close.";
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
    },
    required: ["sessionId"],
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
  description =
    "List this exclave's saved browser profiles (persistent sessions): each entry is " +
    "{name, lastUsedAt, expiresAt, inUse} with lastUsedAt/expiresAt as epoch ms. " +
    "inUse is true while a live session is bound to the profile (browser_profile_delete refuses it then). " +
    "Profiles expire after 30 days idle and are limited to 10 per exclave. " +
    "Use a profile name with browser_open's profile argument to restore that profile's cookies/storage.";
  inputSchema = {
    type: "object",
    properties: {},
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
  description =
    "Delete a saved browser profile by name (persistent sessions). " +
    "Fails with profile_in_use while a session is using the profile — close that session with browser_close first; " +
    "fails with not_found when the name is unknown (see browser_profiles_list). " +
    "Profiles expire after 30 days idle and are limited to 10 per exclave, so deletion is usually only needed " +
    "to free a slot or drop a credential set's stored cookies/storage for good.";
  inputSchema = {
    type: "object",
    properties: {
      profile: {
        type: "string",
        description: `Name of the saved profile to delete (${BROWSER_PROFILE_NAME_MESSAGE})`,
      },
    },
    required: ["profile"],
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
