/**
 * Browser tools — the MCP face of the action-only `browser.*` ops plane
 * (`docs/design/navigator.md`).
 *
 * Nine tools wrap the nine Hub ops one-to-one. The Hub owns the session
 * lifecycle, target URL shape (HTTPS scheme) and the secret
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
  BrowserActFieldsDto,
  BrowserOpenProfileFieldsDto,
  BrowserProfileNameFieldsDto,
} from "@muzzle/protocol/browser-dto";
import { KEY_RE, MAX_KEY_LENGTH } from "@muzzle/protocol/vocabulary";
import { ID_SEGMENT_RE, NAVIGATE_URL_RE } from "@muzzle/protocol/wire-shapes";
import {
  type CompileOptions,
  IsBoolean,
  IsIn,
  IsOptional,
  IsString,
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
// caps, text/key caps and the companion rule) is NOT declared here: ActDto
// extends the shared @muzzle/protocol/browser-dto BrowserActFieldsDto, the
// same contract the Hub's browser.act op params and the navigator's
// control-API act body validate against, so the three surfaces cannot drift.

// The shared @muzzle/protocol/wire-shapes ID_SEGMENT_RE — the navigator's
// SESSION_ID_RE and the Hub ops DTOs import the same constant.
const SESSION_ID_RE = ID_SEGMENT_RE;
const SESSION_ID_MESSAGE =
  "sessionId must be 1-64 chars of letters, numbers, dots, dashes or underscores, starting with a letter or number";
// https://host[:port][/path][?query][#frag] — no credentials, no whitespace,
// no C0 control characters or DEL (WHATWG URL parsing would silently strip
// them, hiding malformed input instead of rejecting it). The shared
// @muzzle/protocol/wire-shapes NAVIGATE_URL_RE.
const HTTPS_URL_RE = NAVIGATE_URL_RE;
const URL_MESSAGE =
  "url must be an https:// URL without credentials, IPv6 literals or control characters";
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

class NavigateDto extends Validator {
  @Matches(SESSION_ID_RE, SESSION_ID_MESSAGE)
  @IsString(SESSION_ID_MESSAGE)
  sessionId: string;

  @Matches(HTTPS_URL_RE, URL_MESSAGE)
  @MaxLength(2048, URL_MESSAGE)
  @IsString(URL_MESSAGE)
  url: string;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: ROOT_MESSAGE,
  };
}

/**
 * `browser_act` input: the SHARED browser_act contract
 * (@muzzle/protocol/browser-dto BrowserActFieldsDto — action whitelist, ref
 * shape, coordinate caps, text/key caps and the companion rule) plus this
 * surface's sessionId. The companion rule runs inside the shared DTO, so a
 * missing/conflicting companion fails here with the shared message instead
 * of a late Hub/navigator error.
 */
class ActDto extends BrowserActFieldsDto {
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

// --- the nine tools ----------------------------------------------------------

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
    },
  };

  async execute(input: unknown) {
    // Default behavior unchanged: no arguments → no recording, no profile.
    const validated = BrowserOpenInputDto.validate(input ?? {});
    if (!validated.ok) throw firstIssue(validated);
    const { recordVideo, profile } = validated.value;
    return await this.api.browserOpen({
      ...(recordVideo === true ? { recordVideo: true } : {}),
      ...(profile !== undefined ? { profile } : {}),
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
    "(e.g. click the Turnstile checkbox ref inside its iframe) instead of retrying the navigation.";
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
      url: {
        type: "string",
        description: "https:// URL to navigate to",
      },
    },
    required: ["sessionId", "url"],
  };

  async execute(input: unknown) {
    const validated = NavigateDto.validate(input);
    if (!validated.ok) throw firstIssue(validated);
    const { sessionId, url } = validated.value;
    return await this.api.browserNavigate(sessionId, url);
  }
}

/**
 * `browser_snapshot` — the aria snapshot of the current page with `eN` refs
 * (main-frame refs may carry an `fN` prefix like `f1e12` after navigations;
 * iframe refs are frame-qualified `fNeN`) for `browser_act` /
 * `browser_fill_secret`. Input values are redacted by the
 * navigator before the snapshot is returned; cookies never appear.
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
    "Also returns the challenge state of the page ({detected, kind}).";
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
    return await this.api.browserSnapshot(validated.value.sessionId);
  }
}

/**
 * `browser_act` — one whitelisted action: click/fill/type/press on a snapshot
 * ref, or click_at at viewport pixel coordinates. No arbitrary selectors, no
 * evaluate, no raw CDP.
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
    "Prefer ref clicks; use click_at as the fallback when an element is rendered " +
    "(e.g. a challenge widget in a shadow DOM or an unevaluable iframe, like the " +
    "Cloudflare Turnstile checkbox) but absent from the aria snapshot, so no ref exists — " +
    "read its position from a browser_snapshot box or a browser_screenshot. " +
    "Returns {ok, url, title, urlChanged}: the page state after the action. " +
    "A click-initiated navigation may still be in flight when urlChanged is read — " +
    "take a browser_snapshot to observe the result. " +
    "Use this to complete anti-bot challenges yourself (e.g. click the Turnstile " +
    '"Verify you are human" checkbox) — there is no human-takeover flow.';
  inputSchema = {
    type: "object",
    properties: {
      sessionId: { type: "string", description: "Session id from browser_open" },
      action: {
        type: "string",
        enum: ["click", "fill", "type", "press", "click_at"],
        description: "The action to perform",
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
    },
    required: ["sessionId", "action"],
  };

  async execute(input: unknown) {
    const validated = ActDto.validate(input);
    if (!validated.ok) throw firstIssue(validated);
    const { sessionId, action, ref, text, key, x, y } = validated.value;
    return await this.api.browserAct(sessionId, { action, ref, text, key, x, y });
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

/** All nine browser tools, in wire order. */
export const BROWSER_TOOLS = [
  BrowserOpenTool,
  BrowserNavigateTool,
  BrowserSnapshotTool,
  BrowserActTool,
  BrowserFillSecretTool,
  BrowserScreenshotTool,
  BrowserCloseTool,
  BrowserProfilesListTool,
  BrowserProfileDeleteTool,
] as const;
