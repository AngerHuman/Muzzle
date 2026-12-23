/**
 * Browser tools — the MCP face of the action-only `browser.*` ops plane
 * (`docs/design/navigator.md`).
 *
 * Seven tools wrap the seven Hub ops one-to-one. The Hub owns the session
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

import { KEY_RE, MAX_KEY_LENGTH } from "@muzzle/protocol/vocabulary";
import {
  type CompileOptions,
  IsBoolean,
  IsDefined,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
  STRICT_VALIDATE_OPTIONS,
  ValidateIf,
  Validator,
} from "@muzzle/validator";
import type { BrowserAction, BrowserScreenshotResult } from "../api";
import { MCP_CONTENT_KEY } from "../mcp";
import { Tool } from ".";

// --- shared DTO shapes (mirror the Hub's op param DTOs) -------------------------

const SESSION_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const SESSION_ID_MESSAGE =
  "sessionId must be 1-64 chars of letters, numbers, dots, dashes or underscores";
const REF_RE = /^(?:f[0-9]+)?e[0-9]+$/;
const REF_MESSAGE = "ref must look like e12 (or f1e2 inside an iframe) — a snapshot ref";
// https://host[:port][/path][?query][#frag] — no credentials, no whitespace.
const HTTPS_URL_RE = /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:[/?#][^\s]*)?$/;
const URL_MESSAGE = "url must be an https:// URL without credentials";
const SECRET_KEY_MESSAGE = `secretKey must be 1-${MAX_KEY_LENGTH} chars of letters, numbers, dots, dashes or underscores`;

const ROOT_MESSAGE = "arguments must be an object";

/**
 * Absolute cap for one `click_at` viewport coordinate — a wire-shape bound
 * only; the navigator fail-closes against the live viewport (the real bound).
 */
const MAX_CLICK_COORD = 100_000;
const COORD_MESSAGE = `x/y must be non-negative integer viewport coordinates (0..${MAX_CLICK_COORD})`;
const ACTIONS_MESSAGE = "action must be one of click, fill, type, press, click_at";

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

class ActDto extends Validator {
  @Matches(SESSION_ID_RE, SESSION_ID_MESSAGE)
  @IsString(SESSION_ID_MESSAGE)
  sessionId: string;

  @IsIn(["click", "fill", "type", "press", "click_at"], ACTIONS_MESSAGE)
  @IsString(ACTIONS_MESSAGE)
  action: BrowserAction;

  // ref is REQUIRED for click/fill/type/press (mirror of the navigator's
  // ActDto): every ref-targeting action addresses an aria ref from a previous
  // snapshot. FORBIDDEN for click_at, which targets viewport coordinates x/y
  // instead — @ValidateIf (bottom-most, so it runs first) skips the ref checks
  // when the action is click_at; the companion rule below rejects a ref that
  // is present together with click_at.
  // Decorator order is bottom-up: @IsDefined sits closest to the field so an
  // absent ref fails with the required-message before @IsString sees it.
  @Matches(REF_RE, REF_MESSAGE)
  @IsString(REF_MESSAGE)
  @IsDefined("ref is required for click/fill/type/press (click_at takes x/y instead)")
  @ValidateIf((o) => o.action !== "click_at")
  ref?: string;

  @MaxLength(4096, "text must be at most 4096 characters")
  @IsString("text must be a string")
  @IsOptional()
  text?: string;

  @MaxLength(64, "key must be at most 64 characters")
  @IsString("key must be a string")
  @IsOptional()
  key?: string;

  // Viewport pixel x coordinate for click_at (top-left origin); REQUIRED for
  // click_at, unchecked (but rejected by the companion rule) for the ref
  // actions — @ValidateIf runs first and stops the chain when the action is
  // not click_at.
  @Max(MAX_CLICK_COORD, COORD_MESSAGE)
  @Min(0, COORD_MESSAGE)
  @IsInt(COORD_MESSAGE)
  @IsDefined("x is required for click_at")
  @ValidateIf((o) => o.action === "click_at")
  x?: number;

  // Viewport pixel y coordinate for click_at — same rules as x.
  @Max(MAX_CLICK_COORD, COORD_MESSAGE)
  @Min(0, COORD_MESSAGE)
  @IsInt(COORD_MESSAGE)
  @IsDefined("y is required for click_at")
  @ValidateIf((o) => o.action === "click_at")
  y?: number;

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

  @Matches(REF_RE, REF_MESSAGE)
  @IsString(REF_MESSAGE)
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
 * Domain logic on top of the DTO shapes (mirrors the Hub's companion rule).
 * click_at is the coordinate fallback for elements rendered but absent from
 * the aria snapshot (shadow-DOM / unevaluable challenge widgets): it needs
 * x+y and no ref/text/key. The ref actions must not carry x/y (they were
 * unknown keys — rejected by the strict options — before click_at existed).
 */
function actCompanionsOk(
  action: string,
  ref?: string,
  text?: string,
  key?: string,
  x?: number,
  y?: number,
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

function firstIssue(result: { ok: boolean; issues?: { message: string }[] }): Error {
  return new Error(result.issues?.[0]?.message ?? "Invalid input.");
}

// --- the seven tools ------------------------------------------------------------

/** `browser_open` input: optional recordVideo opt-in (Phase 1). */
class BrowserOpenInputDto extends Validator {
  @IsBoolean()
  @IsOptional()
  recordVideo?: boolean;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * `browser_open` — launch a Hub/Navigator browser session bound to this
 * exclave and Hub tunnel session. Returns the `sessionId` every other
 * browser tool needs. Close the session with `browser_close` when done.
 * Optional `recordVideo: true` (Phase 1) records the session as a .webm
 * artifact finalized at close (bounded quota; discarded if a secret was
 * filled in the session). `browser_close` returns only its metadata-only
 * descriptor — the video bytes are never downloaded over MCP and are not
 * fetchable by the agent; retrieval is operator/admin-only via the Hub
 * artifact relay during the bounded post-close retention window.
 */
export class BrowserOpenTool extends Tool {
  name = "browser_open";
  description =
    "Open a browser session on the Hub's navigator (isolated container; browser traffic egresses through THIS exclave over per-stream TLS to the navigator ingress — never through the Hub). " +
    "Returns {sessionId} used by all other browser_* tools. " +
    "Optional recordVideo:true records the session to a .webm artifact; browser_close returns its metadata-only descriptor — " +
    "the video bytes are NOT downloaded over MCP and not fetchable by the agent (operator/admin retrieval only, via the Hub artifact relay during the bounded post-close retention window). " +
    "Close the session with browser_close when done — sessions hold cookies in RAM until closed.";
  inputSchema = {
    type: "object",
    properties: {
      recordVideo: {
        type: "boolean",
        description:
          "Opt-in (default off): record the session as a .webm video artifact (bounded 20 MiB cap within the 25 MiB session quota); browser_close returns a metadata-only descriptor — the bytes are not fetchable by the agent over MCP, retrieval is operator-only via the Hub artifact relay during the bounded post-close retention window. Suppressed entirely if a secret is filled in the session.",
      },
    },
  };

  async execute(input: unknown) {
    // Default behavior unchanged: no arguments → no recording.
    const validated = BrowserOpenInputDto.validate(input ?? {});
    if (!validated.ok) throw firstIssue(validated);
    return await this.api.browserOpen(
      validated.value.recordVideo === true ? { recordVideo: true } : {},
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
 * for `browser_act` / `browser_fill_secret`. Input values are redacted by the
 * navigator before the snapshot is returned; cookies never appear.
 */
export class BrowserSnapshotTool extends Tool {
  name = "browser_snapshot";
  description =
    "Get the aria snapshot of the current page: roles, names and eN refs for browser_act/browser_fill_secret. " +
    "Refs inside an iframe (e.g. a Cloudflare Turnstile checkbox) are frame-qualified, like f1e2. " +
    "Input values are redacted by the navigator and editable (contenteditable) regions are captured " +
    "empty and restored afterwards — typed values never appear; cookies and secret values never appear. " +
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
    "(eN from browser_snapshot, or fNeN inside an iframe), or click_at (x+y) at viewport " +
    "pixel coordinates (top-left origin, within the current viewport). " +
    "Action-only whitelist — no arbitrary selectors, no JavaScript evaluation. " +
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
          "Snapshot ref from browser_snapshot; required for click/fill/type/press (not allowed for click_at). Main-frame refs look like e12; refs inside an iframe (e.g. a Cloudflare Turnstile checkbox) are frame-qualified, like f1e2",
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
    if (!actCompanionsOk(action, ref, text, key, x, y)) {
      throw new Error(
        "Invalid input: click needs ref; fill/type need ref+text; press needs ref+key; " +
          "click_at needs x+y and no ref/text/key.",
      );
    }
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
          "Optional snapshot ref (eN, or fNeN inside an iframe) to target a specific input; requires field",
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
 * `browser_close` — destroy the browser context and its cookies. Also accepts
 * already-terminated sessions so local state can always be torn down. For a
 * recordVideo session the answer carries a metadata-only recording descriptor
 * (Phase 1); the video bytes are never downloaded over MCP — retrieval is
 * operator/admin-only via the Hub artifact relay during the bounded
 * post-close retention window.
 */
export class BrowserCloseTool extends Tool {
  name = "browser_close";
  description =
    "Close a browser session and destroy its context (cookies are RAM-only and wiped). " +
    "Always close sessions when done. Returns {ok: true}; for a recordVideo session it also returns " +
    "a metadata-only recording descriptor — the video bytes are NOT downloaded over MCP and not " +
    "fetchable by the agent (operator/admin retrieval only, via the Hub artifact relay during the " +
    "bounded post-close retention window).";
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
    // Phase 1 recordVideo) — passed through to the caller. The video bytes
    // are never fetched over MCP: retrieval is operator-only via the Hub
    // artifact relay during the bounded post-close retention window.
    return await this.api.browserClose(validated.value.sessionId);
  }
}

/** All seven browser tools, in wire order. */
export const BROWSER_TOOLS = [
  BrowserOpenTool,
  BrowserNavigateTool,
  BrowserSnapshotTool,
  BrowserActTool,
  BrowserFillSecretTool,
  BrowserScreenshotTool,
  BrowserCloseTool,
] as const;
