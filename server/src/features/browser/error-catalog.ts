import { type NavigatorErrorCode } from "@muzzle/protocol/browser-dto";
import { COMPOSE_ERROR_MESSAGES } from "../../core/ops";

/**
 * The single owner of every agent-facing browser error text. Two surfaces
 * read from this one table so the wording cannot drift between copies:
 *
 * - `ops.ts` answers ops frames with `CODE_MESSAGES` (this table, checked
 *   complete against `BrowserErrorCode` there);
 * - `service.ts` maps navigator error codes onto the same codes and texts
 *   (`asBrowserServiceError`), where the text rides the frame's
 *   `details.reason`.
 *
 * None of these texts may contain substrings that MCP client heuristics
 * treat as dead-transport markers (e.g. "session not found", "connection
 * closed") — a tool error must never be misread as a transport failure and
 * trigger a client restart. server/test/browser-error-messages.test.ts scans
 * every text here against that marker list.
 *
 * Contextual refinements ("Profile not found.", a disabled-feature reason)
 * deliberately stay at their construction sites in the service layer
 * (service.ts, profile-coordinator.ts): they ride `details.reason`, never the
 * frame `message` — EXCEPT the session-cap
 * `rate_limited` texts below, which the ops layer deliberately surfaces as
 * the frame `message` (0.9.8) so an agent can tell a busy session slot from
 * ops-window throttling.
 */
export const BROWSER_ERROR_MESSAGES = {
  ...COMPOSE_ERROR_MESSAGES,
  browser_disabled: "Browser is disabled.",
  session_not_found: "Browser session is no longer open.",
  session_terminated: "Browser lost connection to this session; close it and open a new one.",
  record_video_disabled: "Video recording is disabled on this Hub.",
  record_video_unavailable:
    "Video recording is unavailable on the navigator (ffmpeg binary missing).",
  not_allowed: "Target is not allowed by the browser egress policy.",
  not_found: "Secret not found.",
  secret_unsupported: "Secret cannot be used for browser fill.",
  secret_pending: "Secret is pending metadata from its external source.",
  human_required: "This secret carries MFA/TOTP material, which browser fill does not handle.",
  // 0.10.0 PR 3: the secret.browser approval flow. An approval-gated secret
  // asked by a peer without the operations.v1 capability fails closed with
  // approval_required_upgrade_client; the waiting_human answer and the claim
  // ride the operations plane. policy_not_supported is the evaluator-deny
  // seam (the static 0.10.0 evaluator never denies secret.browser; the code
  // exists for future evaluators, mirroring the vault). The
  // operation_already_* codes map an idempotent replay of a terminal
  // operation onto the browser wire vocabulary.
  approval_required_upgrade_client:
    "This secret requires approval before use; upgrade the client to continue.",
  policy_not_supported: "This access policy is not supported.",
  operation_already_consumed: "Operation was already consumed.",
  operation_already_terminal: "Operation is already terminal.",
  // 0.10.0 PR 3: the Hub claim deadline (or an MCP cancellation) aborted the
  // fill resolution at an I/O boundary, before any value reached the
  // navigator.
  fill_aborted: "Browser fill was aborted before it completed.",
  navigator_error: "Navigator request failed.",
  // Round-5 finding 3: structured codes for navigator unavailability and
  // non-profile launch/setup failures.
  navigator_unavailable: "Navigator is unavailable; retry shortly.",
  navigator_launch_failed: "Browser launch failed on the navigator; retry the open.",
  navigator_setup_failed: "Browser session setup failed on the navigator; retry the open.",
  snapshot_too_large:
    "Snapshot exceeds the ops frame size budget; try a lighter page or a screenshot instead.",
  snapshot_timeout: "Snapshot timed out while capturing the page.",
  screenshot_timeout: "Screenshot timed out while capturing the page.",
  click_at_out_of_viewport: "Click coordinates are outside the current page viewport.",
  screenshot_too_large: "Screenshot cannot fit the ops frame budget even at minimum quality.",
  artifact_too_large: "Screenshot exceeds the 2 MiB media artifact limit.",
  screenshot_blocked_sensitive:
    "Screenshot refused: a filled password is visible in plain text. Hide it or navigate away before taking a screenshot.",
  screenshot_unmaskable:
    "Screenshot refused: a page frame could not be verified for password masking.",
  snapshot_unredactable:
    "Snapshot refused: the page's editable content could not be safely cleared for capture.",
  snapshot_blocked_sensitive:
    "Snapshot refused: a filled password is visible in plain text. Hide it or navigate away before taking a snapshot.",
  snapshot_not_settled:
    "Snapshot is empty because the page did not settle into renderable content; retry shortly.",
  snapshot_capture_failed: "Snapshot capture failed on the page.",
  act_timeout:
    "Browser action timed out; it may already have been applied — take a snapshot before retrying.",
  act_fill_disabled: "Fill target is disabled or read-only.",
  act_fill_not_fillable: "Fill target is not a fillable element.",
  act_dialog_auto_dismissed:
    "Action triggered a JavaScript dialog, which was auto-dismissed; dialog flows are unsupported.",
  act_native_shortcut:
    "Key targets native browser UI (tab or window management, tab switching, zoom, or chrome focus); browser-chrome shortcuts are unsupported.",
  // HITP Phase 1 PR 2: the operator-input gate's refusal (navigator answers
  // 422 shortcut_blocked); distinct from act_native_shortcut, which the
  // agent-facing browser_act press path keeps.
  shortcut_blocked:
    "Operator input refused: the key combo targets native browser UI (tab or window management, tab switching, zoom, or chrome focus); browser-chrome shortcuts are unsupported.",
  act_native_control:
    "Click target is a native picker control (date, time, color, or file input); native picker dialogs are unsupported.",
  act_target_unresolvable:
    "Action target could not be resolved on the page; the ref is stale or missing. Take a fresh snapshot and retry.",
  // 0.9.19 drag: structured drag failure codes. The timeout texts warn that
  // the action may already have been applied (drag/reload are NOT idempotent,
  // so a timeout is not a safe-retry signal) and direct the agent to take a
  // fresh snapshot before retrying.
  drag_out_of_viewport: "Drag endpoint coordinates are outside the current page viewport.",
  drag_timeout:
    "Drag action timed out; it may already have been applied — take a fresh snapshot before retrying.",
  drag_failed: "Drag action failed on the page; take a fresh snapshot and retry.",
  // 0.9.19 browser.reload: structured reload failure codes (same
  // may-have-been-applied semantics as the drag timeout).
  reload_timeout:
    "Page reload timed out; it may already have been applied — take a fresh snapshot before retrying.",
  reload_failed: "Page reload failed; take a fresh snapshot and retry.",
  fill_cross_origin_target: "Fill target is in a cross-origin frame.",
  fill_target_unresolvable: "Fill target could not be resolved on the page.",
  upstream_unavailable: "External secret source is unavailable.",
  upstream_auth: "External secret source authentication failed.",
  upstream_timeout: "External secret source timed out.",
  upstream_rate_limited: "External secret source rate-limited the request.",
  profile_in_use: "Profile is in use by an open browser session; close that session first.",
  profile_unrestorable:
    "Stored browser profile could not be restored; delete it with browser_profile_delete and open a new session.",
  profile_quota_exceeded:
    "Profile limit reached for this exclave; delete an unused profile with browser_profile_delete first.",
  // One text for both the Hub-side (no profile store configured) and the
  // navigator-reported profile_storage_disabled: the frame message agents see
  // has always been this ops text; the service's reason text is aligned to it
  // here so the two surfaces cannot drift.
  profile_storage_disabled: "Persistent browser profiles are disabled on this Hub.",
  // Round-4 finding 7: profile storage IO failures and open/lifecycle
  // timeouts get stable, actionable texts instead of the generic
  // navigator_error.
  profile_io:
    "Persistent browser profile storage failed; retry the open, or delete the profile with browser_profile_delete if it keeps failing.",
  navigator_timeout: "Navigator request timed out; retry.",
  // Navigator file download support: structured download failure codes plus
  // the Hub-side gate for clients that cannot fetch artifact bytes.
  download_too_large: "Downloaded file exceeds the 20 MiB artifact limit.",
  download_timeout: "File download timed out.",
  download_failed: "File download failed.",
  artifact_quota_exceeded:
    "Session artifact quota (25 MiB) exceeded; close the session or wait for artifacts to expire.",
  download_unsupported: "File downloads require a client that supports direct media artifacts.",
  // HITP Phase 1 PR 3: the takeover gate and lease vocabulary. takeover_active
  // answers every non-close agent op while an operator holds (or is being
  // asked to hold) the session; takeover_already_claimed answers a second
  // concurrent operator claim; takeover_not_active answers a release or
  // input relay that names no live lease. None of these texts may contain
  // the dead-transport marker substrings scanned by
  // server/test/browser-error-messages.test.ts.
  takeover_active:
    "An operator is controlling this browser session; agent operations are paused until the operator releases control.",
  takeover_already_claimed:
    "This takeover is already claimed by an operator; wait for the current lease to end before claiming again.",
  takeover_not_active: "No active takeover lease matches this request.",
} as const;

/**
 * The browser wire error-code vocabulary — DERIVED from the single owned
 * message catalog above (SSOT-08): every catalog key is a representable
 * code, so a code the catalog can emit can never fall outside the type,
 * and ops.ts no longer maintains a handwritten mirror union.
 */
export type BrowserErrorCode = keyof typeof BROWSER_ERROR_MESSAGES;

/**
 * The navigator-to-Hub error-code mapping (SSOT-08): ONE table owning which
 * navigator `NavigatorError` codes keep their structured meaning through the
 * Hub instead of flattening to `navigator_error`. Both the service layer
 * (`asBrowserServiceError`) and the ops layer (the screenshot artifact
 * codes) read this table, so a navigator code can never be mapped on one
 * surface and flattened on the other — the pre-0.10.13 gap where
 * `screenshot_too_large` / `artifact_too_large` /
 * `screenshot_blocked_sensitive` / `screenshot_unmaskable` were handled
 * inline in ops.ts while the service mapping flattened them.
 *
 * The mapping is code-only: the message text always comes from the single
 * owned catalog above (Hub-controlled, never the navigator's raw string —
 * a fixed whitelist). The Record annotation compile-checks every Hub code
 * against the catalog; the contract test re-checks it at runtime and drives
 * `asBrowserServiceError` over every entry.
 *
 * CR22-01: the key type is the shared protocol `NavigatorErrorCode`
 * vocabulary, so the table is EXHAUSTIVE — every navigator wire code must be
 * classified here (a new code added to `@muzzle/protocol` fails compile until
 * it gets an entry), and no entry may name a code outside the vocabulary.
 * Codes with no distinct Hub meaning keep their current flattening via an
 * explicit `navigator_error` entry (never by silence).
 */
export const NAVIGATOR_ERROR_CODE_MAP: Readonly<Record<NavigatorErrorCode, BrowserErrorCode>> = {
  // Session and policy codes with their own Hub meaning.
  unknown_session: "session_not_found",
  not_allowed: "not_allowed",
  record_video_unavailable: "record_video_unavailable",
  // Round-4 finding 7: open/lifecycle TIMEOUT codes map to one stable,
  // actionable Hub error instead of flattening to the generic navigator_error.
  timeout: "navigator_timeout",
  launch_timeout: "navigator_timeout",
  context_create_timeout: "navigator_timeout",
  page_create_timeout: "navigator_timeout",
  context_close_timeout: "navigator_timeout",
  proxy_stop_timeout: "navigator_timeout",
  browser_close_timeout: "navigator_timeout",
  close_lock_timeout: "navigator_timeout",
  // Agent-actionable structured codes pass through with Hub-controlled text.
  snapshot_too_large: "snapshot_too_large",
  snapshot_timeout: "snapshot_timeout",
  snapshot_unredactable: "snapshot_unredactable",
  snapshot_blocked_sensitive: "snapshot_blocked_sensitive",
  snapshot_not_settled: "snapshot_not_settled",
  snapshot_capture_failed: "snapshot_capture_failed",
  screenshot_timeout: "screenshot_timeout",
  click_at_out_of_viewport: "click_at_out_of_viewport",
  act_timeout: "act_timeout",
  act_fill_disabled: "act_fill_disabled",
  act_fill_not_fillable: "act_fill_not_fillable",
  act_dialog_auto_dismissed: "act_dialog_auto_dismissed",
  act_native_shortcut: "act_native_shortcut",
  // HITP Phase 1 PR 2: the operator-input gate refusal keeps its own
  // structured meaning through the Hub (the live-view relay surfaces it to
  // the operator), distinct from the browser_act press refusal above.
  shortcut_blocked: "shortcut_blocked",
  act_native_control: "act_native_control",
  act_target_unresolvable: "act_target_unresolvable",
  // 0.9.19 drag / browser.reload: NOT idempotent, so their timeout codes
  // keep their own structured meaning instead of flattening to
  // navigator_timeout.
  drag_out_of_viewport: "drag_out_of_viewport",
  drag_timeout: "drag_timeout",
  drag_failed: "drag_failed",
  reload_timeout: "reload_timeout",
  reload_failed: "reload_failed",
  fill_cross_origin_target: "fill_cross_origin_target",
  fill_target_unresolvable: "fill_target_unresolvable",
  // Phase 1 persistent profiles.
  profile_unrestorable: "profile_unrestorable",
  profile_storage_disabled: "profile_storage_disabled",
  profile_io: "profile_io",
  // Round-5 finding 3: control-channel unreachable and non-profile
  // launch/setup failures get stable codes.
  unreachable: "navigator_unavailable",
  launch_failed: "navigator_launch_failed",
  setup_failed: "navigator_setup_failed",
  // Screenshot artifact codes (the ops layer answers these directly; see
  // ops.ts browser.screenshot).
  screenshot_too_large: "screenshot_too_large",
  artifact_too_large: "artifact_too_large",
  screenshot_blocked_sensitive: "screenshot_blocked_sensitive",
  screenshot_unmaskable: "screenshot_unmaskable",
  // Navigator file download support.
  download_too_large: "download_too_large",
  download_timeout: "download_timeout",
  download_failed: "download_failed",
  artifact_quota_exceeded: "artifact_quota_exceeded",
  // CR22-01: explicit classification of vocabulary codes that have no distinct
  // Hub meaning — they keep their current flattening to the generic
  // navigator_error, but now by an explicit entry (the exhaustive Record
  // above forces every vocabulary code to be classified here). Session/grant
  // boundary codes the Hub deliberately does not surface with their own text:
  profile_flush_timeout: "navigator_error",
  grant_expired: "navigator_error",
  ingress_not_configured: "navigator_error",
  // Navigator-internal codes (probe/backstop/title-read timeouts and the
  // unconfigured artifact store) that never carried a Hub-specific meaning:
  artifact_store_unconfigured: "navigator_error",
  fill_timeout: "navigator_error",
  frame_mask_probe_timeout: "navigator_error",
  frame_probe_timeout: "navigator_error",
  navigate_timeout: "navigator_error",
  profile_storage_quota_exceeded: "navigator_error",
  // Control-API transport-level literals (HTTP-status-driven answers, not
  // structured NavigatorError codes); the Hub answers its own text for these:
  bad_request: "navigator_error",
  media_stream_cap: "navigator_error",
  method_not_allowed: "navigator_error",
  navigator_error: "navigator_error",
  not_found: "navigator_error",
  payload_too_large: "navigator_error",
  unauthorized: "navigator_error",
};

/**
 * Look up the Hub code for a navigator error code (CR22-01). The mapping
 * table is exhaustive over the protocol `NavigatorErrorCode` vocabulary at
 * compile time; this helper is the single runtime lookup both the service
 * layer (`asBrowserServiceError`) and the ops layer (the screenshot artifact
 * codes) read, so the two surfaces can never disagree. It admits arbitrary
 * strings because the Hub-side client also mints transport codes that are not
 * navigator wire codes ("aborted", "insecure_transport", "http_500", …);
 * those are not vocabulary members and return undefined so callers fail closed
 * to `navigator_error` — identical to the pre-CR22 flat-Record lookup.
 */
export function lookupNavigatorHubCode(code: string): BrowserErrorCode | undefined {
  // Own-property lookup: indexing a plain object with an arbitrary string
  // returns INHERITED values for names like "__proto__", "constructor" or
  // "toString" instead of undefined, so those transport codes would escape
  // the fail-closed guarantee (an object-valued code and an empty message).
  // Object.hasOwn keeps every non-member — inherited names included — on the
  // undefined path to navigator_error.
  return Object.hasOwn(NAVIGATOR_ERROR_CODE_MAP, code)
    ? NAVIGATOR_ERROR_CODE_MAP[code as NavigatorErrorCode]
    : undefined;
}

/**
 * 0.9.17: the same-caller `profile_in_use` recovery text. When the profile
 * lock is held by a REGISTERED session owned by the SAME (exclaveId,
 * hubSessionId) caller, the error names that session id (message +
 * structured `details.sessionId`) so an agent that lost the id (context
 * compaction) can reuse it or close it with browser_close instead of
 * waiting out the idle timeout. Every other owner — a different hub
 * session/exclave, an unknown id, an in-flight open — keeps the opaque
 * `BROWSER_ERROR_MESSAGES.profile_in_use` text with no sessionId, so foreign
 * session ids never leak. Built here, next to the opaque default, so the
 * wording cannot drift between construction sites;
 * server/test/browser-error-messages.test.ts scans it against the
 * dead-transport marker list.
 */
export function browserProfileInUseOwnedMessage(sessionId: string): string {
  return `Profile is in use by your open browser session (${sessionId}); reuse it or close it with browser_close first.`;
}

/**
 * 0.9.8: the three browser session-cap `rate_limited` texts. The wire code
 * stays `rate_limited` (client compatibility), but the frame `message` carries
 * the cap-specific, Hub-controlled text so the agent can distinguish a busy
 * session slot from ops-window throttling — which keeps the generic
 * `COMPOSE_ERROR_MESSAGES.rate_limited` text and its `retryAfterMs`. Built
 * here, the single owned catalog, so the wording cannot drift between
 * construction sites; server/test/browser-error-messages.test.ts scans every
 * variant against the dead-transport marker list. The texts never name
 * another session's id, profile, page or content — only the cap kind and the
 * configured limit number.
 */
export const BROWSER_SESSION_CAP_MESSAGES = {
  global: (limit: number): string =>
    `Global browser session limit reached (${limit}); close an active browser session or retry later.`,
  perExclave: (limit: number): string =>
    `Per-exclave browser session limit reached (${limit}); another browser session is active on this exclave. Close it or retry after it finishes.`,
  recording: (limit: number): string =>
    `Recording session limit reached (${limit}); close an active recording session or retry later.`,
} as const;

/** The structured `details.cap` values the session-cap errors carry. */
export type BrowserSessionCapKind = "global" | "per_exclave" | "recording";

/**
 * The browser feature's error code vocabulary and error type.
 *
 * They live here — next to the single owned message catalog — rather than in
 * service.ts so every internal module (profile-coordinator.ts included) can
 * throw BrowserServiceError without forming an import cycle; service.ts
 * re-exports both, keeping the feature's public import path
 * (features/browser/service) unchanged. Extracted from service.ts (ticket
 * 8e4e5).
 *
 * The service-layer codes are the SAME derived vocabulary as
 * `BrowserErrorCode` (SSOT-08). The service layer throws a subset by
 * convention, but the type admits the full catalog so a navigator-mapped
 * code can never be unrepresentable: the pre-0.10.13 union omitted catalog
 * codes the navigator emits (`screenshot_too_large`, `artifact_too_large`,
 * `screenshot_blocked_sensitive`, `screenshot_unmaskable`,
 * `download_unsupported`), which could then only flatten to
 * `navigator_error`.
 */
export type BrowserServiceErrorCode = BrowserErrorCode;

export class BrowserServiceError extends Error {
  constructor(
    readonly code: BrowserServiceErrorCode,
    message: string,
    /**
     * Optional structured details the ops layer merges into the error frame's
     * `details` when the service message is surfaced as the frame `message`
     * (0.9.8 session caps). Hub-controlled, metadata only.
     */
    readonly details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "BrowserServiceError";
  }
}
