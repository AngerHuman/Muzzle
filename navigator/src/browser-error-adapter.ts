/**
 * Browser error compatibility adapter (F23 residual browser strings, ticket
 * 10332) — the single SSOT for the engine-dependent error strings the
 * navigator matches on, extracted from sessions.ts so the raw matching lives
 * in exactly one documented place.
 *
 * Why these strings exist at all: Firefox (Gecko) and Chromium (Blink)
 * reject `page.goto` with engine-specific error names/messages that change
 * between browser versions — they are version quirks of the pinned browser
 * build, not a stable API. Camoucat pins the browser (see navigator/README.md
 * "browser pin"), so the exact strings below are verified against that pin;
 * when the pin moves, this module is the one place to re-verify them.
 *
 * Dependency note: the module adds NO new package dependency. The only
 * runtime import is `playwright-core`, already a direct dependency of the
 * navigator package (camoucat consumes it as a peer dependency, so driver
 * errors raised in this process share the same class identity). The
 * classification itself is pure string matching on error messages — an
 * external, engine-owned format, not structured input validation (cf.
 * AGENTS.md documented exceptions), so no DTO/validator applies here.
 *
 * Security invariant (unchanged from sessions.ts): raw engine errors can
 * echo page content or input values and must never reach logs or HTTP
 * responses. This module only CLASSIFIES errors; every message the navigator
 * surfaces is a fixed sanitized string chosen by the caller per kind.
 */
import { errors as playwrightErrors } from "playwright-core";

/**
 * The navigation-error branches `navigate` distinguishes when `page.goto`
 * rejects. The classifier below maps a raw rejection onto exactly one kind;
 * the caller then applies the fixed, sanitized outcome per kind:
 *
 * - "proxy_forbidden": the per-session egress proxy refused the request
 *   (Firefox NS_ERROR_PROXY_FORBIDDEN) — mapped to the structured
 *   "not_allowed" NavigatorError so the Hub answers its own not_allowed.
 * - "empty_http_error": a captured 4xx/5xx main-frame response whose empty
 *   body made goto reject (Firefox NS_ERROR_NET_EMPTY_RESPONSE /
 *   NS_ERROR_NET_ERROR_RESPONSE, Chromium ERR_HTTP_RESPONSE_CODE_FAILURE) —
 *   a SUCCESSFUL error-page navigation carrying the captured status/URL.
 * - "attachment_aborted": a captured 4xx/5xx response that IS an attachment
 *   (e.g. a 404 with Content-Disposition: attachment and an empty body)
 *   rejecting goto with NS_BINDING_ABORTED / ERR_ABORTED while NO download
 *   event fires (0.9.6 regression) — a SUCCESSFUL error-page navigation with
 *   the captured status/URL and NO download descriptor.
 * - "download_starting": the response is a file download, so goto rejects
 *   with "Download is starting" — or the download event already fired during
 *   the goto — a SUCCESSFUL navigation carrying the download descriptor.
 * - "unknown": anything else — a sanitized generic NavigatorError; the raw
 *   engine string is never propagated.
 *
 * Precedence (behavior-preserving, matches the pre-adapter inline checks):
 * proxy_forbidden first (an egress refusal keeps its structured mapping even
 * when a response was captured), then the two captured-response shapes, then
 * download_starting, then unknown.
 */
export type NavigationErrorKind =
  | "proxy_forbidden"
  | "empty_http_error"
  | "attachment_aborted"
  | "download_starting"
  | "unknown";

/** Engine string: Firefox egress-proxy refusal (version quirk, see header). */
const PROXY_FORBIDDEN_MARKER = "NS_ERROR_PROXY_FORBIDDEN";
/**
 * Engine strings: empty-body 4xx/5xx response rejections (Firefox /
 * Chromium variants — version quirks, see header).
 */
const EMPTY_HTTP_ERROR_MARKERS = [
  "NS_ERROR_NET_EMPTY_RESPONSE",
  "NS_ERROR_NET_ERROR_RESPONSE",
  "ERR_HTTP_RESPONSE_CODE_FAILURE",
] as const;
/**
 * Engine strings: expected browser abort rejections for a captured error
 * attachment (Firefox / Chromium variants — version quirks, see header).
 */
const ATTACHMENT_ABORT_MARKERS = ["NS_BINDING_ABORTED", "ERR_ABORTED"] as const;
/**
 * Engine string: Playwright's goto rejection when the navigation response is
 * a file download instead of a document (version quirk, see header).
 */
const DOWNLOAD_STARTING_MARKER = "Download is starting";

/**
 * The capture context `navigate` has accumulated when goto rejects — the
 * classifier needs it because several branches are only valid for an exact
 * captured-response shape (a bare engine string without the capture is NOT
 * converted into a fake success).
 */
export interface NavigationErrorContext {
  /**
   * The main-frame navigation response captured via the page "response"
   * event before the rejection, when it fired. `status` gates the
   * captured-error-response branches (>= 400); `attachment` gates the
   * attachment-abort branch. `url` is carried for the caller's result and
   * is not used in classification.
   */
  captured?: { status: number; url: string; attachment: boolean };
  /** Whether a download event fired during the goto (waiter captured). */
  downloadCaptured: boolean;
}

/**
 * Classify a raw `page.goto` rejection onto its navigation-error branch.
 * Pure function of the error message plus the capture context — it never
 * throws and never inspects anything beyond `err.message` (a non-Error
 * rejection classifies from an empty message, exactly like the pre-adapter
 * inline checks did).
 */
export function classifyNavigationError(
  err: unknown,
  context: NavigationErrorContext,
): NavigationErrorKind {
  const message = err instanceof Error ? err.message : "";
  if (message.includes(PROXY_FORBIDDEN_MARKER)) return "proxy_forbidden";
  const capturedErrorResponse = context.captured !== undefined && context.captured.status >= 400;
  if (
    capturedErrorResponse &&
    EMPTY_HTTP_ERROR_MARKERS.some((marker) => message.includes(marker))
  ) {
    return "empty_http_error";
  }
  if (
    capturedErrorResponse &&
    context.captured?.attachment === true &&
    ATTACHMENT_ABORT_MARKERS.some((marker) => message.includes(marker))
  ) {
    return "attachment_aborted";
  }
  if (message.includes(DOWNLOAD_STARTING_MARKER) || context.downloadCaptured) {
    return "download_starting";
  }
  return "unknown";
}

/**
 * Playwright's native timeout message pattern ("Timeout 30000ms exceeded"),
 * matched as a fallback only — see isPlaywrightTimeoutError.
 */
const PLAYWRIGHT_TIMEOUT_MESSAGE = /Timeout \d+ms exceeded/;

/**
 * Whether an error is a Playwright-native timeout.
 *
 * Preference order:
 * 1. Typed identity check against Playwright's own `errors.TimeoutError`
 *    class. This is the preferred signal: camoucat consumes playwright-core
 *    as a peer dependency, so driver errors raised in this process are
 *    instances of the same class. (The typed check is a strict refinement of
 *    the name check below — TimeoutError sets name = "TimeoutError" — so
 *    adding it changes no classification outcome.)
 * 2. Name/message fallback, ISOLATED here for cross-realm and mocked errors:
 *    errors crossing a realm or process boundary (serialized driver errors,
 *    node:vm contexts) and test doubles fail the instanceof check while
 *    still carrying Playwright's timeout name ("TimeoutError") or message
 *    pattern. The fallback is deliberately confined to this function so the
 *    string matching stays in one documented place.
 *
 * The raw error is never propagated by callers (it can echo page content or
 * input values) — this predicate only feeds the structured act_timeout
 * mapping.
 */
export function isPlaywrightTimeoutError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  // 1. Typed Playwright TimeoutError (same-realm driver errors).
  if (err instanceof playwrightErrors.TimeoutError) return true;
  // 2. Cross-realm / mocked fallback (documented above).
  if (err.name === "TimeoutError") return true;
  return PLAYWRIGHT_TIMEOUT_MESSAGE.test(err.message);
}
