/**
 * Defense-in-depth for the MCP tool-error contract (ticket
 * bafyreigvosfyicqoznefhdvygmkcycwkgmhsanoqdvypluu546bbuisyei): browser error
 * texts returned to agents must never contain substrings that stdio MCP
 * client heuristics (Hermes' _SESSION_EXPIRED_MARKERS) classify as a dead
 * transport. A tool error that reads like a transport failure makes the
 * client respawn the muzzle MCP subprocess and lose all session state, so
 * every agent-facing browser error message is scanned here against that
 * marker list.
 */
import { describe, expect, test } from "bun:test";
import {
  BROWSER_ERROR_MESSAGES,
  BROWSER_SESSION_CAP_MESSAGES,
  browserProfileInUseOwnedMessage,
} from "../src/features/browser/error-catalog";
import { NavigatorError } from "../src/features/browser/navigator-client";
import { CODE_MESSAGES } from "../src/features/browser/ops";
import { asBrowserServiceError, BrowserServiceError } from "../src/features/browser/service";

// Substrings stdio MCP clients treat as a dead transport and answer by
// restarting the MCP subprocess. Matching is case-insensitive.
const DEAD_TRANSPORT_MARKERS = [
  "invalid or expired session",
  "expired session",
  "session expired",
  "session not found",
  "unknown session",
  "session terminated",
  "closedresourceerror",
  "closed resource",
  "transport is closed",
  "connection closed",
  "broken pipe",
  "end of file",
];

/** Collects "code: marker" violations instead of failing on the first one. */
function markerViolations(texts: Record<string, string>): string[] {
  const violations: string[] = [];
  for (const [code, message] of Object.entries(texts)) {
    const lower = message.toLowerCase();
    for (const marker of DEAD_TRANSPORT_MARKERS) {
      if (lower.includes(marker)) {
        violations.push(`${code} contains marker "${marker}": "${message}"`);
      }
    }
  }
  return violations;
}

describe("browser error messages avoid dead-transport marker substrings", () => {
  test("every ops CODE_MESSAGES text is free of marker phrases", () => {
    expect(markerViolations(CODE_MESSAGES)).toEqual([]);
  });

  test("the session-cap rate_limited messages are free of marker phrases (0.9.8)", () => {
    // The three cap texts ride the frame message, so they are scanned like
    // every other agent-facing text — across a range of limit values so the
    // interpolated number cannot introduce a marker substring.
    const caps: Record<string, string> = {};
    for (const limit of [1, 2, 10, 100]) {
      caps[`global(${limit})`] = BROWSER_SESSION_CAP_MESSAGES.global(limit);
      caps[`perExclave(${limit})`] = BROWSER_SESSION_CAP_MESSAGES.perExclave(limit);
      caps[`recording(${limit})`] = BROWSER_SESSION_CAP_MESSAGES.recording(limit);
    }
    expect(markerViolations(caps)).toEqual([]);
    // Each text names its cap kind, includes the limit number and gives
    // actionable close/retry guidance — and never another session's identifiers.
    expect(BROWSER_SESSION_CAP_MESSAGES.global(2)).toContain("Global browser session limit");
    expect(BROWSER_SESSION_CAP_MESSAGES.global(2)).toContain("(2)");
    expect(BROWSER_SESSION_CAP_MESSAGES.perExclave(1)).toContain(
      "Per-exclave browser session limit",
    );
    expect(BROWSER_SESSION_CAP_MESSAGES.perExclave(1)).toContain("(1)");
    expect(BROWSER_SESSION_CAP_MESSAGES.recording(1)).toContain("Recording session limit");
    expect(BROWSER_SESSION_CAP_MESSAGES.recording(1)).toContain("(1)");
    for (const text of Object.values(caps)) {
      expect(text).toMatch(/close|retry/i);
      expect(text.endsWith(".")).toBe(true);
      expect(text).not.toMatch(/bs_[0-9a-f-]{8,}/);
      expect(text).not.toMatch(/bp_[0-9a-f-]{8,}/);
    }
  });

  test("service-mapped navigator errors are free of marker phrases", () => {
    const mapped: Record<string, string> = {};
    const cases: Array<[string, NavigatorError]> = [
      ["unknown_session", new NavigatorError("boom", 404, "unknown_session")],
      ["not_allowed", new NavigatorError("boom", 500, "not_allowed")],
      ["record_video_unavailable", new NavigatorError("boom", 500, "record_video_unavailable")],
      ["act_timeout", new NavigatorError("boom", 500, "act_timeout")],
      ["act_fill_disabled", new NavigatorError("boom", 500, "act_fill_disabled")],
      ["act_fill_not_fillable", new NavigatorError("boom", 500, "act_fill_not_fillable")],
      ["act_dialog_auto_dismissed", new NavigatorError("boom", 500, "act_dialog_auto_dismissed")],
      ["act_native_shortcut", new NavigatorError("boom", 500, "act_native_shortcut")],
      ["act_native_control", new NavigatorError("boom", 500, "act_native_control")],
      ["act_target_unresolvable", new NavigatorError("boom", 500, "act_target_unresolvable")],
      // 0.9.19 drag / browser.reload structured codes.
      ["drag_out_of_viewport", new NavigatorError("boom", 500, "drag_out_of_viewport")],
      ["drag_timeout", new NavigatorError("boom", 500, "drag_timeout")],
      ["drag_failed", new NavigatorError("boom", 500, "drag_failed")],
      ["reload_timeout", new NavigatorError("boom", 500, "reload_timeout")],
      ["reload_failed", new NavigatorError("boom", 500, "reload_failed")],
      ["snapshot_blocked_sensitive", new NavigatorError("boom", 500, "snapshot_blocked_sensitive")],
      ["fill_cross_origin_target", new NavigatorError("boom", 500, "fill_cross_origin_target")],
      ["fill_target_unresolvable", new NavigatorError("boom", 500, "fill_target_unresolvable")],
      ["snapshot_not_settled", new NavigatorError("boom", 500, "snapshot_not_settled")],
      ["snapshot_capture_failed", new NavigatorError("boom", 500, "snapshot_capture_failed")],
      // Round-4 finding 7: profile_io and the open/lifecycle timeout codes.
      ["profile_io", new NavigatorError("boom", 500, "profile_io")],
      ["timeout", new NavigatorError("boom", 0, "timeout")],
      ["launch_timeout", new NavigatorError("boom", 500, "launch_timeout")],
      ["context_create_timeout", new NavigatorError("boom", 500, "context_create_timeout")],
      ["page_create_timeout", new NavigatorError("boom", 500, "page_create_timeout")],
      ["context_close_timeout", new NavigatorError("boom", 500, "context_close_timeout")],
      ["other", new NavigatorError("boom", 500, "some_code")],
      // Round-5 finding 3: unreachable, launch_failed, setup_failed.
      ["unreachable", new NavigatorError("boom", 0, "unreachable")],
      ["launch_failed", new NavigatorError("boom", 500, "launch_failed")],
      ["setup_failed", new NavigatorError("boom", 500, "setup_failed")],
      // Navigator file download support: structured download failure codes.
      ["download_too_large", new NavigatorError("boom", 500, "download_too_large")],
      ["download_timeout", new NavigatorError("boom", 500, "download_timeout")],
      ["download_failed", new NavigatorError("boom", 500, "download_failed")],
      ["artifact_quota_exceeded", new NavigatorError("boom", 500, "artifact_quota_exceeded")],
    ];
    for (const [label, error] of cases) {
      const serviceError = asBrowserServiceError(error);
      mapped[`${label} (${serviceError.code})`] = serviceError.message;
    }
    // A non-Error thrown value maps to the generic navigator_error text.
    mapped["non-error"] = asBrowserServiceError("boom").message;
    // Round-4 finding 6: the profile delete's refined not_found message.
    mapped.profile_not_found = asBrowserServiceError(
      new BrowserServiceError("not_found", "Profile not found."),
    ).message;
    expect(markerViolations(mapped)).toEqual([]);
  });

  test("profile_io and timeout codes map to structured errors, not generic navigator_error (round-4 finding 7)", () => {
    const profileIo = asBrowserServiceError(new NavigatorError("boom", 500, "profile_io"));
    expect(profileIo.code).toBe("profile_io");
    expect(profileIo.message).toBe(CODE_MESSAGES.profile_io);
    for (const code of [
      "timeout",
      "launch_timeout",
      "context_create_timeout",
      "page_create_timeout",
      "context_close_timeout",
      "proxy_stop_timeout",
      "browser_close_timeout",
      "close_lock_timeout",
    ]) {
      const mapped = asBrowserServiceError(new NavigatorError("boom", 500, code));
      expect(mapped.code).toBe("navigator_timeout");
      expect(mapped.message).toBe(CODE_MESSAGES.navigator_timeout);
    }
    // Op-scoped timeouts that already have their own codes are NOT remapped.
    expect(asBrowserServiceError(new NavigatorError("boom", 500, "snapshot_timeout")).code).toBe(
      "snapshot_timeout",
    );
    expect(asBrowserServiceError(new NavigatorError("boom", 500, "act_timeout")).code).toBe(
      "act_timeout",
    );
    // Truly unknown codes keep the generic contract.
    expect(asBrowserServiceError(new NavigatorError("boom", 500, "some_code")).code).toBe(
      "navigator_error",
    );
  });

  test("unreachable/launch_failed/setup_failed map to structured errors, not generic navigator_error (round-5 finding 3)", () => {
    const unreachable = asBrowserServiceError(new NavigatorError("boom", 0, "unreachable"));
    expect(unreachable.code).toBe("navigator_unavailable");
    expect(unreachable.message).toBe(CODE_MESSAGES.navigator_unavailable);

    const launchFailed = asBrowserServiceError(new NavigatorError("boom", 500, "launch_failed"));
    expect(launchFailed.code).toBe("navigator_launch_failed");
    expect(launchFailed.message).toBe(CODE_MESSAGES.navigator_launch_failed);

    const setupFailed = asBrowserServiceError(new NavigatorError("boom", 500, "setup_failed"));
    expect(setupFailed.code).toBe("navigator_setup_failed");
    expect(setupFailed.message).toBe(CODE_MESSAGES.navigator_setup_failed);

    // profile_unrestorable from a profile-bound launch failure passes through.
    const profileUnrestorable = asBrowserServiceError(
      new NavigatorError("boom", 500, "profile_unrestorable"),
    );
    expect(profileUnrestorable.code).toBe("profile_unrestorable");
    expect(profileUnrestorable.message).toBe(CODE_MESSAGES.profile_unrestorable);
  });

  test("download codes map through asBrowserServiceError with the catalog texts", () => {
    // Navigator file download support: the navigator-thrown download codes
    // keep their structured meaning (never flatten to navigator_error) and
    // answer the single owned catalog text.
    const cases = [
      ["download_too_large", "download_too_large"],
      ["download_timeout", "download_timeout"],
      ["download_failed", "download_failed"],
      ["artifact_quota_exceeded", "artifact_quota_exceeded"],
    ] as const;
    for (const [navigatorCode, catalogCode] of cases) {
      const mapped = asBrowserServiceError(
        new NavigatorError("raw navigator text", 500, navigatorCode),
      );
      expect(mapped.code).toBe(catalogCode);
      expect(mapped.message).toBe(BROWSER_ERROR_MESSAGES[catalogCode]);
      // The navigator's raw message is never echoed to the agent.
      expect(mapped.message).not.toContain("raw navigator text");
    }
    // The Hub-side gate code exists in the ops catalog with its own text.
    expect(CODE_MESSAGES.download_unsupported).toBe(
      "File downloads require a client that supports direct media artifacts.",
    );
  });

  test("0.9.19 drag/reload codes map through asBrowserServiceError with the catalog texts", () => {
    // The navigator-thrown drag and reload codes keep their structured
    // meaning (never flatten to navigator_error or navigator_timeout —
    // drag/reload are NOT idempotent, so their timeouts are not safe-retry
    // signals) and answer the single owned catalog text.
    const cases = [
      ["drag_out_of_viewport", "drag_out_of_viewport"],
      ["drag_timeout", "drag_timeout"],
      ["drag_failed", "drag_failed"],
      ["reload_timeout", "reload_timeout"],
      ["reload_failed", "reload_failed"],
    ] as const;
    for (const [navigatorCode, catalogCode] of cases) {
      const mapped = asBrowserServiceError(
        new NavigatorError("raw navigator text", 500, navigatorCode),
      );
      expect(mapped.code).toBe(catalogCode);
      expect(mapped.message).toBe(BROWSER_ERROR_MESSAGES[catalogCode]);
      // The navigator's raw message is never echoed to the agent.
      expect(mapped.message).not.toContain("raw navigator text");
    }
    // The timeout texts warn that the action may already have been applied
    // and direct the agent to take a fresh snapshot before retrying.
    expect(BROWSER_ERROR_MESSAGES.drag_timeout).toContain("may already have been applied");
    expect(BROWSER_ERROR_MESSAGES.drag_timeout).toContain("snapshot");
    expect(BROWSER_ERROR_MESSAGES.reload_timeout).toContain("may already have been applied");
    expect(BROWSER_ERROR_MESSAGES.reload_timeout).toContain("snapshot");
    // The drag/reload timeouts are NOT remapped to the generic
    // navigator_timeout (unlike the open/lifecycle timeout codes).
    expect(asBrowserServiceError(new NavigatorError("boom", 500, "drag_timeout")).code).toBe(
      "drag_timeout",
    );
    expect(asBrowserServiceError(new NavigatorError("boom", 500, "reload_timeout")).code).toBe(
      "reload_timeout",
    );
  });

  test("the profile delete not_found message is profile-appropriate (round-4 finding 6)", () => {
    const mapped = asBrowserServiceError(
      new BrowserServiceError("not_found", "Profile not found."),
    );
    expect(mapped.code).toBe("not_found");
    expect(mapped.message).toBe("Profile not found.");
    // The shared secret not_found text is untouched.
    expect(CODE_MESSAGES.not_found).toBe("Secret not found.");
  });

  test("ops and service surfaces read one owned catalog (F23)", () => {
    // ops.ts answers frames with the catalog itself...
    expect(CODE_MESSAGES).toBe(BROWSER_ERROR_MESSAGES);
    // ...and every structured navigator mapping answers the catalog text for
    // its code, so the two surfaces cannot drift apart again.
    const navigatorCodes = [
      "unknown_session",
      "not_allowed",
      "record_video_unavailable",
      "timeout",
      "snapshot_too_large",
      "snapshot_timeout",
      "snapshot_unredactable",
      "snapshot_blocked_sensitive",
      "snapshot_not_settled",
      "snapshot_capture_failed",
      "screenshot_timeout",
      "click_at_out_of_viewport",
      "act_timeout",
      "act_fill_disabled",
      "act_fill_not_fillable",
      "act_dialog_auto_dismissed",
      "act_native_shortcut",
      "act_native_control",
      "act_target_unresolvable",
      "drag_out_of_viewport",
      "drag_timeout",
      "drag_failed",
      "reload_timeout",
      "reload_failed",
      "fill_cross_origin_target",
      "fill_target_unresolvable",
      "profile_unrestorable",
      "profile_storage_disabled",
      "profile_io",
      "unreachable",
      "launch_failed",
      "setup_failed",
      "download_too_large",
      "download_timeout",
      "download_failed",
      "artifact_quota_exceeded",
      "some_unknown_code",
    ];
    for (const navCode of navigatorCodes) {
      const mapped = asBrowserServiceError(new NavigatorError("boom", 500, navCode));
      const catalogText =
        BROWSER_ERROR_MESSAGES[mapped.code as keyof typeof BROWSER_ERROR_MESSAGES];
      expect(mapped.message).toBe(catalogText);
    }
  });

  test("the 0.9.17 same-caller profile_in_use recovery text is free of marker phrases", () => {
    // The recovery text rides the frame message for the same-caller case, so
    // it is scanned like every other agent-facing text — across session-id
    // shapes so the interpolated id cannot introduce a marker substring.
    const texts: Record<string, string> = {};
    for (const sessionId of [
      "bs_00000000-0000-0000-0000-000000000000",
      "bs_123e4567-e89b-42d3-a456-556642440000",
    ]) {
      texts[`owned(${sessionId})`] = browserProfileInUseOwnedMessage(sessionId);
    }
    expect(markerViolations(texts)).toEqual([]);
    for (const text of Object.values(texts)) {
      expect(text).toContain("browser_close");
      expect(text.endsWith(".")).toBe(true);
    }
    // The opaque default (different caller / unknown / in-flight owner) is
    // unchanged and carries no session id.
    expect(BROWSER_ERROR_MESSAGES.profile_in_use).toBe(
      "Profile is in use by an open browser session; close that session first.",
    );
  });

  test("the session error texts stay clear and actionable", () => {
    // The stale-session answer tells the agent the session is gone; the
    // terminated answer tells it how to recover.
    expect(CODE_MESSAGES.session_not_found).toBe("Browser session is no longer open.");
    expect(CODE_MESSAGES.session_terminated).toContain("close it and open a new one");
    // Every message is a non-empty, punctuated sentence an agent can show.
    for (const [code, message] of Object.entries(CODE_MESSAGES)) {
      expect(message.trim().length).toBeGreaterThan(0);
      expect(message.endsWith(".")).toBe(true);
      expect(code.length).toBeGreaterThan(0);
    }
  });
});
