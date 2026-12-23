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
import { NavigatorError } from "../src/features/browser/navigator-client";
import { CODE_MESSAGES } from "../src/features/browser/ops";
import { asBrowserServiceError } from "../src/features/browser/service";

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
      ["snapshot_blocked_sensitive", new NavigatorError("boom", 500, "snapshot_blocked_sensitive")],
      ["fill_cross_origin_target", new NavigatorError("boom", 500, "fill_cross_origin_target")],
      ["fill_target_unresolvable", new NavigatorError("boom", 500, "fill_target_unresolvable")],
      ["snapshot_not_settled", new NavigatorError("boom", 500, "snapshot_not_settled")],
      ["snapshot_capture_failed", new NavigatorError("boom", 500, "snapshot_capture_failed")],
      ["other", new NavigatorError("boom", 500, "some_code")],
    ];
    for (const [label, error] of cases) {
      const serviceError = asBrowserServiceError(error);
      mapped[`${label} (${serviceError.code})`] = serviceError.message;
    }
    // A non-Error thrown value maps to the generic navigator_error text.
    mapped["non-error"] = asBrowserServiceError("boom").message;
    expect(markerViolations(mapped)).toEqual([]);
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
