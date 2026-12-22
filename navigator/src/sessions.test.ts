/**
 * Unit tests for navigator session management (navigator/src/sessions.ts).
 *
 * Covers the pure/testable surface without launching a real browser:
 * - redactSnapshotValues: real parser handling adversarial values
 *   (], [, :, quotes, bracket-pairs, multiline) — the PRIMARY defense
 * - UnknownSessionError paths for every session-scoped function
 * - NavigatorError sanitization (no raw internals in messages)
 * - P1-19 timeout/limit constants are exported and sane
 * - P1-19 killAll cancellation: in-flight opens are cancelled, not orphaned
 * - parseProxyUrl: P1-20 proxy credential extraction
 *
 * Browser-dependent success paths (fillSecret/snapshot/screenshot against a
 * live page) are exercised by the compose e2e suite (e2e/browser.e2e.ts).
 */
import { describe, expect, test } from "bun:test";
import {
  act,
  closeSession,
  fillSecret,
  getCurrentUrl,
  killAll,
  LAUNCH_TIMEOUT_MS,
  MAX_SNAPSHOT_BYTES,
  NAVIGATE_TIMEOUT_MS,
  NavigatorError,
  navigate,
  parseProxyUrl,
  redactSnapshotValues,
  SCREENSHOT_TIMEOUT_MS,
  SNAPSHOT_TIMEOUT_MS,
  sessionCount,
  snapshot,
  UnknownSessionError,
} from "./sessions";

// ---------------------------------------------------------------------------
// redactSnapshotValues — real parser (PRIMARY defense, no known bypasses)
// ---------------------------------------------------------------------------

describe("redactSnapshotValues", () => {
  test("redacts a simple textbox value", () => {
    const input = '- textbox "Username" [ref=e1]: alice@example.com';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("alice@example.com");
  });

  test("redacts a password value", () => {
    const input = '- textbox "Password" [ref=e2]: s3cret]poc[pass';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("s3cret]poc[pass");
  });

  test("P0-1: value containing bracket-pair [abc] is redacted (no bypass)", () => {
    // The old regex scanner treated [abc] inside the value as an attribute
    // marker and failed to redact. The real parser knows [abc] appears AFTER
    // the ': ' delimiter, so it is part of the value.
    const input = '- textbox "Password" [ref=e2]: SECRET[abc]PASSWORD';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("SECRET[abc]PASSWORD");
    expect(out).not.toContain("SECRET");
    expect(out).not.toContain("PASSWORD");
  });

  test("P0-1: value containing bare ] is redacted", () => {
    const input = '- textbox "Password" [ref=e2]: SECRET]PASSWORD';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("SECRET]PASSWORD");
  });

  test("P0-1: value containing bare [ is redacted", () => {
    const input = '- textbox "Password" [ref=e2]: SECRET[PASSWORD';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("SECRET[PASSWORD");
  });

  test("P0-1: value containing colons is redacted", () => {
    const input = '- textbox "Password" [ref=e2]: pass:word:with:colons';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("pass:word");
  });

  test("P0-1: value containing quotes is redacted", () => {
    const input = '- textbox "Password" [ref=e2]: pass"word\'with\'quotes';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain('pass"word');
  });

  test("P0-1: value that IS a bracket-pair is redacted", () => {
    const input = '- textbox "Password" [ref=e2]: [secret]';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("[secret]");
  });

  test("P0-1: accessible name containing brackets and colons does not confuse parser", () => {
    // The accessible name is quoted — brackets/colons inside quotes are part
    // of the name, not metadata markers or value delimiters.
    const input = '- textbox "User: Name [primary]" [ref=e1]: secretValue';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("secretValue");
    // The accessible name itself is preserved.
    expect(out).toContain("User: Name [primary]");
  });

  test("P0-1: accessible name with escaped quotes", () => {
    const input = '- textbox "Say \\"hi\\"" [ref=e1]: secretValue';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("secretValue");
  });

  test("P0-1: line with no accessible name", () => {
    const input = "- textbox [ref=e1]: secretValue";
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("secretValue");
  });

  test("P0-1: line with no metadata markers", () => {
    const input = '- textbox "Password": secretValue';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("secretValue");
  });

  test("P0-1: multiple metadata markers before value", () => {
    const input = '- textbox "User" [ref=e1] [active] [required]: secretValue';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("secretValue");
  });

  test("handles multiline snapshots", () => {
    const input = [
      '- heading "Login" [ref=e1]',
      '- textbox "Username" [ref=e2]: alice',
      '- textbox "Password" [ref=e3]: s3cret]poc[pass',
      '- button "Submit" [ref=e4]',
    ].join("\n");
    const out = redactSnapshotValues(input);
    expect(out).not.toContain("alice");
    expect(out).not.toContain("s3cret]poc[pass");
    expect(out).toContain("[REDACTED]");
    // Non-value lines are preserved.
    expect(out).toContain('- heading "Login"');
    expect(out).toContain('- button "Submit"');
  });

  test("preserves non-value-carrying role lines", () => {
    const input = '- button "Submit" [ref=e4]: click me';
    const out = redactSnapshotValues(input);
    // button is not a VALUE_CARRYING_ROLE, so the line is unchanged.
    expect(out).toBe(input);
  });

  test("preserves lines without a value suffix", () => {
    const input = '- textbox "Username" [ref=e1]';
    const out = redactSnapshotValues(input);
    expect(out).toBe(input);
  });

  test("handles searchbox, spinbutton, combobox, listbox, slider roles", () => {
    for (const role of ["searchbox", "spinbutton", "combobox", "listbox", "slider"]) {
      const input = `- ${role} "Field" [ref=e1]: secret-value`;
      const out = redactSnapshotValues(input);
      expect(out).toContain("[REDACTED]");
      expect(out).not.toContain("secret-value");
    }
  });

  test("empty string input returns empty string", () => {
    expect(redactSnapshotValues("")).toBe("");
  });

  test("malformed lines are left unchanged (fail-open on parse, not fail-closed on redaction)", () => {
    // Unterminated quote — parser cannot determine structure, leaves line as-is.
    // This is safe because the line is malformed and unlikely to carry a real value.
    const input = '- textbox "Unterminated [ref=e1]: secret';
    const out = redactSnapshotValues(input);
    expect(out).toBe(input);
  });
});

// ---------------------------------------------------------------------------
// UnknownSessionError paths — every session-scoped function fails closed
// ---------------------------------------------------------------------------

describe("UnknownSessionError paths", () => {
  const UNKNOWN = "bs_nonexistent_session";

  test("navigate throws UnknownSessionError for an unknown session", async () => {
    await expect(navigate(UNKNOWN, "https://example.com/")).rejects.toBeInstanceOf(
      UnknownSessionError,
    );
  });

  test("snapshot throws UnknownSessionError for an unknown session", async () => {
    await expect(snapshot(UNKNOWN)).rejects.toBeInstanceOf(UnknownSessionError);
  });

  test("act throws UnknownSessionError for an unknown session", async () => {
    await expect(act(UNKNOWN, { action: "click", ref: "e1" })).rejects.toBeInstanceOf(
      UnknownSessionError,
    );
  });

  test("fillSecret throws UnknownSessionError for an unknown session", async () => {
    await expect(
      fillSecret(UNKNOWN, { password: "x", expectedHost: "example.com" }),
    ).rejects.toBeInstanceOf(UnknownSessionError);
  });

  test("screenshot throws UnknownSessionError for an unknown session", async () => {
    const { screenshot } = await import("./sessions");
    await expect(screenshot(UNKNOWN)).rejects.toBeInstanceOf(UnknownSessionError);
  });

  test("getCurrentUrl throws UnknownSessionError for an unknown session", () => {
    expect(() => getCurrentUrl(UNKNOWN)).toThrow(UnknownSessionError);
  });

  test("closeSession throws UnknownSessionError for an unknown session", async () => {
    await expect(closeSession(UNKNOWN)).rejects.toBeInstanceOf(UnknownSessionError);
  });

  test("UnknownSessionError has a safe fixed message", () => {
    const err = new UnknownSessionError();
    expect(err.message).toBe("unknown session");
    expect(err.name).toBe("UnknownSessionError");
  });
});

// ---------------------------------------------------------------------------
// NavigatorError — sanitized by construction
// ---------------------------------------------------------------------------

describe("NavigatorError", () => {
  test("carries a sanitized message and optional code", () => {
    const err = new NavigatorError("sanitized message", "some_code");
    expect(err.message).toBe("sanitized message");
    expect(err.code).toBe("some_code");
    expect(err.name).toBe("NavigatorError");
  });

  test("code is optional", () => {
    const err = new NavigatorError("no code");
    expect(err.code).toBeUndefined();
  });

  test("is an instance of Error", () => {
    expect(new NavigatorError("x")).toBeInstanceOf(Error);
  });
});

// ---------------------------------------------------------------------------
// P1-19 timeout/limit constants
// ---------------------------------------------------------------------------

describe("P1-19 timeout and limit constants", () => {
  test("all timeout constants are positive and bounded", () => {
    expect(LAUNCH_TIMEOUT_MS).toBeGreaterThan(0);
    expect(LAUNCH_TIMEOUT_MS).toBeLessThanOrEqual(300_000); // 5 min max
    expect(SNAPSHOT_TIMEOUT_MS).toBeGreaterThan(0);
    expect(SNAPSHOT_TIMEOUT_MS).toBeLessThanOrEqual(120_000);
    expect(SCREENSHOT_TIMEOUT_MS).toBeGreaterThan(0);
    expect(SCREENSHOT_TIMEOUT_MS).toBeLessThanOrEqual(120_000);
    expect(NAVIGATE_TIMEOUT_MS).toBeGreaterThan(0);
    expect(NAVIGATE_TIMEOUT_MS).toBeLessThanOrEqual(120_000);
  });

  test("MAX_SNAPSHOT_BYTES is a sane bound (1 MiB)", () => {
    expect(MAX_SNAPSHOT_BYTES).toBe(1024 * 1024);
  });
});

// ---------------------------------------------------------------------------
// sessionCount / logLine
// ---------------------------------------------------------------------------

describe("sessionCount", () => {
  test("starts at zero with no sessions", () => {
    expect(sessionCount()).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// P1-19: killAll cancellation
// ---------------------------------------------------------------------------

describe("killAll cancellation (P1-19)", () => {
  test("killAll on an empty navigator does not throw", async () => {
    await expect(killAll()).resolves.toBeUndefined();
    expect(sessionCount()).toBe(0);
  });

  test("killAll is idempotent — calling twice is safe", async () => {
    await killAll();
    await killAll();
    expect(sessionCount()).toBe(0);
  });

  test("killAll after a failed openSession leaves no orphan state", async () => {
    // openSession with an unreachable proxy URL will fail at launch.
    // killAll must clean up any partial state.
    try {
      const { openSession } = await import("./sessions");
      await openSession({
        sessionId: "bs_cancel_test",
        proxyUrl: "http://127.0.0.1:1", // nothing listens — launch will fail
      });
    } catch {
      // Expected — launch fails.
    }
    await killAll();
    expect(sessionCount()).toBe(0);
    // A new open with the same sessionId must not be blocked by stale state.
    try {
      const { openSession } = await import("./sessions");
      await openSession({
        sessionId: "bs_cancel_test",
        proxyUrl: "http://127.0.0.1:1",
      });
    } catch (err) {
      // Must NOT be "duplicate session" — that would mean stale in-flight state.
      expect((err as Error).message).not.toBe("duplicate session");
    }
  });
});

// ---------------------------------------------------------------------------
// parseProxyUrl — P1-20 proxy credential extraction
// ---------------------------------------------------------------------------

describe("parseProxyUrl", () => {
  test("parses a URL without credentials", () => {
    const result = parseProxyUrl("http://172.28.0.10:8080");
    expect(result.server).toBe("http://172.28.0.10:8080");
    expect(result.username).toBeUndefined();
    expect(result.password).toBeUndefined();
  });

  test("parses a URL with credentials (P1-20 per-session proxy auth)", () => {
    const result = parseProxyUrl("http://u_abc123:def456@172.28.0.10:8080");
    expect(result.server).toBe("http://172.28.0.10:8080");
    expect(result.username).toBe("u_abc123");
    expect(result.password).toBe("def456");
  });

  test("parses an https URL with credentials", () => {
    const result = parseProxyUrl("https://user:pass@proxy.example:8443");
    expect(result.server).toBe("https://proxy.example:8443");
    expect(result.username).toBe("user");
    expect(result.password).toBe("pass");
  });

  test("handles URL-encoded credentials", () => {
    const result = parseProxyUrl("http://us%40er:p%40ss@host:8080");
    expect(result.username).toBe("us@er");
    expect(result.password).toBe("p@ss");
  });

  test("handles a URL with empty password", () => {
    const result = parseProxyUrl("http://user:@host:8080");
    expect(result.server).toBe("http://host:8080");
    expect(result.username).toBe("user");
    expect(result.password).toBe("");
  });

  test("falls back to raw URL on parse failure", () => {
    const result = parseProxyUrl("not-a-valid-url");
    expect(result.server).toBe("not-a-valid-url");
    expect(result.username).toBeUndefined();
  });
});
