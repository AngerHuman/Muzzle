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
 * - openSession fail-closed without a configured egress ingress
 *
 * Browser-dependent success paths (fillSecret/snapshot/screenshot against a
 * live page) are exercised by the compose e2e suite (e2e/browser.e2e.ts).
 */
import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EgressIngress } from "./egress-ingress";
import {
  act,
  buildBrowserEnv,
  closeSession,
  configureBrowserLaunch,
  fillSecret,
  getCurrentUrl,
  killAll,
  LAUNCH_TIMEOUT_MS,
  MAX_SNAPSHOT_BYTES,
  NAVIGATE_TIMEOUT_MS,
  NavigatorError,
  navigate,
  openSession,
  redactSnapshotValues,
  SCREENSHOT_TIMEOUT_MS,
  SNAPSHOT_TIMEOUT_MS,
  sessionCount,
  setEgressIngress,
  snapshot,
  UnknownSessionError,
} from "./sessions";

// ---------------------------------------------------------------------------
// redactSnapshotValues — real parser (PRIMARY defense for value-carrying
// roles; editable text under other roles is a known limitation, see the
// navigator README "Limitations" and ticket bafyreiabokvih5pvb2vt5frtejnmedvmfmbzfhmvly2gdcqkt77uvi6wt4)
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

  test("R4: malformed value-carrying lines are redacted wholesale (fail-closed)", () => {
    // Unterminated quote — the parser cannot determine the structure, so the
    // line is redacted wholesale instead of being returned unchanged (the old
    // behavior returned it as-is, which could leak a value on a malformed line).
    const input = '- textbox "Unterminated [ref=e1]: secret';
    const out = redactSnapshotValues(input);
    expect(out).not.toContain("secret");
    expect(out).toContain("[REDACTED]");
  });

  test("R4: malformed non-value-carrying lines are left unchanged", () => {
    // Static-text roles carry no form values; the contenteditable guard in
    // snapshot() covers the indistinguishable case, so the parser leaves
    // malformed static lines alone.
    const input = '- generic "Unterminated [ref=e1]: static text';
    expect(redactSnapshotValues(input)).toBe(input);
  });

  test("R4: block-scalar header value redacts the header and the indented content", () => {
    const input = [
      '- textbox "Notes" [ref=e1]: |',
      "  secret line one",
      "  secret line two",
      '- heading "After" [ref=e2]',
    ].join("\n");
    const out = redactSnapshotValues(input);
    expect(out).not.toContain("secret line one");
    expect(out).not.toContain("secret line two");
    expect(out).toContain("[REDACTED]");
    // The dedented line after the scalar survives.
    expect(out).toContain('- heading "After" [ref=e2]');
  });

  test("R4: folded block scalar (>) is redacted the same way", () => {
    const input = ["- textbox [ref=e1]: >-", "  folded secret", "- text: static"].join("\n");
    const out = redactSnapshotValues(input);
    expect(out).not.toContain("folded secret");
    expect(out).toContain("- text: static");
  });

  test("R4: bare-colon value-carrying parent redacts its indented subtree", () => {
    // Multiline rendering shape: the value lives on the child lines.
    const input = [
      '- textbox "Notes" [ref=e1]:',
      '  - text: "secret line one"',
      '  - text: "secret line two"',
      '- heading "After" [ref=e2]',
    ].join("\n");
    const out = redactSnapshotValues(input);
    expect(out).not.toContain("secret line one");
    expect(out).not.toContain("secret line two");
    expect(out).toContain('- heading "After" [ref=e2]');
  });

  test("R4: bare-colon static parent keeps its subtree (no value semantics)", () => {
    const input = ["- generic:", '  - text: "static child"'].join("\n");
    expect(redactSnapshotValues(input)).toBe(input);
  });

  test("R4: multiline inline-escaped value is redacted on one line", () => {
    // The pinned renderer escapes newlines inline — the value stays on the
    // redacted line.
    const input = '- textbox "Notes" [ref=e1]: line1\\nline2 SECRET';
    const out = redactSnapshotValues(input);
    expect(out).not.toContain("SECRET");
    expect(out).toContain("[REDACTED]");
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
    // No egress ingress is configured in the unit-test process, so
    // openSession fails closed before any browser or proxy state exists.
    // killAll must still clean up any partial state.
    const input = {
      sessionId: "bs_cancel_test",
      exclaveId: "ex_1",
      token: "a".repeat(64),
      grantExpiresAt: Date.now() + 60_000,
      hubBootId: "123e4567-e89b-42d3-a456-426614174000",
      allowlist: ["example.com"],
      allowedPorts: [443],
    };
    try {
      await openSession(input);
    } catch {
      // Expected — no ingress configured.
    }
    await killAll();
    expect(sessionCount()).toBe(0);
    // A new open with the same sessionId must not be blocked by stale state.
    try {
      await openSession(input);
    } catch (err) {
      // Must NOT be "duplicate session" — that would mean stale in-flight state.
      expect((err as Error).message).not.toBe("duplicate session");
    }
  });
});

// ---------------------------------------------------------------------------
// openSession fail-closed without an egress ingress
// ---------------------------------------------------------------------------

describe("openSession without egress ingress", () => {
  test("refuses to open (fail-closed: no ingress, no egress path)", async () => {
    await expect(
      openSession({
        sessionId: "bs_no_ingress",
        exclaveId: "ex_1",
        token: "a".repeat(64),
        grantExpiresAt: Date.now() + 60_000,
        hubBootId: "123e4567-e89b-42d3-a456-426614174000",
        allowlist: ["example.com"],
        allowedPorts: [443],
      }),
    ).rejects.toThrow("egress ingress not configured");
    expect(sessionCount()).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// R3: closeSession cancels an in-flight open (orphan prevention)
// ---------------------------------------------------------------------------

const hasOpenssl = Bun.which("openssl") !== null;

describe.skipIf(!hasOpenssl)("closeSession during an in-flight open (R3)", () => {
  test("a close that arrives mid-open cancels the open before the browser launch", async () => {
    // Real egress ingress on loopback with throwaway openssl certs. The open
    // is cancelled in the same tick it starts (while the loopback proxy is
    // still binding), so the pre-launch cancellation check fires and the
    // Camoucat launch is never reached — deterministic, no browser involved.
    const dir = mkdtempSync(join(tmpdir(), "muzzle-navigator-sessions-"));
    const run = (args: string[]): void => {
      const result = Bun.spawnSync({
        cmd: ["openssl", ...args],
        cwd: dir,
        stdout: "pipe",
        stderr: "pipe",
      });
      if (result.exitCode !== 0) {
        throw new Error(`openssl ${args.join(" ")} failed: ${result.stderr.toString()}`);
      }
    };
    run([
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-keyout",
      "ingress.key",
      "-out",
      "ingress.crt",
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=localhost",
    ]);
    const ingress = new EgressIngress({
      host: "127.0.0.1",
      port: 0,
      tlsKeyPath: join(dir, "ingress.key"),
      tlsCertPath: join(dir, "ingress.crt"),
    });
    await ingress.start();
    setEgressIngress(ingress);
    try {
      const input = {
        sessionId: "bs_inflight_cancel",
        exclaveId: "ex_1",
        token: "a".repeat(64),
        grantExpiresAt: Date.now() + 60_000,
        hubBootId: "123e4567-e89b-42d3-a456-426614174000",
        allowlist: ["example.com"],
        allowedPorts: [443],
      };
      const openPromise = openSession(input);
      // Same tick: the in-flight registration is already visible, so the
      // close cancels the open instead of answering unknown_session.
      await closeSession(input.sessionId);
      await expect(openPromise).rejects.toThrow("session cancelled during open");
      expect(sessionCount()).toBe(0);
      // The ingress registration was torn down with the failed open.
      expect(ingress.readyCount(input.sessionId)).toBe(0);
    } finally {
      setEgressIngress(null);
      await ingress.stop();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("closeSession still answers unknown_session when nothing is in flight", async () => {
    await expect(closeSession("bs_never_opened")).rejects.toBeInstanceOf(UnknownSessionError);
  });
});

describe("R4 browser child env scrub (buildBrowserEnv)", () => {
  const ORIGINAL_ENV = { ...process.env };

  test("only the allowlist survives; supervisor secrets never reach the child", () => {
    process.env.NAVIGATOR_CONTROL_TOKEN = "super-secret-token";
    process.env.NAVIGATOR_TLS_KEY = "/run/navigator-tls-secure/control.key";
    process.env.NAVIGATOR_EGRESS_TLS_KEY = "/run/navigator-tls-secure/egress.key";
    process.env.AWS_SECRET_ACCESS_KEY = "cloud-secret";
    process.env.HOME = "/home/bun";
    process.env.PATH = "/usr/bin";
    try {
      const env = buildBrowserEnv();
      // Every key must be from the allowlist (the ambient test env may
      // carry extra allowlist vars like LANG/TMPDIR — subset, not equality).
      const allowlist = ["HOME", "PATH", "TMPDIR", "LANG", "LC_ALL", "TZ"];
      for (const key of Object.keys(env)) {
        expect(allowlist).toContain(key);
      }
      expect(env.HOME).toBe("/home/bun");
      expect(env.PATH).toBe("/usr/bin");
      expect(JSON.stringify(env)).not.toContain("super-secret-token");
      expect(JSON.stringify(env)).not.toContain("control.key");
      expect(JSON.stringify(env)).not.toContain("cloud-secret");
    } finally {
      process.env = { ...ORIGINAL_ENV };
    }
  });

  test("configureBrowserLaunch home override replaces HOME", () => {
    process.env.HOME = "/home/bun";
    try {
      configureBrowserLaunch({ home: "/home/browser" });
      expect(buildBrowserEnv().HOME).toBe("/home/browser");
    } finally {
      configureBrowserLaunch({});
      process.env = { ...ORIGINAL_ENV };
    }
  });
});
