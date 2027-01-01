/**
 * Unit tests for navigator session management (navigator/src/sessions.ts).
 *
 * Covers the pure/testable surface without launching a real browser:
 * - redactSnapshotValues: real parser handling adversarial values
 *   (], [, :, quotes, bracket-pairs, multiline) — the PRIMARY defense
 * - UnknownSessionError paths for every session-scoped function
 * - NavigatorError sanitization (no raw internals in messages)
 * - timeout/limit constants are exported and sane
 * - killAll cancellation: in-flight opens are cancelled, not orphaned
 * - openSession fail-closed without a configured egress ingress
 *
 * Browser-dependent success paths (fillSecret/snapshot/screenshot against a
 * live page) are exercised by the compose e2e suite (e2e/browser.e2e.ts).
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Browser, BrowserContext, Frame, JSHandle, Page } from "playwright-core";
import { BROWSER_ENV_ALLOWLIST } from "./browser-env";
import { EgressIngress } from "./egress-ingress";
import { SessionService } from "./session-service";
import {
  DEFAULT_TYPE_BUDGET,
  LAUNCH_TIMEOUT_MS,
  LOCAL_DEV_MAX_RESULT_BYTES,
  NAVIGATE_TIMEOUT_MS,
  NavigatorError,
  redactSnapshotValues,
  remainingFlushGraceMs,
  restoreEditableContentPhase,
  SCREENSHOT_TIMEOUT_MS,
  SNAPSHOT_TIMEOUT_MS,
  TYPE_SOFT_DEADLINE_MS,
  typeTextBounded,
  UnknownSessionError,
  urlScopeOf,
} from "./sessions";

// ---------------------------------------------------------------------------
// SessionService wiring (ticket 6f274): the stateful session operations are
// bound instance properties of a constructor-injected SessionService. The
// default service has no dependencies (fail-closed opens); describes that
// need a live ingress re-point the shared bindings via useService().
// ---------------------------------------------------------------------------

const defaultService = new SessionService({
  egressIngress: null,
  artifactStore: null,
  profileStore: null,
});
let act: SessionService["act"];
let assertNoEditableContentPhase: SessionService["assertNoEditableContentPhase"];
let buildBrowserEnv: SessionService["buildBrowserEnv"];
let closeSession: SessionService["closeSession"];
let configureBrowserLaunch: SessionService["configureBrowserLaunch"];
let fillSecret: SessionService["fillSecret"];
let getCurrentUrl: SessionService["getCurrentUrl"];
let killAll: SessionService["killAll"];
let navigate: SessionService["navigate"];
let openSession: SessionService["openSession"];
let runEditableContentPhase1: SessionService["runEditableContentPhase1"];
let screenshot: SessionService["screenshot"];
let sessionCount: SessionService["sessionCount"];
let snapshot: SessionService["snapshot"];

function useService(next: SessionService): void {
  ({
    act,
    assertNoEditableContentPhase,
    buildBrowserEnv,
    closeSession,
    configureBrowserLaunch,
    fillSecret,
    getCurrentUrl,
    killAll,
    navigate,
    openSession,
    runEditableContentPhase1,
    screenshot,
    sessionCount,
    snapshot,
  } = next);
}
useService(defaultService);

// ---------------------------------------------------------------------------
// redactSnapshotValues — real parser (PRIMARY defense for value-carrying
// roles; editable text under other roles is a known limitation, see the
// navigator README "Limitations")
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

  test("value containing bracket-pair [abc] is redacted (no bypass)", () => {
    // A regex scanner would treat [abc] inside the value as an attribute
    // marker and fail to redact. The parser knows [abc] appears AFTER
    // the ': ' delimiter, so it is part of the value.
    const input = '- textbox "Password" [ref=e2]: SECRET[abc]PASSWORD';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("SECRET[abc]PASSWORD");
    expect(out).not.toContain("SECRET");
    expect(out).not.toContain("PASSWORD");
  });

  test("value containing bare ] is redacted", () => {
    const input = '- textbox "Password" [ref=e2]: SECRET]PASSWORD';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("SECRET]PASSWORD");
  });

  test("value containing bare [ is redacted", () => {
    const input = '- textbox "Password" [ref=e2]: SECRET[PASSWORD';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("SECRET[PASSWORD");
  });

  test("value containing colons is redacted", () => {
    const input = '- textbox "Password" [ref=e2]: pass:word:with:colons';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("pass:word");
  });

  test("value containing quotes is redacted", () => {
    const input = '- textbox "Password" [ref=e2]: pass"word\'with\'quotes';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain('pass"word');
  });

  test("value that IS a bracket-pair is redacted", () => {
    const input = '- textbox "Password" [ref=e2]: [secret]';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("[secret]");
  });

  test("accessible name containing brackets and colons does not confuse parser", () => {
    // The accessible name is quoted — brackets/colons inside quotes are part
    // of the name, not metadata markers or value delimiters.
    const input = '- textbox "User: Name [primary]" [ref=e1]: secretValue';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("secretValue");
    // The accessible name itself is preserved.
    expect(out).toContain("User: Name [primary]");
  });

  test("accessible name with escaped quotes", () => {
    const input = '- textbox "Say \\"hi\\"" [ref=e1]: secretValue';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("secretValue");
  });

  test("line with no accessible name", () => {
    const input = "- textbox [ref=e1]: secretValue";
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("secretValue");
  });

  test("line with no metadata markers", () => {
    const input = '- textbox "Password": secretValue';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("secretValue");
  });

  test("multiple metadata markers before value", () => {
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

  test("malformed value-carrying lines are redacted wholesale (fail-closed)", () => {
    // Unterminated quote — the parser cannot determine the structure, so the
    // line is redacted wholesale instead of being returned unchanged (a
    // malformed line must never leak its value).
    const input = '- textbox "Unterminated [ref=e1]: secret';
    const out = redactSnapshotValues(input);
    expect(out).not.toContain("secret");
    expect(out).toContain("[REDACTED]");
  });

  test("malformed non-value-carrying lines are left unchanged", () => {
    // Static-text roles carry no form values; the contenteditable guard in
    // snapshot() covers the indistinguishable case, so the parser leaves
    // malformed static lines alone.
    const input = '- generic "Unterminated [ref=e1]: static text';
    expect(redactSnapshotValues(input)).toBe(input);
  });

  test("block-scalar header value redacts the header and the indented content", () => {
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

  test("folded block scalar (>) is redacted the same way", () => {
    const input = ["- textbox [ref=e1]: >-", "  folded secret", "- text: static"].join("\n");
    const out = redactSnapshotValues(input);
    expect(out).not.toContain("folded secret");
    expect(out).toContain("- text: static");
  });

  test("bare-colon value-carrying parent redacts its indented subtree", () => {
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

  test("bare-colon static parent keeps its subtree (no value semantics)", () => {
    const input = ["- generic:", '  - text: "static child"'].join("\n");
    expect(redactSnapshotValues(input)).toBe(input);
  });

  test("multiline inline-escaped value is redacted on one line", () => {
    // The pinned renderer escapes newlines inline — the value stays on the
    // redacted line.
    const input = '- textbox "Notes" [ref=e1]: line1\\nline2 SECRET';
    const out = redactSnapshotValues(input);
    expect(out).not.toContain("SECRET");
    expect(out).toContain("[REDACTED]");
  });

  test("T10: combobox bare-colon parent keeps its option labels visible", () => {
    // The 0.7.14 finding: every <select>'s options were redacted, blinding
    // the agent. Option labels are static page content, not values.
    const input = [
      "- combobox [ref=f3e10]:",
      '  - option "Please select an option"',
      '  - option "Option 1"',
      '  - option "Option 2"',
      '- heading "After" [ref=e2]',
    ].join("\n");
    expect(redactSnapshotValues(input)).toBe(input);
  });

  test("T10: listbox bare-colon parent keeps its option labels visible", () => {
    const input = [
      '- listbox "Choices" [ref=e1]:',
      '  - option "Alpha" [selected]',
      '  - option "Beta"',
    ].join("\n");
    expect(redactSnapshotValues(input)).toBe(input);
  });

  test("T10: combobox inline selected value is still redacted", () => {
    // The selected value renders as an inline `: value` suffix and stays
    // redacted via the value-carrying role rule.
    const input = '- combobox "Country" [ref=e1]: secret-selected-value';
    const out = redactSnapshotValues(input);
    expect(out).toContain("[REDACTED]");
    expect(out).not.toContain("secret-selected-value");
  });

  test("T10: textbox bare-colon parent still redacts its subtree (multiline value)", () => {
    // Multiline textbox values DO live on child lines — those stay redacted.
    const input = [
      '- textbox "Notes" [ref=e1]:',
      '  - text: "secret line one"',
      '- heading "After" [ref=e2]',
    ].join("\n");
    const out = redactSnapshotValues(input);
    expect(out).not.toContain("secret line one");
    expect(out).toContain('- heading "After" [ref=e2]');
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
    const err = new NavigatorError("sanitized message", "snapshot_timeout");
    expect(err.message).toBe("sanitized message");
    expect(err.code).toBe("snapshot_timeout");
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
// Timeout/limit constants
// ---------------------------------------------------------------------------

describe("timeout and limit constants", () => {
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

  test("LOCAL_DEV_MAX_RESULT_BYTES is the no-Hub fallback (1 MiB), not a Hub-budget clamp", () => {
    expect(LOCAL_DEV_MAX_RESULT_BYTES).toBe(1024 * 1024);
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
// killAll cancellation
// ---------------------------------------------------------------------------

describe("killAll cancellation", () => {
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
      }),
    ).rejects.toThrow("egress ingress not configured");
    expect(sessionCount()).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// closeSession cancels an in-flight open (orphan prevention)
// ---------------------------------------------------------------------------

const hasOpenssl = Bun.which("openssl") !== null;

describe.skipIf(!hasOpenssl)("closeSession during an in-flight open", () => {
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
    useService(
      new SessionService({ egressIngress: ingress, artifactStore: null, profileStore: null }),
    );
    try {
      const input = {
        sessionId: "bs_inflight_cancel",
        exclaveId: "ex_1",
        token: "a".repeat(64),
        grantExpiresAt: Date.now() + 60_000,
        hubBootId: "123e4567-e89b-42d3-a456-426614174000",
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
      useService(defaultService);
      await ingress.stop();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("closeSession still answers unknown_session when nothing is in flight", async () => {
    await expect(closeSession("bs_never_opened")).rejects.toBeInstanceOf(UnknownSessionError);
  });
});

describe("browser child env scrub (buildBrowserEnv)", () => {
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
      // Every key must be from the shared allowlist (the ambient test env may
      // carry extra allowlist vars like LANG/TMPDIR — subset, not equality;
      // the exact-equality case below pins the list itself).
      for (const key of Object.keys(env)) {
        expect((BROWSER_ENV_ALLOWLIST as readonly string[]).includes(key)).toBe(true);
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

  test("the scrub is EXACTLY the shared allowlist (equality, not subset)", () => {
    // Controlled env: drop every ambient allowlist var, then set a known
    // subset plus a supervisor secret that must not survive.
    for (const key of BROWSER_ENV_ALLOWLIST) delete process.env[key];
    process.env.HOME = "/home/bun";
    process.env.TZ = "UTC";
    process.env.NAVIGATOR_CONTROL_TOKEN = "super-secret-token";
    try {
      const env = buildBrowserEnv();
      expect(Object.keys(env).sort()).toEqual(["HOME", "TZ"]);
      expect(env.HOME).toBe("/home/bun");
      expect(env.TZ).toBe("UTC");
    } finally {
      process.env = { ...ORIGINAL_ENV };
    }
  });
});

// ---------------------------------------------------------------------------
// typeTextBounded — T21 + regression R1: humanized typing must neither ride
// past the act backstop nor be cut by a per-chunk bound. Driver-side humanize
// adds per-keystroke delay outside Playwright's native timeout accounting
// (production: ~125 ms/char, so one 64-char chunk takes ~8 s). Typing is
// chunked under a soft deadline: reaching the deadline BETWEEN chunks fails
// with a structured non-tainting error; normal slow chunks are awaited to
// completion (there is no per-chunk taint); only a genuinely wedged chunk is
// caught by the outer act backstop, like any other wedged action.
// ---------------------------------------------------------------------------

describe("typeTextBounded (T21 typing budget, R1)", () => {
  const locatorOf = (fn: (text: string) => Promise<void>) => ({
    pressSequentially: (text: string) => fn(text),
  });

  test("short text types in one chunk", async () => {
    const calls: string[] = [];
    await typeTextBounded(
      locatorOf(async (t) => {
        calls.push(t);
      }),
      "hello",
      { chunkChars: 64, softDeadlineMs: 5_000 },
    );
    expect(calls).toEqual(["hello"]);
  });

  test("long text is split into bounded chunks", async () => {
    const calls: string[] = [];
    await typeTextBounded(
      locatorOf(async (t) => {
        calls.push(t);
      }),
      "a".repeat(150),
      { chunkChars: 64, softDeadlineMs: 60_000 },
    );
    expect(calls.map((c) => c.length)).toEqual([64, 64, 22]);
    expect(calls.join("")).toBe("a".repeat(150));
  });

  test("empty text is a no-op", async () => {
    const calls: string[] = [];
    await typeTextBounded(
      locatorOf(async (t) => {
        calls.push(t);
      }),
      "",
      { chunkChars: 64, softDeadlineMs: 5_000 },
    );
    expect(calls).toEqual([]);
  });

  test("reaching the soft deadline BETWEEN chunks throws structured act_timeout", async () => {
    // Each chunk takes ~25 ms; the 60 ms deadline passes between chunks, so
    // the error is the clean non-tainting path (nothing is in flight).
    const err = await typeTextBounded(
      locatorOf(async () => {
        await Bun.sleep(25);
      }),
      "a".repeat(1000),
      { chunkChars: 10, softDeadlineMs: 60 },
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NavigatorError);
    expect((err as NavigatorError).code).toBe("act_timeout");
    expect((err as Error).message).toContain("partially entered");
  });

  test("R1: a normal slow humanized chunk is awaited to completion, never cut by a per-chunk bound", async () => {
    // Production humanize needs ~8 s for one 64-char chunk; the old 8 s
    // per-chunk wedge bound misfired on exactly this and tainted the session
    // at ~8 s (even for 100 chars). Simulate at 1/10 scale: chunks take
    // 800 ms and IGNORE the native timeout option (humanized delays sit
    // outside Playwright's timeout accounting). Each chunk must complete;
    // the next between-chunks check throws the clean non-tainting error.
    const calls: string[] = [];
    const started = Date.now();
    const err = await typeTextBounded(
      {
        pressSequentially: async (text: string, _options?: { timeout?: number }) => {
          void _options; // native timeout ignored, like driver-side humanize
          calls.push(text);
          await Bun.sleep(800);
        },
      },
      "a".repeat(200),
      { chunkChars: 64, softDeadlineMs: 1_000 },
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NavigatorError);
    expect((err as NavigatorError).code).toBe("act_timeout");
    expect((err as Error).message).toContain("partially entered");
    // Both in-flight chunks completed before the deadline check stopped typing.
    expect(calls.length).toBe(2);
    expect(Date.now() - started).toBeGreaterThanOrEqual(1_500);
  }, 15_000);

  test("R1: a chunk slower than the remaining budget still completes before the deadline error", async () => {
    // The chunk starts with 100 ms remaining but needs 1.2 s; the native
    // timeout is ignored (humanize). It must finish, then the next
    // between-chunks check throws the non-tainting error.
    const calls: string[] = [];
    const err = await typeTextBounded(
      {
        pressSequentially: async (text: string, _options?: { timeout?: number }) => {
          void _options;
          calls.push(text);
          await Bun.sleep(1_200);
        },
      },
      "a".repeat(100),
      { chunkChars: 64, softDeadlineMs: 100 },
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NavigatorError);
    expect((err as NavigatorError).code).toBe("act_timeout");
    expect((err as Error).message).toContain("partially entered");
    expect(calls.length).toBe(1);
    expect(calls[0]?.length).toBe(64);
  }, 15_000);

  test("the production budget leaves room for one slow chunk under the act backstop", () => {
    expect(DEFAULT_TYPE_BUDGET.softDeadlineMs).toBe(TYPE_SOFT_DEADLINE_MS);
    expect(DEFAULT_TYPE_BUDGET.chunkChars).toBeGreaterThan(0);
    // Worst case for normal typing: soft deadline (25 s) + one production
    // humanized chunk (~8 s at ~125 ms/char) ≈ 33 s, still under the 35 s
    // outer act backstop (ACT_TIMEOUT_MS + backstop margin).
    expect(DEFAULT_TYPE_BUDGET.softDeadlineMs + 8_000).toBeLessThan(35_000);
  });
});

// ---------------------------------------------------------------------------
// Editable-content phase helpers (DRY #5): the parameterized phase wrappers
// keep the per-tier op names, error mapping and fail-closed classification.
// Fake Page/Frame doubles drive them without a browser.
// ---------------------------------------------------------------------------

type FakeFrame = {
  evaluate: (fn: unknown, request: { op: string }) => Promise<unknown>;
  evaluateHandle: (fn: unknown, request: { op: string }) => Promise<unknown>;
  url: () => string;
};

function fakePage(frames: Frame[]): Page {
  return { frames: () => frames } as unknown as Page;
}

/**
 * A fake driver JSHandle over a phase-1 result object (0.10.4 T19a): the
 * summary evaluate reads `r.stash !== undefined` off the canned result.
 */
function fakeResultHandle(withStash: boolean, onDispose?: () => void) {
  return {
    evaluate: async (fn: (r: { stash?: unknown }) => unknown) =>
      fn(withStash ? { stash: { entries: [] } } : {}),
    dispose: async () => {
      onDispose?.();
    },
  };
}

function fakeFrame(overrides: Partial<FakeFrame> = {}): FakeFrame {
  return {
    evaluate: async () => ({}),
    evaluateHandle: async () => fakeResultHandle(true),
    url: () => "https://example.com/",
    ...overrides,
  };
}

describe("editable-content phase helpers (DRY #5)", () => {
  test("phase 1 sends the tier's op and records the result handles", async () => {
    const requests: Array<{ op: string }> = [];
    const frame = fakeFrame({
      evaluateHandle: async (_fn, request) => {
        requests.push(request);
        return fakeResultHandle(true);
      },
    });
    const page = fakePage([frame as unknown as Frame]);
    const stashes = new Map<Frame, JSHandle>();
    await runEditableContentPhase1(page, "bs_t", "clear", stashes);
    expect(requests).toEqual([{ op: "clear" }]);
    expect(stashes.size).toBe(1);

    requests.length = 0;
    const stashesHide = new Map<Frame, JSHandle>();
    await runEditableContentPhase1(page, "bs_t", "hide", stashesHide);
    expect(requests).toEqual([{ op: "hide" }]);
    expect(stashesHide.size).toBe(1);
  });

  test("phase 1 propagates a NavigatorError unchanged (structured code kept)", async () => {
    const boom = new NavigatorError("boom", "snapshot_timeout");
    const frame = fakeFrame({
      evaluateHandle: async () => {
        throw boom;
      },
    });
    const page = fakePage([frame as unknown as Frame]);
    const err = await runEditableContentPhase1(page, "bs_t", "clear", new Map()).catch(
      (e: unknown) => e,
    );
    expect(err).toBe(boom);
  });

  test("phase 1 maps a persistent plain failure on a committed frame to frame_unverifiable", async () => {
    // Attached frame with a committed document whose evaluate keeps failing:
    // after the bounded retries the classification refuses the snapshot
    // fail-closed instead of capturing unverified content.
    const frame = fakeFrame({
      evaluateHandle: async () => {
        throw new Error("wedged evaluate");
      },
    });
    const page = fakePage([frame as unknown as Frame]);
    const err = await runEditableContentPhase1(page, "bs_t", "clear", new Map()).catch(
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(NavigatorError);
    expect((err as NavigatorError).code).toBe("snapshot_unredactable");
    expect((err as Error).message).toBe("snapshot withheld: cannot verify page content");
  });

  test("phase 3 refuses found content with the tier's message and op", async () => {
    const requests: Array<{ op: string }> = [];
    const frame = fakeFrame({
      evaluate: async (_fn, request) => {
        requests.push(request);
        return { found: true };
      },
    });
    const page = fakePage([frame as unknown as Frame]);

    const clearErr = await assertNoEditableContentPhase(page, "bs_t", "clear").catch(
      (e: unknown) => e,
    );
    expect((clearErr as NavigatorError).code).toBe("snapshot_unredactable");
    expect((clearErr as Error).message).toBe(
      "snapshot withheld: editable content appeared during capture",
    );

    const hideErr = await assertNoEditableContentPhase(page, "bs_t", "hide").catch(
      (e: unknown) => e,
    );
    expect((hideErr as Error).message).toBe(
      "snapshot withheld: editable content was visible during capture",
    );
    expect(requests.map((r) => r.op)).toEqual(["scan", "verifyHidden"]);
  });

  test("phase 3 resolves when no frame found content", async () => {
    const frame = fakeFrame({ evaluate: async () => ({ found: false }) });
    const page = fakePage([frame as unknown as Frame]);
    await expect(assertNoEditableContentPhase(page, "bs_t", "clear")).resolves.toBeUndefined();
  });

  test("phase 4 restores with the tier's op, skips detached frames, swallows failures, disposes handles", async () => {
    const requests: Array<{ op: string; result?: unknown }> = [];
    let disposed = 0;
    const attached = fakeFrame({
      evaluate: async (_fn, request) => {
        requests.push(request);
        return { restored: 1 };
      },
    });
    const detached = fakeFrame({
      evaluate: async () => {
        throw new Error("must never be called for a detached frame");
      },
    });
    const failing = fakeFrame({
      evaluate: async () => {
        throw new Error("best-effort restore failure");
      },
    });
    // Only `attached` and `failing` are in page.frames(); `detached` is not.
    const page = fakePage([attached as unknown as Frame, failing as unknown as Frame]);
    const stashes = new Map<Frame, JSHandle>([
      [
        attached as unknown as Frame,
        fakeResultHandle(true, () => {
          disposed += 1;
        }) as unknown as JSHandle,
      ],
      [
        detached as unknown as Frame,
        fakeResultHandle(true, () => {
          disposed += 1;
        }) as unknown as JSHandle,
      ],
      [
        failing as unknown as Frame,
        fakeResultHandle(true, () => {
          disposed += 1;
        }) as unknown as JSHandle,
      ],
    ]);

    await expect(
      restoreEditableContentPhase(page, "bs_t", "clear", stashes),
    ).resolves.toBeUndefined();
    expect(requests.map((r) => r.op)).toEqual(["restore"]);
    // The restore request carries the phase-1 result handle as `result`.
    expect(requests[0]?.result).toBeDefined();
    // All three handles were disposed (the detached frame's stash died
    // with the frame, but its driver handle is still released); the
    // detached frame itself never received an evaluate.
    expect(disposed).toBe(3);

    requests.length = 0;
    disposed = 0;
    await expect(
      restoreEditableContentPhase(page, "bs_t", "hide", stashes),
    ).resolves.toBeUndefined();
    expect(requests.map((r) => r.op)).toEqual(["restoreHidden"]);
  });
});

// ---------------------------------------------------------------------------
// SpeedUp Phase 2: idle-aware profile flush — remaining-grace math
// ---------------------------------------------------------------------------

describe("remainingFlushGraceMs (SpeedUp Phase 2 idle-aware profile flush)", () => {
  const GRACE = 6_000;

  test("an immediate close after the last mutation sleeps the full grace", () => {
    const now = 1_000_000;
    expect(remainingFlushGraceMs(now, now, GRACE)).toBe(GRACE);
    expect(remainingFlushGraceMs(now, now + 1, GRACE)).toBe(GRACE - 1);
  });

  test("idle time since the last mutation counts toward the grace", () => {
    const lastMutation = 1_000_000;
    expect(remainingFlushGraceMs(lastMutation, lastMutation + 2_000, GRACE)).toBe(4_000);
    expect(remainingFlushGraceMs(lastMutation, lastMutation + 5_999, GRACE)).toBe(1);
  });

  test("a session idle past the grace needs no sleep at all (never negative)", () => {
    const lastMutation = 1_000_000;
    expect(remainingFlushGraceMs(lastMutation, lastMutation + GRACE, GRACE)).toBe(0);
    expect(remainingFlushGraceMs(lastMutation, lastMutation + 60_000, GRACE)).toBe(0);
  });

  test("never exceeds the configured grace, even with a future-dated mutation", () => {
    const now = 1_000_000;
    expect(remainingFlushGraceMs(now + 10_000, now, GRACE)).toBe(GRACE);
  });

  test("a zero grace always means no sleep", () => {
    expect(remainingFlushGraceMs(0, 1_000_000, 0)).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// navigate browser-error branches (F23 adapter consumption)
//
// Fake-launcher fixtures against a real loopback egress ingress (the same
// openssl setup as the in-flight-open test above): page.goto rejects with a
// pinned engine string and the test asserts the adapter-classified outcome —
// the structured not_allowed mapping, the captured error-page successes, the
// sanitized unknown failure, and the NavigatorError rethrow. The engine
// strings are the pinned browser build's version quirks (see
// browser-error-adapter.ts); they appear only as rejection inputs here,
// never as surfaced messages.
// ---------------------------------------------------------------------------

describe.skipIf(!hasOpenssl)("navigate browser-error branches (F23 adapter)", () => {
  const SESSION = "bs_f23-1";
  const BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";

  let dir: string;
  let ingress: EgressIngress;

  interface FakeNavControls {
    url: string;
    title: string;
    /** When set, page.goto rejects with this error (after onGoto ran). */
    gotoError: Error | null;
    /** Hook run INSIDE page.goto before it resolves/rejects. */
    onGoto?: () => void;
    handlers: Record<string, Array<(arg: unknown) => void>>;
    /** The fake main frame; a navigation response event must carry it. */
    mainFrame?: unknown;
  }

  function makeControls(): FakeNavControls {
    return {
      url: "https://example.com/",
      title: "Fake",
      gotoError: null,
      handlers: {},
    };
  }

  function makeFakeNavBrowser(controls: FakeNavControls): Browser {
    const frame = {
      evaluate: async () => ({ kind: null }), // no challenge markers
      url: () => controls.url,
      locator: () => ({}),
    };
    controls.mainFrame = frame;
    const page = {
      frames: () => [frame],
      mainFrame: () => frame,
      locator: () => ({ ariaSnapshot: async () => '- heading "Fake"' }),
      evaluate: async () => true,
      url: () => controls.url,
      title: async () => controls.title,
      goto: async (url: string) => {
        controls.onGoto?.();
        if (controls.gotoError !== null) throw controls.gotoError;
        controls.url = url;
        return null;
      },
      viewportSize: () => ({ width: 1280, height: 720 }),
      setViewportSize: async () => {},
      on: (event: string, cb: (arg: unknown) => void) => {
        const handlers = controls.handlers[event] ?? [];
        handlers.push(cb);
        controls.handlers[event] = handlers;
      },
      off: (event: string, cb: (arg: unknown) => void) => {
        const handlers = controls.handlers[event] ?? [];
        controls.handlers[event] = handlers.filter((h) => h !== cb);
      },
      close: async () => {},
      isClosed: () => false,
    } as unknown as Page;
    const context = {
      newPage: async () => page,
      pages: () => [page],
      close: async () => {},
    } as unknown as BrowserContext;
    return {
      newContext: async () => context,
      close: async () => {},
    } as unknown as Browser;
  }

  /** Fire a Playwright-style main-frame navigation "response" event. */
  function fireNavigationResponse(
    controls: FakeNavControls,
    init: { status: number; url: string; headers?: Record<string, string> },
  ): void {
    const response = {
      url: () => init.url,
      status: () => init.status,
      headers: () => init.headers ?? {},
      request: () => ({ isNavigationRequest: () => true }),
      frame: () => controls.mainFrame,
    };
    for (const cb of controls.handlers.response ?? []) cb(response);
  }

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "muzzle-navigator-f23-"));
    const result = Bun.spawnSync({
      cmd: [
        "openssl",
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
      ],
      cwd: dir,
      stdout: "pipe",
      stderr: "pipe",
    });
    if (result.exitCode !== 0) {
      throw new Error(`openssl failed: ${result.stderr.toString()}`);
    }
    ingress = new EgressIngress({
      host: "127.0.0.1",
      port: 0,
      tlsKeyPath: join(dir, "ingress.key"),
      tlsCertPath: join(dir, "ingress.crt"),
    });
    await ingress.start();
    useService(
      new SessionService({ egressIngress: ingress, artifactStore: null, profileStore: null }),
    );
  });

  afterAll(async () => {
    configureBrowserLaunch({});
    useService(defaultService);
    await ingress.stop();
    rmSync(dir, { recursive: true, force: true });
  });

  async function openFakeSession(controls: FakeNavControls): Promise<void> {
    configureBrowserLaunch({ launcher: async () => makeFakeNavBrowser(controls) });
    await openSession({
      sessionId: SESSION,
      exclaveId: "ex_f23",
      token: "a".repeat(64),
      grantExpiresAt: Date.now() + 60_000,
      hubBootId: BOOT_ID,
    });
  }

  test("a proxy-forbidden rejection maps to the structured not_allowed NavigatorError", async () => {
    const controls = makeControls();
    await openFakeSession(controls);
    try {
      controls.gotoError = new Error(
        "NS_ERROR_PROXY_FORBIDDEN: CONNECT refused by the egress policy",
      );
      const err = await navigate(SESSION, "https://example.com/").catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("not_allowed");
      expect((err as Error).message).toBe("navigation blocked by egress policy");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a captured 5xx empty-body rejection (Firefox) resolves as a successful error-page navigation", async () => {
    const controls = makeControls();
    await openFakeSession(controls);
    try {
      controls.gotoError = new Error("goto: NS_ERROR_NET_EMPTY_RESPONSE");
      controls.onGoto = () =>
        fireNavigationResponse(controls, { status: 500, url: "https://example.com/err" });
      const result = await navigate(SESSION, "https://example.com/err");
      expect(result.httpStatus).toBe(500);
      expect(result.url).toBe("https://example.com/err");
      expect(result.download).toBeUndefined();
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a captured 4xx empty-body rejection (Chromium) resolves with the captured status", async () => {
    const controls = makeControls();
    await openFakeSession(controls);
    try {
      controls.gotoError = new Error("goto: net::ERR_HTTP_RESPONSE_CODE_FAILURE");
      controls.onGoto = () =>
        fireNavigationResponse(controls, { status: 403, url: "https://example.com/denied" });
      const result = await navigate(SESSION, "https://example.com/denied");
      expect(result.httpStatus).toBe(403);
      expect(result.url).toBe("https://example.com/denied");
      expect(result.download).toBeUndefined();
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a captured 404 attachment aborting goto resolves with httpStatus and no download (0.9.6)", async () => {
    const controls = makeControls();
    await openFakeSession(controls);
    try {
      controls.gotoError = new Error("goto: NS_BINDING_ABORTED");
      controls.onGoto = () =>
        fireNavigationResponse(controls, {
          status: 404,
          url: "https://example.com/missing.bin",
          headers: { "content-disposition": 'attachment; filename="missing.bin"' },
        });
      const result = await navigate(SESSION, "https://example.com/missing.bin");
      expect(result.httpStatus).toBe(404);
      expect(result.url).toBe("https://example.com/missing.bin");
      // No download event fired for the error attachment — no descriptor.
      expect(result.download).toBeUndefined();
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an unknown rejection throws the sanitized generic error (no raw engine string leaks)", async () => {
    const controls = makeControls();
    await openFakeSession(controls);
    try {
      // A raw engine error can echo page content — it must never surface.
      controls.gotoError = new Error("NS_ERROR_FAILURE: secret page content MARKER-9f27 leaked");
      const err = await navigate(SESSION, "https://example.com/").catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBeUndefined();
      expect((err as Error).message).toBe("navigation failed");
      expect((err as Error).message).not.toContain("MARKER-9f27");
      expect(String(err)).not.toContain("MARKER-9f27");
      expect(String(err)).not.toContain("NS_ERROR_FAILURE");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a NavigatorError after a captured 404 attachment is rethrown untouched", async () => {
    const controls = makeControls();
    await openFakeSession(controls);
    try {
      controls.gotoError = new NavigatorError("navigation timed out", "navigate_timeout");
      controls.onGoto = () =>
        fireNavigationResponse(controls, {
          status: 404,
          url: "https://example.com/missing.bin",
          headers: { "content-disposition": 'attachment; filename="missing.bin"' },
        });
      const err = await navigate(SESSION, "https://example.com/missing.bin").catch(
        (e: unknown) => e,
      );
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("navigate_timeout");
      expect((err as Error).message).toBe("navigation timed out");
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// urlScopeOf (0.9.21 diff baseline scope)
// ---------------------------------------------------------------------------

describe("urlScopeOf (0.9.21 diff baseline URL scope)", () => {
  test("keeps origin + pathname + search and strips the fragment", () => {
    expect(urlScopeOf("https://example.com/path?q=1#frag")).toBe("https://example.com/path?q=1");
    expect(urlScopeOf("https://example.com/path#frag")).toBe("https://example.com/path");
    expect(urlScopeOf("https://example.com/")).toBe("https://example.com/");
  });

  test("distinguishes origins, paths and queries (scope mismatches invalidate a baseline)", () => {
    const base = urlScopeOf("https://example.com/a?x=1");
    expect(urlScopeOf("https://other.com/a?x=1")).not.toBe(base);
    expect(urlScopeOf("https://example.com/b?x=1")).not.toBe(base);
    expect(urlScopeOf("https://example.com/a?x=2")).not.toBe(base);
    // A hash-only change keeps the same scope (same document).
    expect(urlScopeOf("https://example.com/a?x=1#section")).toBe(base);
  });

  test("unparseable URLs fall back to the fragment-stripped raw string", () => {
    expect(urlScopeOf("not a url#frag")).toBe("not a url");
    expect(urlScopeOf("about:blank")).toBe("about:blank");
  });
});
