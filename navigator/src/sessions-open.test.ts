/**
 * openSession integration tests with a fake browser launcher (the
 * configureBrowserLaunch launcher seam) against a real egress ingress and
 * real loopback CONNECT proxy:
 * - per-result size budget enforcement (snapshot_too_large /
 *   screenshot_too_large) so a valid response can never blow the Hub
 *   ops frame cap;
 * - fail-closed grant expiry during the launch (no orphan session/browser);
 * - grant TTLs beyond the setTimeout 2^31-1 ms limit schedule safely;
 * - revokeStaleHubSessions cancels in-flight opens of an older Hub boot id;
 * - the launch options passed to the Camoucat launcher (headless: "virtual"
 *   — the per-session Xvfb display —, humanize: true — myuri human-like
 *   input on every channel —, and disable_coop: true — the cross-origin
 *   iframe / Turnstile checkbox click workaround) and the sanitized
 *   launcher-failure path.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import vm from "node:vm";
import type { Browser, BrowserContext, Download, Page } from "playwright-core";
import { errors as playwrightErrors } from "playwright-core";
import { makeHostOpHandle, substituteFakeOpHandles } from "../test/fake-browser";
import { ArtifactStore } from "./artifact-store";
import type { SnapshotPrepRequest, SnapshotPrepResult } from "./editable-content";
import { EgressIngress } from "./egress-ingress";
import { ProfileStore } from "./profile-store";
import { SessionService } from "./session-service";
import {
  type CamoucatLaunchOptions,
  HUMANIZE_SETTINGS,
  NavigatorError,
  screenshotBase64Limit,
  setProfileFlushGraceMsForTest,
  setProfilePostUnloadSettleMsForTest,
  snapshotByteLimit,
  UnknownSessionError,
} from "./sessions";
import { compactSnapshot } from "./snapshot-compact";

// ---------------------------------------------------------------------------
// SessionService wiring (ticket 6f274): the stateful session operations are
// bound instance properties of a constructor-injected SessionService. The
// file-wide default service carries the live ingress + artifact store;
// tests that need a different store re-point the shared bindings via
// useService() (a fresh service owns a fresh set of registries).
// ---------------------------------------------------------------------------

let defaultService: SessionService;
let act: SessionService["act"];
let closeSession: SessionService["closeSession"];
let configureBrowserLaunch: SessionService["configureBrowserLaunch"];
let fillSecret: SessionService["fillSecret"];
let killAll: SessionService["killAll"];
let navigate: SessionService["navigate"];
let openSession: SessionService["openSession"];
let revokeStaleHubSessions: SessionService["revokeStaleHubSessions"];
let screenshot: SessionService["screenshot"];
let screenshotArtifact: SessionService["screenshotArtifact"];
let sessionCount: SessionService["sessionCount"];
let snapshot: SessionService["snapshot"];

function useService(next: SessionService): void {
  ({
    act,
    closeSession,
    configureBrowserLaunch,
    fillSecret,
    killAll,
    navigate,
    openSession,
    revokeStaleHubSessions,
    screenshot,
    screenshotArtifact,
    sessionCount,
    snapshot,
  } = next);
}

const hasOpenssl = Bun.which("openssl") !== null;

const TOKEN = "a".repeat(64);
const BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";

let dir: string;
let ingress: EgressIngress;
let artifactStore: ArtifactStore;
/** The artifact store's structured log lines (metadata only) for assertions. */
const storeLogs: Record<string, unknown>[] = [];

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for these tests");
  dir = mkdtempSync(join(tmpdir(), "muzzle-navigator-open-"));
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
  artifactStore = new ArtifactStore({ log: (fields) => storeLogs.push(fields) });
  ingress.setArtifacts(artifactStore);
  defaultService = new SessionService({
    egressIngress: ingress,
    artifactStore,
    profileStore: null,
  });
  useService(defaultService);
});

afterEach(async () => {
  await killAll().catch(() => {});
  configureBrowserLaunch({});
});

afterAll(async () => {
  artifactStore.wipeAll();
  await ingress.stop().catch(() => {});
  rmSync(dir, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// Fake browser surface (only what openSession/snapshot/screenshot touch)
// ---------------------------------------------------------------------------

interface FakeBrowserControls {
  browserClosed: boolean;
  contextClosed: boolean;
  snapshotText: string;
  screenshotBytes: number;
}

interface FakeBrowserOptions {
  /**
   * Replace the frame's evaluate (default: a clean-page answer dispatching on
   * the request op — see defaultFrameEvaluate). Receives the in-page
   * function and its argument, like Playwright's frame.evaluate.
   */
  frameEvaluate?: (fn: (arg: unknown) => unknown, arg: unknown) => Promise<unknown>;
  /** Replace the canned aria snapshot text with a dynamic capture. */
  ariaSnapshot?: () => Promise<string>;
  /**
   * Replace the frame's locator (default: an empty object). Used by the
   * capturability probe (frame.locator(":root").ariaSnapshot) when
   * a frame's evaluate persistently fails.
   */
  frameLocator?: (selector: string) => unknown;
  /** Observe the selector of every page.locator(...) call (the capture root). */
  onPageLocator?: (selector: string) => void;
  /**
   * 0.9.21 diff tests: a mutable page URL (simulates an SPA route change
   * without a navigate) and a goto stub for the navigate path.
   */
  pageUrl?: () => string;
}

/**
 * The default frame evaluate (0.9.21): dispatches on the request op.
 * - "prep" (the fused snapshot prep): a CLEAN page — no editable elements,
 *   nothing cleared/hidden, no stash, no challenge; the main frame reports
 *   the "body" capture root.
 * - "scan" / "verifyHidden": nothing found.
 * - "restore" / "restoreHidden": nothing to restore.
 * - anything else (reveal scans carry no op field, detectChallengeInPage is
 *   called with no argument, ...): the historical default answer `false`.
 */
function defaultFrameEvaluate(_fn: (arg: unknown) => unknown, arg: unknown): Promise<unknown> {
  const request = arg as { op?: string; isMainFrame?: boolean } | undefined;
  if (request !== undefined && typeof request === "object" && !("op" in request)) {
    // 0.10.4 T19a reveal scan: the request is an object WITHOUT an op field
    // (it carries no passwords — only the optional includePasswordInputs
    // flag). A clean page extracts no candidates.
    return Promise.resolve({ candidates: [], truncated: false });
  }
  const op = request?.op;
  if (op === "prep") {
    const result: SnapshotPrepResult = {
      cleared: 0,
      hidden: 0,
      editableElementsFound: 0,
      stashed: false,
      challengeKind: null,
      ...(request?.isMainFrame === true ? { rootSelector: "body" as const } : {}),
    };
    return Promise.resolve(result);
  }
  if (op === "scan" || op === "verifyHidden") return Promise.resolve({ found: false });
  if (op === "restore" || op === "restoreHidden") {
    return Promise.resolve({ restored: 0, skipped: 0 });
  }
  return Promise.resolve(false);
}

/**
 * The request shape every snapshot-path frame.evaluate receives (0.9.21):
 * the fused prep request or a classic editable-content op request.
 */
interface AnyFrameOpRequest {
  op: string;
  tier?: "clear" | "hide";
  isMainFrame?: boolean;
}

/**
 * A canned 0.9.21 prep result for a frame holding ONE non-empty editable
 * region: the clear tier empties it (cleared 1), the hide tier hides it
 * (hidden 1); both write a stash, so the phase-3 scan and the phase-4
 * restore still run.
 */
function preppedEditableResult(tier: "clear" | "hide", isMainFrame: boolean): SnapshotPrepResult {
  return {
    cleared: tier === "clear" ? 1 : 0,
    hidden: tier === "hide" ? 1 : 0,
    editableElementsFound: 1,
    stashed: true,
    challengeKind: null,
    ...(isMainFrame ? { rootSelector: "body" as const } : {}),
  };
}

function makeFakeBrowser(controls: FakeBrowserControls, options: FakeBrowserOptions = {}): Browser {
  const evaluateImpl = options.frameEvaluate ?? defaultFrameEvaluate;
  const frame = {
    // 0.10.4 T19a: a request can carry a driver JSHandle (the phase-1
    // result held for the phase-4 restore) — Playwright passes handle args
    // BY REFERENCE, so substitute the wrapped result before dispatch.
    evaluate: async (fn: (arg: unknown) => unknown, arg: unknown) =>
      evaluateImpl(fn, substituteFakeOpHandles(arg)),
    // The phase-1 ops run through evaluateHandle — the fake wraps the
    // result in a host op handle whose evaluate applies the summary fn.
    evaluateHandle: async (fn: (arg: unknown) => unknown, arg: unknown) =>
      makeHostOpHandle(await evaluateImpl(fn, substituteFakeOpHandles(arg))),
    url: () => "https://example.com/",
    locator: options.frameLocator ?? (() => ({})),
  };
  const page = {
    frames: () => [frame],
    // 0.9.21: the fused prep phase identity-compares frame === page.mainFrame()
    // to set isMainFrame — must return the SAME object identity frames() lists.
    mainFrame: () => frame,
    locator: (selector: string) => {
      options.onPageLocator?.(selector);
      return {
        ariaSnapshot: options.ariaSnapshot ?? (async () => controls.snapshotText),
      };
    },
    screenshot: async () => Buffer.alloc(controls.screenshotBytes, 0xab),
    viewportSize: () => ({ width: 1280, height: 720 }),
    setViewportSize: async () => {},
    url: () => (options.pageUrl !== undefined ? options.pageUrl() : "https://example.com/"),
    title: async () => "Fake",
    // 0.9.21 diff tests: a no-op goto so the navigate path can run.
    goto: async () => null,
  } as unknown as Page;
  const context = {
    newPage: async () => page,
    close: async () => {
      controls.contextClosed = true;
    },
  } as unknown as BrowserContext;
  return {
    newContext: async () => context,
    close: async () => {
      controls.browserClosed = true;
    },
  } as unknown as Browser;
}

function openInput(overrides: Record<string, unknown> = {}) {
  return {
    sessionId: "bs_open-test-1",
    exclaveId: "ex_open-test-1",
    token: TOKEN,
    grantExpiresAt: Date.now() + 60_000,
    hubBootId: BOOT_ID,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Per-result size budget (s8)
// ---------------------------------------------------------------------------

describe("per-result size budget", () => {
  test("limit helpers floor at 1 and clamp the screenshot to its absolute cap", () => {
    expect(snapshotByteLimit(100)).toBe(100);
    // No absolute snapshot clamp anymore: the Hub-derived budget (OpResult cap
    // minus headroom) is the ceiling; the wire codec is the backstop.
    expect(snapshotByteLimit(10 * 1024 * 1024)).toBe(10 * 1024 * 1024);
    expect(snapshotByteLimit(0)).toBe(1);
    expect(screenshotBase64Limit(100)).toBe(100);
    expect(screenshotBase64Limit(10 * 1024 * 1024)).toBe(96 * 1024);
  });

  test("a snapshot within the budget is returned", async () => {
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      snapshotText: '- heading "Fake"',
      screenshotBytes: 0,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(controls) });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      const { snapshot: out } = await snapshot("bs_open-test-1");
      expect(out).toContain("Fake");
    } finally {
      await closeSession("bs_open-test-1");
    }
  });

  test("a snapshot over the budget is refused with snapshot_too_large", async () => {
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      snapshotText: "x".repeat(5000),
      screenshotBytes: 0,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(controls) });
    await openSession(openInput({ maxResultBytes: 1000 }));
    try {
      await expect(snapshot("bs_open-test-1")).rejects.toMatchObject({
        code: "snapshot_too_large",
      });
      // The session survives the refusal (the op failed, the session did not).
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession("bs_open-test-1");
    }
  });

  test("T2: a CJK-heavy snapshot is measured in UTF-8 BYTES, not UTF-16 code units", async () => {
    // 0.7.14 finding: JSON.stringify(raw).length counts UTF-16 code units,
    // so a non-ASCII snapshot passed the navigator check while its UTF-8
    // encoding blew the 128 KiB wire cap and hard-closed the tunnel. CJK
    // chars are 1 code unit but 3 UTF-8 bytes — built from code points to
    // keep the repository Latin-script-only (AGENTS.md).
    const cjk = String.fromCodePoint(0x5b57);
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      // 50,000 chars -> 50,002 UTF-16 code units (fits 122,880) but
      // 150,002 UTF-8 bytes (exceeds it).
      snapshotText: cjk.repeat(50_000),
      screenshotBytes: 0,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(controls) });
    // The Hub per-result budget: OP_RESULT_MAX_BYTES (262144) minus envelope
    // headroom would be ~262 KiB; this test pins an explicit smaller budget.
    await openSession(openInput({ maxResultBytes: 122_880 }));
    try {
      await expect(snapshot("bs_open-test-1")).rejects.toMatchObject({
        code: "snapshot_too_large",
      });
      expect(sessionCount()).toBe(1); // refused, not tainted
    } finally {
      await closeSession("bs_open-test-1");
    }
  });

  test("T2: the same CJK snapshot is returned when the budget covers its UTF-8 bytes", async () => {
    const cjk = String.fromCodePoint(0x5b57);
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      snapshotText: cjk.repeat(50_000),
      screenshotBytes: 0,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(controls) });
    await openSession(openInput({ maxResultBytes: 200_000 }));
    try {
      const { snapshot: out } = await snapshot("bs_open-test-1");
      expect(out.length).toBe(50_000);
    } finally {
      await closeSession("bs_open-test-1");
    }
  });

  test("a screenshot over the budget is refused with screenshot_too_large", async () => {
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      snapshotText: "",
      screenshotBytes: 4000, // base64 ~5336 chars at every quality
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(controls) });
    await openSession(openInput({ maxResultBytes: 1000 }));
    try {
      await expect(screenshot("bs_open-test-1")).rejects.toMatchObject({
        code: "screenshot_too_large",
      });
    } finally {
      await closeSession("bs_open-test-1");
    }
  });

  test("a screenshot within the budget is returned", async () => {
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      snapshotText: "",
      screenshotBytes: 100,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(controls) });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      const out = await screenshot("bs_open-test-1");
      expect(out.mimeType).toBe("image/jpeg");
      expect(out.imageBase64.length).toBeGreaterThan(0);
    } finally {
      await closeSession("bs_open-test-1");
    }
  });
});

// ---------------------------------------------------------------------------
// Artifact-mode screenshot (Phase 0 binary streaming, ticket
// bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq)
// ---------------------------------------------------------------------------

describe("screenshotArtifact (Phase 0 binary streaming)", () => {
  test("stores the capture and returns a metadata-only descriptor", async () => {
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      snapshotText: "",
      screenshotBytes: 100,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(controls) });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      const { artifact } = await screenshotArtifact("bs_open-test-1");
      expect(artifact.artifactId).toMatch(/^[0-9a-f]{32}$/);
      expect(artifact.mimeType).toBe("image/jpeg");
      expect(artifact.byteLength).toBe(100);
      expect(artifact.sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(artifact.expiresAt).toBeGreaterThan(Date.now());
      // The descriptor carries no bytes/base64.
      expect(JSON.stringify(artifact)).not.toContain("q6s");
      // Stored, bound to (session, exclave, boot) — a wrong binding misses.
      const stored = artifactStore.get(
        "bs_open-test-1",
        artifact.artifactId,
        "ex_open-test-1",
        BOOT_ID,
      );
      expect(stored).not.toBeNull();
      expect(stored?.data.length).toBe(100);
      expect(
        artifactStore.get("bs_open-test-1", artifact.artifactId, "ex_other", BOOT_ID),
      ).toBeNull();
    } finally {
      await closeSession("bs_open-test-1");
    }
  });

  test("a capture over the 2 MiB artifact cap fails with artifact_too_large", async () => {
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      snapshotText: "",
      screenshotBytes: 3 * 1024 * 1024,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(controls) });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      await expect(screenshotArtifact("bs_open-test-1")).rejects.toMatchObject({
        code: "artifact_too_large",
      });
      expect(artifactStore.artifactCount("bs_open-test-1")).toBe(0);
    } finally {
      await closeSession("bs_open-test-1");
    }
  });

  test("closeSession wipes the session's artifacts", async () => {
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      snapshotText: "",
      screenshotBytes: 100,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(controls) });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    const { artifact } = await screenshotArtifact("bs_open-test-1");
    expect(artifactStore.artifactCount("bs_open-test-1")).toBe(1);
    await closeSession("bs_open-test-1");
    expect(artifactStore.artifactCount("bs_open-test-1")).toBe(0);
    expect(
      artifactStore.get("bs_open-test-1", artifact.artifactId, "ex_open-test-1", BOOT_ID),
    ).toBeNull();
  });

  test("a post-capture reveal blocks the screenshot before any store put (TOCTOU)", async () => {
    // Fake browser whose reveal scan passes pre-capture and fails
    // post-capture, plus a fill-capable page so a password gets injected.
    let scans = 0;
    const frame = {
      // 0.10.4 T19a wire format: pre-capture scan clean, post-capture scan
      // returns a candidate carrying the filled password.
      evaluate: async () =>
        scans++ > 0
          ? { candidates: ["leaked hunter2-e2e"], truncated: false }
          : { candidates: [], truncated: false },
      url: () => "https://example.com/",
      locator: () => ({}),
    };
    const page = {
      frames: () => [frame],
      locator: (sel: string) =>
        sel.startsWith("aria-ref=")
          ? {
              evaluate: async () => ({
                tag: "input",
                typeProp: "password",
                typeAttr: "password",
                ownTypeAccessor: false,
                ownTagAccessor: false,
                sameOriginWithTop: true,
              }),
              elementHandle: async () => ({
                evaluate: async () => ({
                  tag: "input",
                  typeProp: "password",
                  typeAttr: "password",
                  ownTypeAccessor: false,
                  ownTagAccessor: false,
                  sameOriginWithTop: true,
                }),
                fill: async () => {},
                dispose: async () => {},
              }),
              fill: async () => {},
            }
          : { ariaSnapshot: async () => "" },
      evaluate: async () => undefined,
      screenshot: async () => Buffer.alloc(100, 0xab),
      url: () => "https://example.com/",
      title: async () => "Fake",
    } as unknown as Page;
    const context = {
      newPage: async () => page,
      close: async () => {},
    } as unknown as BrowserContext;
    const browser = {
      newContext: async () => context,
      close: async () => {},
    } as unknown as Browser;
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      const fill = await fillSecret("bs_open-test-1", {
        password: "hunter2-e2e",
        ref: "e1",
        field: "password",
        expectedHost: "example.com",
      });
      expect(fill.filled).toEqual(["password"]);
      storeLogs.length = 0;
      await expect(screenshotArtifact("bs_open-test-1")).rejects.toMatchObject({
        code: "screenshot_blocked_sensitive",
      });
      // The blocked capture was never stored and never logged (metadata
      // only, and here not even metadata: the post-scan ran before put).
      expect(artifactStore.artifactCount("bs_open-test-1")).toBe(0);
      expect(
        storeLogs.some(
          (line) => line.event === "artifact.stored" && line.sessionId === "bs_open-test-1",
        ),
      ).toBe(false);
    } finally {
      await closeSession("bs_open-test-1");
    }
  });

  test("a post-capture reveal is not masked by a near-full quota (blocked, not quota_exceeded)", async () => {
    // Same post-capture reveal fake, but the session store is nearly full:
    // the reveal must still surface as screenshot_blocked_sensitive, and the
    // pre-existing artifact must remain untouched.
    let scans = 0;
    const frame = {
      // 0.10.4 T19a wire format: pre-capture scan clean, post-capture scan
      // returns a candidate carrying the filled password.
      evaluate: async () =>
        scans++ > 0
          ? { candidates: ["leaked hunter2-e2e"], truncated: false }
          : { candidates: [], truncated: false },
      url: () => "https://example.com/",
      locator: () => ({}),
    };
    const page = {
      frames: () => [frame],
      locator: (sel: string) =>
        sel.startsWith("aria-ref=")
          ? {
              evaluate: async () => ({
                tag: "input",
                typeProp: "password",
                typeAttr: "password",
                ownTypeAccessor: false,
                ownTagAccessor: false,
                sameOriginWithTop: true,
              }),
              elementHandle: async () => ({
                evaluate: async () => ({
                  tag: "input",
                  typeProp: "password",
                  typeAttr: "password",
                  ownTypeAccessor: false,
                  ownTagAccessor: false,
                  sameOriginWithTop: true,
                }),
                fill: async () => {},
                dispose: async () => {},
              }),
              fill: async () => {},
            }
          : { ariaSnapshot: async () => "" },
      evaluate: async () => undefined,
      screenshot: async () => Buffer.alloc(100, 0xab),
      url: () => "https://example.com/",
      title: async () => "Fake",
    } as unknown as Page;
    const context = {
      newPage: async () => page,
      close: async () => {},
    } as unknown as BrowserContext;
    const browser = {
      newContext: async () => context,
      close: async () => {},
    } as unknown as Browser;
    const tightStore = new ArtifactStore({ sessionQuotaBytes: 150 });
    // A fresh service owns a fresh session registry AND its own launch
    // config: re-point first, then configure the fake launcher on it. The
    // session below is opened and closed entirely inside this window.
    useService(
      new SessionService({ egressIngress: ingress, artifactStore: tightStore, profileStore: null }),
    );
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      // Pre-fill the session quota to 100 of 150 bytes so a 100-byte capture
      // would overflow it if the post-scan ordering were wrong.
      tightStore.put({
        sessionId: "bs_open-test-1",
        exclaveId: "ex_open-test-1",
        hubBootId: BOOT_ID,
        mimeType: "image/jpeg",
        data: Buffer.alloc(100, 0x01),
      });
      const fill = await fillSecret("bs_open-test-1", {
        password: "hunter2-e2e",
        ref: "e1",
        field: "password",
        expectedHost: "example.com",
      });
      expect(fill.filled).toEqual(["password"]);
      await expect(screenshotArtifact("bs_open-test-1")).rejects.toMatchObject({
        code: "screenshot_blocked_sensitive",
      });
      // The quota error must not mask the sensitive-content block, and the
      // pre-existing artifact survives (no store put happened at all).
      expect(tightStore.artifactCount("bs_open-test-1")).toBe(1);
    } finally {
      await closeSession("bs_open-test-1");
      useService(defaultService);
    }
  });

  test("a pre-capture reveal blocks the screenshot before capture and stores nothing", async () => {
    // The very first reveal scan already fails: capture must never run and
    // nothing may enter the artifact store or its log.
    let captures = 0;
    const frame = {
      // 0.10.4 T19a wire format: the extraction returns candidates; the
      // navigator process matches them (this canned frame "reveals" the
      // password in a candidate).
      evaluate: async () => ({ candidates: ["leaked hunter2-e2e"], truncated: false }),
      url: () => "https://example.com/",
      locator: () => ({}),
    };
    const page = {
      frames: () => [frame],
      locator: (sel: string) =>
        sel.startsWith("aria-ref=")
          ? {
              evaluate: async () => ({
                tag: "input",
                typeProp: "password",
                typeAttr: "password",
                ownTypeAccessor: false,
                ownTagAccessor: false,
                sameOriginWithTop: true,
              }),
              elementHandle: async () => ({
                evaluate: async () => ({
                  tag: "input",
                  typeProp: "password",
                  typeAttr: "password",
                  ownTypeAccessor: false,
                  ownTagAccessor: false,
                  sameOriginWithTop: true,
                }),
                fill: async () => {},
                dispose: async () => {},
              }),
              fill: async () => {},
            }
          : { ariaSnapshot: async () => "" },
      evaluate: async () => undefined,
      screenshot: async () => {
        captures += 1;
        return Buffer.alloc(100, 0xab);
      },
      url: () => "https://example.com/",
      title: async () => "Fake",
    } as unknown as Page;
    const context = {
      newPage: async () => page,
      close: async () => {},
    } as unknown as BrowserContext;
    const browser = {
      newContext: async () => context,
      close: async () => {},
    } as unknown as Browser;
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      const fill = await fillSecret("bs_open-test-1", {
        password: "hunter2-e2e",
        ref: "e1",
        field: "password",
        expectedHost: "example.com",
      });
      expect(fill.filled).toEqual(["password"]);
      storeLogs.length = 0;
      await expect(screenshotArtifact("bs_open-test-1")).rejects.toMatchObject({
        code: "screenshot_blocked_sensitive",
      });
      expect(captures).toBe(0);
      expect(artifactStore.artifactCount("bs_open-test-1")).toBe(0);
      expect(
        storeLogs.some(
          (line) => line.event === "artifact.stored" && line.sessionId === "bs_open-test-1",
        ),
      ).toBe(false);
    } finally {
      await closeSession("bs_open-test-1");
    }
  });

  test("screenshotArtifact throws UnknownSessionError for an unknown session", async () => {
    await expect(screenshotArtifact("bs_unknown")).rejects.toBeInstanceOf(UnknownSessionError);
  });
});

// ---------------------------------------------------------------------------
// Grant expiry during open and long-TTL scheduling
// ---------------------------------------------------------------------------

describe("grant expiry during open", () => {
  test("a grant that expires during the launch fails closed (no orphan session)", async () => {
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      snapshotText: "",
      screenshotBytes: 0,
    };
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => {
      release = r;
    });
    configureBrowserLaunch({
      launcher: async () => {
        await gate;
        return makeFakeBrowser(controls);
      },
    });
    const openPromise = openSession(openInput({ grantExpiresAt: Date.now() + 300 }));
    // Let the grant expire while the launch is held.
    await new Promise((r) => setTimeout(r, 450));
    release();
    try {
      await openPromise;
      throw new Error("expected the open to fail");
    } catch (err) {
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("grant_expired");
    }
    // Nothing registered; the late browser was closed.
    expect(sessionCount()).toBe(0);
    expect(controls.browserClosed).toBe(true);
  });

  test("an already-expired grant is refused before anything launches", async () => {
    let launched = false;
    configureBrowserLaunch({
      launcher: async () => {
        launched = true;
        return makeFakeBrowser({
          browserClosed: false,
          contextClosed: false,
          snapshotText: "",
          screenshotBytes: 0,
        });
      },
    });
    await expect(
      openSession(openInput({ grantExpiresAt: Date.now() - 1000 })),
    ).rejects.toMatchObject({ code: "grant_expired" });
    expect(launched).toBe(false);
    expect(sessionCount()).toBe(0);
  });

  test("a grant TTL beyond the setTimeout limit schedules and closes safely", async () => {
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      snapshotText: "",
      screenshotBytes: 0,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(controls) });
    // 2^31 + 60s — beyond the 2^31-1 ms setTimeout overflow limit.
    await openSession(openInput({ grantExpiresAt: Date.now() + 2 ** 31 + 60_000 }));
    expect(sessionCount()).toBe(1);
    await closeSession("bs_open-test-1");
    expect(sessionCount()).toBe(0);
    expect(controls.browserClosed).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Stale-boot in-flight open cancellation (s10)
// ---------------------------------------------------------------------------

describe("revokeStaleHubSessions", () => {
  test("cancels an in-flight open registered under an older Hub boot id", async () => {
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      snapshotText: "",
      screenshotBytes: 0,
    };
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => {
      release = r;
    });
    configureBrowserLaunch({
      launcher: async () => {
        await gate;
        return makeFakeBrowser(controls);
      },
    });
    const openPromise = openSession(
      openInput({ hubBootId: "00000000-0000-4000-8000-000000000001" }),
    );
    // The Hub restarted (new boot id) while the open is in flight.
    await new Promise((r) => setTimeout(r, 50));
    await revokeStaleHubSessions(BOOT_ID);
    release();
    try {
      await openPromise;
      throw new Error("expected the open to be cancelled");
    } catch (err) {
      expect(err).toBeInstanceOf(NavigatorError);
    }
    expect(sessionCount()).toBe(0);
    expect(controls.browserClosed).toBe(true);
  });

  test("spares an in-flight open of the current Hub boot id", async () => {
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      snapshotText: "",
      screenshotBytes: 0,
    };
    configureBrowserLaunch({ launcher: async () => makeFakeBrowser(controls) });
    const openPromise = openSession(openInput());
    await revokeStaleHubSessions(BOOT_ID);
    await openPromise;
    expect(sessionCount()).toBe(1);
    await closeSession("bs_open-test-1");
  });
});

// ---------------------------------------------------------------------------
// closeSession / killAll racing an in-flight LAUNCH (ticket 49edf
// characterization gates). sessions.test.ts pins the close that arrives
// BEFORE the launch (the pre-launch cancellation check); these pin the
// post-launch check (sessions.ts): a launcher that completes after the
// close/killAll must have its late browser closed and must leave no orphan
// session or egress registration behind.
// ---------------------------------------------------------------------------

/** Spies on the shared ingress' revokeSession for one test (restored via the returned closure). */
function spyOnIngressRevoke(): { calls: string[]; restore: () => void } {
  const calls: string[] = [];
  const original = ingress.revokeSession.bind(ingress);
  ingress.revokeSession = (sessionId: string, reason: string): boolean => {
    calls.push(sessionId);
    return original(sessionId, reason);
  };
  return {
    calls,
    restore: () => {
      ingress.revokeSession = original;
    },
  };
}

/** A launcher held on a gate, with a promise that fires once the launch is in flight. */
function gatedLauncher(controls: FakeBrowserControls): {
  launchStarted: Promise<void>;
  releaseLaunch: () => void;
} {
  let releaseLaunch: () => void = () => {};
  const launchGate = new Promise<void>((r) => {
    releaseLaunch = r;
  });
  let markLaunchStarted: () => void = () => {};
  const launchStarted = new Promise<void>((r) => {
    markLaunchStarted = r;
  });
  configureBrowserLaunch({
    launcher: async () => {
      markLaunchStarted();
      await launchGate;
      return makeFakeBrowser(controls);
    },
  });
  return { launchStarted, releaseLaunch };
}

/** Attaches a handler immediately so the expected rejection is never unhandled mid-race. */
function captureOutcome(promise: Promise<unknown>): Promise<{ rejected: boolean; err?: unknown }> {
  return promise.then(
    () => ({ rejected: false }),
    (err: unknown) => ({ rejected: true, err }),
  );
}

describe("closeSession and killAll during an in-flight launch", () => {
  test("a close that arrives while the launch is in flight closes the late browser and leaves no orphan session", async () => {
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      snapshotText: "",
      screenshotBytes: 0,
    };
    const { launchStarted, releaseLaunch } = gatedLauncher(controls);
    const revoke = spyOnIngressRevoke();
    try {
      const openPromise = openSession(openInput({ sessionId: "bs_open-race-close" }));
      const outcome = captureOutcome(openPromise);
      // Wait until the launcher is actually holding the launch — a close
      // before this point would hit the pre-launch check instead (pinned in
      // sessions.test.ts) and never produce a late browser.
      await launchStarted;
      // The Hub best-effort close lands mid-launch: the in-flight open is
      // CANCELLED in place (not unknown_session) and the close answers at once.
      await expect(closeSession("bs_open-race-close")).resolves.toEqual({
        recording: null,
        profileSaved: false,
      });
      // The launch now completes late, after the close.
      releaseLaunch();
      const result = await outcome;
      if (!result.rejected) throw new Error("expected the open to be cancelled");
      expect(result.err).toBeInstanceOf(NavigatorError);
      expect((result.err as NavigatorError).message).toBe("session cancelled during open");
      // The late browser was closed the moment the launch resolved...
      expect(controls.browserClosed).toBe(true);
      // ...and no orphan session or egress registration survives the race.
      expect(sessionCount()).toBe(0);
      expect(revoke.calls).toContain("bs_open-race-close");
      expect(ingress.readyCount("bs_open-race-close")).toBe(0);
    } finally {
      revoke.restore();
    }
  });

  test("killAll during an in-flight launch closes the late browser and keeps sessionCount at 0", async () => {
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      snapshotText: "",
      screenshotBytes: 0,
    };
    const { launchStarted, releaseLaunch } = gatedLauncher(controls);
    const revoke = spyOnIngressRevoke();
    try {
      const openPromise = openSession(openInput({ sessionId: "bs_open-race-killall" }));
      const outcome = captureOutcome(openPromise);
      await launchStarted;
      // Navigator teardown lands mid-launch. killAll marks the open
      // cancelled and then WAITS for in-flight opens to settle, so it can
      // only resolve once the gate is released.
      const killPromise = killAll();
      releaseLaunch();
      await killPromise;
      const result = await outcome;
      if (!result.rejected) throw new Error("expected the open to be cancelled");
      expect(result.err).toBeInstanceOf(NavigatorError);
      expect((result.err as NavigatorError).message).toBe("session cancelled during open");
      // The late browser was closed during the cancelled open's teardown...
      expect(controls.browserClosed).toBe(true);
      // ...and killAll leaves no orphan session or egress registration.
      expect(sessionCount()).toBe(0);
      expect(revoke.calls).toContain("bs_open-race-killall");
      expect(ingress.readyCount("bs_open-race-killall")).toBe(0);
    } finally {
      revoke.restore();
    }
  });
});

// ---------------------------------------------------------------------------
// closeSession(saveProfile) racing killAll / a duplicate close (ticket 49edf
// characterization gate): the profile commit must happen AT MOST ONCE and
// the staging dir must be released, in every interleaving.
// ---------------------------------------------------------------------------

describe("closeSession(saveProfile) racing killAll and a duplicate close", () => {
  const SESSION = "bs_open-race-profile";
  const PROFILE_ID = "bp_open-race-profile";
  let profilesDir: string;
  let store: ProfileStore;

  beforeEach(() => {
    profilesDir = mkdtempSync(join(tmpdir(), "muzzle-navigator-open-profiles-"));
    store = new ProfileStore({
      rootDir: profilesDir,
      browserVersion: "test-browser-1",
      // Hermetic fingerprint draw (never load the real camoucore fpgen).
      generateFingerprint: () => ({ navigator: { userAgent: "Fake/1.0" } }),
    });
    useService(new SessionService({ egressIngress: ingress, artifactStore, profileStore: store }));
    // The production flush grace (6 s) would stall the save-path close past
    // the test timeout; the race under test is the commit, not the grace.
    setProfileFlushGraceMsForTest(0);
    // Same for the 0.9.22 post-unload settle (6 s production).
    setProfilePostUnloadSettleMsForTest(0);
  });

  afterEach(async () => {
    // Clean up any session still open on the profile-scoped service BEFORE
    // re-pointing the shared bindings back to the default service.
    await killAll().catch(() => {});
    useService(defaultService);
    setProfileFlushGraceMsForTest(null);
    setProfilePostUnloadSettleMsForTest(null);
    rmSync(profilesDir, { recursive: true, force: true });
  });

  /** Counting wrapper around the real store commit (commit is async since 0.10.9 T31). */
  function countCommits(): { calls: number } {
    const counter = { calls: 0 };
    const realCommit = store.commit.bind(store);
    store.commit = async (profileId, sessionId, meta): Promise<void> => {
      counter.calls += 1;
      await realCommit(profileId, sessionId, meta);
    };
    return counter;
  }

  /**
   * The fake PERSISTENT context camoucore really returns for
   * persistent_context launches (the BrowserContext DIRECTLY, no
   * newContext), with a close() that can be held on a gate — parking the
   * close exactly between the session-registry removal and the profile
   * commit, which is the race window under test.
   */
  function makeGatedPersistentContext(handlers: {
    onCloseStart?: () => void;
    closeGate?: Promise<void>;
    controls: { contextClosed: boolean };
  }): BrowserContext {
    const page = {
      frames: () => [
        {
          evaluate: async () => false,
          url: () => "https://example.com/",
          locator: () => ({}),
        },
      ],
      locator: () => ({ ariaSnapshot: async () => '- heading "Fake"' }),
      screenshot: async () => Buffer.alloc(0),
      viewportSize: () => ({ width: 1280, height: 720 }),
      setViewportSize: async () => {},
      url: () => "https://example.com/",
      title: async () => "Fake",
    } as unknown as Page;
    return {
      pages: () => [page],
      newPage: async () => page,
      close: async () => {
        handlers.onCloseStart?.();
        if (handlers.closeGate !== undefined) await handlers.closeGate;
        handlers.controls.contextClosed = true;
      },
    } as unknown as BrowserContext;
  }

  /** A persistent launcher that writes fake profile data into the user_data_dir, like a real browser would. */
  function configurePersistentLauncher(context: BrowserContext): void {
    configureBrowserLaunch({
      launcher: async (options) => {
        if (options.user_data_dir !== undefined) {
          writeFileSync(join(options.user_data_dir, "prefs.js"), "// fake profile data");
        }
        return context;
      },
    });
  }

  test("a save-profile close held mid-teardown commits exactly once when killAll and a duplicate close race it", async () => {
    const controls = { contextClosed: false };
    let releaseContextClose: () => void = () => {};
    const contextCloseGate = new Promise<void>((r) => {
      releaseContextClose = r;
    });
    let markContextClosing: () => void = () => {};
    const contextClosing = new Promise<void>((r) => {
      markContextClosing = r;
    });
    const context = makeGatedPersistentContext({
      onCloseStart: markContextClosing,
      closeGate: contextCloseGate,
      controls,
    });
    configurePersistentLauncher(context);
    const commits = countCommits();
    const revoke = spyOnIngressRevoke();
    try {
      const opened = await openSession(openInput({ sessionId: SESSION, profileId: PROFILE_ID }));
      expect(opened.profileStatus).toBe("created");
      expect(sessionCount()).toBe(1);

      // The save-profile close removes the session from the registry FIRST,
      // then parks on the gated context close (right before the commit).
      const closePromise = closeSession(SESSION, { saveProfile: true });
      await contextClosing;

      // The racers: navigator teardown (killAll) and a duplicate Hub close.
      // The session is already out of the registry, so neither can start a
      // second teardown — the duplicate close answers unknown_session and
      // killAll finds nothing left to close.
      const killPromise = killAll();
      await expect(closeSession(SESSION, { saveProfile: true })).rejects.toBeInstanceOf(
        UnknownSessionError,
      );
      await killPromise;

      // The parked close resumes and lands its single commit.
      releaseContextClose();
      const closed = await closePromise;
      expect(closed.profileSaved).toBe(true);
      expect(commits.calls).toBe(1);
      // Exactly one teardown ran: one ingress revoke for the session.
      expect(revoke.calls.filter((id) => id === SESSION).length).toBe(1);
      // The staging dir was released into the saved profile (data + meta)...
      expect(existsSync(join(profilesDir, ".staging", SESSION))).toBe(false);
      expect(existsSync(join(profilesDir, PROFILE_ID, "profile", "prefs.js"))).toBe(true);
      expect(existsSync(join(profilesDir, PROFILE_ID, "meta.json"))).toBe(true);
      // ...and no session or egress registration leaked.
      expect(sessionCount()).toBe(0);
      expect(ingress.readyCount(SESSION)).toBe(0);
    } finally {
      revoke.restore();
    }
  });

  test("killAll winning the race discards the staging dir and the late save-profile close answers unknown_session (clean abort, zero commits)", async () => {
    const controls = { contextClosed: false };
    const context = makeGatedPersistentContext({ controls });
    configurePersistentLauncher(context);
    const commits = countCommits();

    await openSession(openInput({ sessionId: SESSION, profileId: PROFILE_ID }));
    expect(sessionCount()).toBe(1);

    // Navigator teardown wins the registry removal and runs the whole
    // immediate-revoke teardown (no save on any forced path).
    await killAll();
    expect(sessionCount()).toBe(0);
    expect(controls.contextClosed).toBe(true);

    // The Hub's late save-profile close is a clean abort, not a second
    // teardown: unknown_session, no commit, staging dir discarded.
    await expect(closeSession(SESSION, { saveProfile: true })).rejects.toBeInstanceOf(
      UnknownSessionError,
    );
    expect(commits.calls).toBe(0);
    expect(existsSync(join(profilesDir, ".staging", SESSION))).toBe(false);
    expect(existsSync(join(profilesDir, PROFILE_ID))).toBe(false);
    expect(ingress.readyCount(SESSION)).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Launch options passed to the Camoucat launcher (virtual-display spike)
// ---------------------------------------------------------------------------

describe("browser launch options", () => {
  test('openSession launches with headless: "virtual" (per-session Xvfb), tuned myuri humanize settings and disable_coop: true (Turnstile OOPIF click workaround)', async () => {
    const controls: FakeBrowserControls = {
      browserClosed: false,
      contextClosed: false,
      snapshotText: "",
      screenshotBytes: 0,
    };
    let captured: CamoucatLaunchOptions | null = null;
    // Read through a getter: the assignment happens inside the launcher
    // closure, which the control-flow analysis cannot track.
    const capturedOptions = (): CamoucatLaunchOptions | null => captured;
    configureBrowserLaunch({
      launcher: async (options) => {
        captured = options;
        return makeFakeBrowser(controls);
      },
    });
    await openSession(openInput());
    try {
      const options = capturedOptions();
      if (options === null) throw new Error("launcher was not called");
      // The virtual-display launch: the launcher starts a per-session Xvfb
      // in the supervisor process and runs the browser headed on it.
      expect(options.headless).toBe("virtual");
      // humanize — myuri human-like input on every channel (mouse
      // paths/clicks, typing, scroll), driver-side, with the tuned SpeedUp
      // Phase 1 settings (HUMANIZE_SETTINGS): still real Bezier paths and
      // human cadence (the stealth contract — this is what lets the agent
      // click challenge checkboxes like Cloudflare Turnstile itself), but
      // faster and without intentional typos.
      expect(options.humanize).toEqual(HUMANIZE_SETTINGS);
      // The tuned settings keep humanized input present on every channel
      // while cutting the default cadence roughly in half or better.
      const settings = (options.humanize as { settings: Record<string, unknown> }).settings;
      expect(settings.mouse).toEqual({ speedFactor: 2.2 });
      expect(settings.scroll).toEqual({ speedFactor: 2.0 });
      expect(settings.typing).toEqual({
        wpm: 180,
        mistakeMultiplier: 0,
        pauses: { rate: 0.2, length: 0.3 },
      });
      // disable_coop: true — Camoucat sets
      // browser.tabs.remote.useCrossOriginOpenerPolicy=false so synthetic
      // mouse clicks land in cross-origin/OOPIF iframes (the Turnstile
      // checkbox on rutracker.org); ticket
      // bafyreihrlhmorda3xygnzgdpsgmtzyuv2xewobvrp62z6mhjoheqfjkt74,
      // Camoucat issue #150. Accepted trade-off: detectable by
      // sophisticated WAFs (camoucore warning, suppressed by
      // i_know_what_im_doing below).
      expect(options.disable_coop).toBe(true);
      // The rest of the launch contract is unchanged: per-session loopback
      // proxy with random credentials, no geoip, WebRTC blocked, the
      // warning-suppression flag set.
      expect(options.geoip).toBe(false);
      expect(options.block_webrtc).toBe(true);
      expect(options.i_know_what_im_doing).toBe(true);
      expect(options.proxy?.server).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
      expect(options.proxy?.username).toBeTruthy();
      expect(options.proxy?.password).toBeTruthy();
      // The child env stays the scrubbed allowlist. DISPLAY is deliberately
      // NOT in it: the launcher itself sets DISPLAY/GDK_BACKEND from the
      // virtual display it started (camoucore buildLaunchOptions), after
      // copying this env.
      for (const key of Object.keys(options.env ?? {})) {
        expect(["HOME", "PATH", "TMPDIR", "LANG", "LC_ALL", "TZ"]).toContain(key);
      }
      expect(options.env?.DISPLAY).toBeUndefined();
    } finally {
      await closeSession("bs_open-test-1");
    }
    expect(controls.browserClosed).toBe(true);
  });

  test("a launcher failure is sanitized and tears down the egress state", async () => {
    configureBrowserLaunch({
      launcher: async () => {
        throw new Error("raw internal detail must not leak");
      },
    });
    let caught: unknown;
    try {
      await openSession(openInput());
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(NavigatorError);
    expect((caught as NavigatorError).message).toBe("browser launch failed");
    expect((caught as NavigatorError).message).not.toContain("raw internal detail");
    // No orphan session, and the ingress registration was revoked with the
    // failed open (fail-closed: a failed open never leaks egress state).
    expect(sessionCount()).toBe(0);
    expect(ingress.readyCount("bs_open-test-1")).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Snapshot editable-content phases (clear → capture → scan → restore)
//
// The in-page op itself is tested in editable-content.test.ts; these tests
// pin the snapshot() orchestration around it: phase order, fail-closed
// mapping, and restore-in-finally.
// ---------------------------------------------------------------------------

describe("snapshot editable-content handling", () => {
  const SESSION = "bs_open-test-1";

  function controls(overrides: Partial<FakeBrowserControls> = {}): FakeBrowserControls {
    return {
      browserClosed: false,
      contextClosed: false,
      snapshotText: '- heading "Fake"',
      screenshotBytes: 0,
      ...overrides,
    };
  }

  test("snapshot runs prep → capture → scan → restore around the capture", async () => {
    const ops: string[] = [];
    let capturedAfterClear = false;
    let capturedBeforeRestore = false;
    configureBrowserLaunch({
      launcher: async () =>
        makeFakeBrowser(controls(), {
          frameEvaluate: async (_fn, arg) => {
            const request = arg as AnyFrameOpRequest;
            ops.push(request.op);
            if (request.op === "prep") {
              // 0.9.21 fused prep: one non-empty editable region, cleared by
              // the prep itself (main frame reports the "body" capture root).
              return preppedEditableResult(request.tier ?? "clear", request.isMainFrame === true);
            }
            if (request.op === "scan") return { found: false };
            return { restored: 1, skipped: 0 };
          },
          ariaSnapshot: async () => {
            capturedAfterClear = ops.includes("prep");
            capturedBeforeRestore = !ops.includes("restore");
            return '- textbox "Password" [ref=e2]: s3cret';
          },
        }),
    });
    await openSession(openInput());
    try {
      const { snapshot: out } = await snapshot(SESSION);
      expect(ops).toEqual(["prep", "scan", "restore"]);
      expect(capturedAfterClear).toBe(true);
      expect(capturedBeforeRestore).toBe(true);
      // The string redactor still applies on top of the phase flow.
      expect(out).not.toContain("s3cret");
      expect(out).toContain("[REDACTED]");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a prep failure on an attached committed frame refuses the snapshot (fail-closed)", async () => {
    const ops: string[] = [];
    let probeCalls = 0;
    configureBrowserLaunch({
      launcher: async () =>
        makeFakeBrowser(controls(), {
          frameEvaluate: async (_fn, arg) => {
            const request = arg as AnyFrameOpRequest;
            ops.push(request.op);
            // Evaluation error on the fused prep op.
            throw new Error("frame detached");
          },
          // The capturability probe must NOT run: the frame's URL is
          // committed, so the classification refuses at the short-circuit.
          frameLocator: () => ({
            ariaSnapshot: async () => {
              probeCalls += 1;
              return "- generic [ref=e1]";
            },
          }),
        }),
    });
    await openSession(openInput());
    try {
      await expect(snapshot(SESSION)).rejects.toMatchObject({
        code: "snapshot_unredactable",
      });
      // Bounded retries on the transient-failure path (4 attempts per cycle,
      // 3 cycles — round-2 churn tolerance), then the refusal. The prep
      // never succeeded, so no stash exists and the restore phase does not
      // attempt the frame.
      expect(ops).toEqual(Array(12).fill("prep"));
      expect(probeCalls).toBe(0);
      // The session survives the refusal (the op failed, the session did not).
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("editable content re-appearing during every capture refuses after the hidden fallback also fails (fail-closed)", async () => {
    // Round-2 reactive-editor shape (CKEditor): the clear tier's post-capture
    // scan keeps finding re-dirtied content, so the driver retries the cycle
    // and then runs the hidden fallback tier — which also refuses when the
    // page keeps the regions visible (verifyHidden found).
    const ops: string[] = [];
    configureBrowserLaunch({
      launcher: async () =>
        makeFakeBrowser(controls(), {
          frameEvaluate: async (_fn, arg) => {
            const request = arg as AnyFrameOpRequest;
            ops.push(request.op);
            if (request.op === "prep") {
              return preppedEditableResult(request.tier ?? "clear", request.isMainFrame === true);
            }
            if (request.op === "scan") return { found: true }; // reappeared mid-capture
            if (request.op === "verifyHidden") return { found: true }; // still visible
            return { restored: 1, skipped: 0 };
          },
        }),
    });
    await openSession(openInput());
    try {
      await expect(snapshot(SESSION)).rejects.toMatchObject({
        code: "snapshot_unredactable",
      });
      // 3 clear-tier cycles, then one hidden-fallback cycle — each fully
      // restored in its finally.
      expect(ops).toEqual([
        "prep",
        "scan",
        "restore",
        "prep",
        "scan",
        "restore",
        "prep",
        "scan",
        "restore",
        "prep",
        "verifyHidden",
        "restoreHidden",
      ]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("reactive-editor fallback: the hidden tier succeeds when the regions stay hidden (round-2 CKEditor fix)", async () => {
    // The clear tier keeps refusing (scan finds re-dirtied content), but the
    // hidden tier verifies the regions stayed display:none through the
    // capture — the snapshot is returned without the editable elements
    // instead of locking the agent out permanently.
    const ops: string[] = [];
    configureBrowserLaunch({
      launcher: async () =>
        makeFakeBrowser(controls(), {
          frameEvaluate: async (_fn, arg) => {
            const request = arg as AnyFrameOpRequest;
            ops.push(request.op);
            if (request.op === "prep") {
              return preppedEditableResult(request.tier ?? "clear", request.isMainFrame === true);
            }
            if (request.op === "scan") return { found: true }; // re-dirtied every cycle
            if (request.op === "verifyHidden") return { found: false }; // stayed hidden
            return { restored: 1, skipped: 0 };
          },
        }),
    });
    await openSession(openInput());
    try {
      const { snapshot: out } = await snapshot(SESSION);
      expect(out).toContain("Fake");
      expect(ops).toEqual([
        "prep",
        "scan",
        "restore",
        "prep",
        "scan",
        "restore",
        "prep",
        "scan",
        "restore",
        "prep",
        "verifyHidden",
        "restoreHidden",
      ]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a restore failure is logged and does not fail the snapshot", async () => {
    configureBrowserLaunch({
      launcher: async () =>
        makeFakeBrowser(controls(), {
          frameEvaluate: async (_fn, arg) => {
            const request = arg as AnyFrameOpRequest;
            if (request.op === "prep") {
              // One non-empty editable region, cleared+stashed by the prep so
              // the phase-4 restore runs (and fails) below.
              return preppedEditableResult(request.tier ?? "clear", request.isMainFrame === true);
            }
            if (request.op === "restore") throw new Error("wedged frame");
            return { found: false };
          },
        }),
    });
    await openSession(openInput());
    try {
      const { snapshot: out } = await snapshot(SESSION);
      expect(out).toContain("Fake");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("end-to-end: the real in-page op keeps editable text out of the snapshot and restores it", async () => {
    // Minimal fake DOM — exactly what editableContentOp touches.
    class N {
      readonly nodeType: number = 0;
      childNodes: N[] = [];
      parent: N | null = null;
      get isConnected(): boolean {
        let node: N | null = this;
        while (node !== null) {
          if ((node as unknown as { __doc?: boolean }).__doc === true) return true;
          node = node.parent;
        }
        return false;
      }
      append(...nodes: N[]): void {
        for (const node of nodes) {
          node.parent = this;
          this.childNodes.push(node);
        }
      }
      replaceChildren(...nodes: N[]): void {
        for (const child of this.childNodes) child.parent = null;
        this.childNodes = [];
        this.append(...nodes);
      }
      get textContent(): string {
        return this.childNodes.map((child) => child.textContent).join("");
      }
    }
    class T extends N {
      override readonly nodeType = 3;
      constructor(private readonly text: string) {
        super();
      }
      override get textContent(): string {
        return this.text;
      }
    }
    class E extends N {
      override readonly nodeType = 1;
      isContentEditable = false;
      shadowRoot: N | null = null;
    }
    class D extends N {
      override readonly nodeType = 9;
      readonly __doc = true;
    }

    const doc = new D();
    const editable = new E();
    editable.isContentEditable = true;
    editable.append(new T("typed secret"));
    doc.append(editable);

    const g = globalThis as unknown as Record<string, unknown>;
    const previous = g.document;
    g.document = doc;
    try {
      configureBrowserLaunch({
        launcher: async () =>
          makeFakeBrowser(controls(), {
            // Run the REAL in-page function against the fake document, like
            // Playwright would inside the browser.
            frameEvaluate: async (fn, arg) => (fn as (a: unknown) => unknown)(arg),
            ariaSnapshot: async () =>
              // The capture renders the editable's CURRENT text — while the
              // region is cleared it must be empty.
              `- generic [ref=e1]:\n  - generic "Notes" [ref=e2]${
                editable.textContent === "" ? "" : `: ${editable.textContent}`
              }`,
          }),
      });
      await openSession(openInput());
      try {
        const { snapshot: out } = await snapshot(SESSION);
        expect(out).not.toContain("typed secret");
        expect(out).toContain('- generic "Notes" [ref=e2]');
        // The region was restored afterwards.
        expect(editable.textContent).toBe("typed secret");
      } finally {
        await closeSession(SESSION);
      }
    } finally {
      if (previous === undefined) delete g.document;
      else g.document = previous;
    }
  });
});

// ---------------------------------------------------------------------------
// Snapshot editable-content frame classification (Turnstile regression,
// ticket bafyreiftxtlm7en3psbbpumibienw2qmerytrhcya4izaid7pm4s3pid64)
//
// Multi-frame fake browser: each frame models one classification input —
// its URL ("" = never committed a document, like the wedged Cloudflare
// Turnstile widget iframe on the rutracker.org interstitial), its evaluate
// behavior, its capturability probe behavior, and its attachment.
// ---------------------------------------------------------------------------

describe("snapshot editable-content frame classification", () => {
  const SESSION = "bs_open-test-1";

  interface FakeFrameSpec {
    /** frame.url() — "" models a frame that never committed a document. */
    url: string | (() => string);
    /** Op behavior, like Playwright's frame.evaluate(fn, arg). */
    evaluate: (fn: (arg: unknown) => unknown, arg: unknown) => Promise<unknown>;
    /** Capturability probe behavior (default "ok" = probe succeeds). */
    probe?: "ok" | "fail";
    /** Hook fired when the capturability probe runs (call counting / url mutation). */
    onProbe?: () => void;
    /** Attachment check (default: always attached). */
    attached?: () => boolean;
  }

  function makeFrameBrowser(
    frames: FakeFrameSpec[],
    capture: string | (() => Promise<string>),
  ): Browser {
    const built = frames.map((spec) => ({
      spec,
      frame: {
        // 0.10.4 T19a: handle-carrying requests pass the wrapped result by
        // reference; phase-1 ops run through evaluateHandle.
        evaluate: async (fn: (arg: unknown) => unknown, arg: unknown) =>
          spec.evaluate(fn, substituteFakeOpHandles(arg)),
        evaluateHandle: async (fn: (arg: unknown) => unknown, arg: unknown) =>
          makeHostOpHandle(await spec.evaluate(fn, substituteFakeOpHandles(arg))),
        url: () => (typeof spec.url === "function" ? spec.url() : spec.url),
        locator: (selector: string) => ({
          ariaSnapshot: async () => {
            if (selector !== ":root") throw new Error("unexpected probe selector");
            spec.onProbe?.();
            if (spec.probe === "fail") throw new Error("probe: frame not capturable");
            return "- generic [ref=e1]";
          },
        }),
      },
    }));
    const page = {
      frames: () =>
        built
          .filter(({ spec }) => (spec.attached ? spec.attached() : true))
          .map(({ frame }) => frame),
      // 0.9.21: the fused prep phase identity-compares frame === page.mainFrame()
      // to set isMainFrame — must return the SAME object identity frames()
      // lists (frames[0] is the main frame in every spec here).
      mainFrame: () => built[0]?.frame,
      locator: () => ({
        ariaSnapshot: typeof capture === "string" ? async () => capture : capture,
      }),
      url: () => "https://example.com/",
      title: async () => "Fake",
    } as unknown as Page;
    const context = {
      newPage: async () => page,
      close: async () => {},
    } as unknown as BrowserContext;
    return {
      newContext: async () => context,
      close: async () => {},
    } as unknown as Browser;
  }

  /** A healthy frame whose op answers canned results and records the ops. */
  function healthyFrame(ops: string[], url = "https://example.com/"): FakeFrameSpec {
    return {
      url,
      evaluate: async (_fn, arg) => {
        const request = arg as AnyFrameOpRequest;
        ops.push(request.op);
        if (request.op === "prep") {
          // One non-empty editable region, cleared+stashed by the fused prep.
          return preppedEditableResult(request.tier ?? "clear", request.isMainFrame === true);
        }
        if (request.op === "scan") return { found: false };
        return { restored: 1, skipped: 0 };
      },
    };
  }

  test("a wedged never-committed frame (empty URL, unevaluable, not capturable) is skipped — the Turnstile case", async () => {
    // Reproduces the rutracker.org interstitial shape: a healthy main frame
    // plus the Turnstile widget iframe that sits in page.frames() with no
    // committed document while every evaluate fails with "Execution context
    // was destroyed". The old fail-fast loop refused the whole snapshot;
    // the classification skips the wedged frame.
    const mainOps: string[] = [];
    const wedgedOps: string[] = [];
    const wedged: FakeFrameSpec = {
      url: "",
      probe: "fail",
      evaluate: async (_fn, arg) => {
        wedgedOps.push((arg as AnyFrameOpRequest).op);
        throw new Error(
          "evaluate: Execution context was destroyed, most likely because of a navigation.",
        );
      },
    };
    configureBrowserLaunch({
      launcher: async () => makeFrameBrowser([healthyFrame(mainOps), wedged], '- heading "Fake"'),
    });
    await openSession(openInput());
    try {
      const { snapshot: out } = await snapshot(SESSION);
      expect(out).toContain("Fake");
      // Bounded retries on the wedged frame in the prep and scan phases
      // (4 attempts per phase — round-2 growing backoff), then skipped (not
      // refused). The wedged frame never received a stash, so the restore
      // phase does not touch it at all (no false-alarm log, no wedged-
      // evaluate block in the finally).
      expect(wedgedOps.filter((op) => op === "prep")).toHaveLength(4);
      expect(wedgedOps.filter((op) => op === "scan")).toHaveLength(4);
      expect(wedgedOps.filter((op) => op === "restore")).toHaveLength(0);
      // The healthy frame ran the full prep → scan → restore cycle.
      expect(mainOps).toEqual(["prep", "scan", "restore"]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a frame detached mid-op is skipped in the prep phase and the snapshot succeeds", async () => {
    const mainOps: string[] = [];
    const detachedOps: string[] = [];
    // Present in the first page.frames() listing (so the op is attempted and
    // fails), gone from the fresh re-listing the classification checks.
    let listings = 0;
    const detached: FakeFrameSpec = {
      url: "https://example.com/gone",
      attached: () => listings++ === 0,
      evaluate: async (_fn, arg) => {
        detachedOps.push((arg as AnyFrameOpRequest).op);
        throw new Error("frame detached");
      },
    };
    configureBrowserLaunch({
      launcher: async () => makeFrameBrowser([healthyFrame(mainOps), detached], '- heading "Fake"'),
    });
    await openSession(openInput());
    try {
      const { snapshot: out } = await snapshot(SESSION);
      expect(out).toContain("Fake");
      expect(mainOps).toEqual(["prep", "scan", "restore"]);
      // The prep phase skips the detached frame (4 bounded attempts first);
      // it never received a stash, so the restore phase does not attempt it
      // either.
      expect(detachedOps).toEqual(["prep", "prep", "prep", "prep"]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a committed frame that cannot be inspected refuses WITHOUT probing (fail-closed)", async () => {
    // Review fix: the url!=="" short-circuit refuses before the probe, so a
    // committed-but-unevaluable frame costs no probe window and cannot be
    // talked out of refusal by an inconclusive probe.
    const stuckOps: string[] = [];
    let probeCalls = 0;
    const stuck: FakeFrameSpec = {
      url: "https://example.com/widget",
      onProbe: () => {
        probeCalls += 1;
      },
      evaluate: async (_fn, arg) => {
        stuckOps.push((arg as AnyFrameOpRequest).op);
        throw new Error("evaluate: Execution context was destroyed");
      },
    };
    configureBrowserLaunch({
      launcher: async () => makeFrameBrowser([healthyFrame([]), stuck], '- heading "Fake"'),
    });
    await openSession(openInput());
    try {
      await expect(snapshot(SESSION)).rejects.toMatchObject({ code: "snapshot_unredactable" });
      expect(probeCalls).toBe(0); // short-circuited before the probe, every cycle
      // 4 attempts per cycle x 3 cycles (round-2 churn tolerance); no
      // restore: the prep never succeeded, so no stash exists.
      expect(stuckOps).toEqual(Array(12).fill("prep"));
      expect(sessionCount()).toBe(1); // refused, not tainted
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a frame that commits a document during the probe window refuses (fail-closed)", async () => {
    // Review fix: the URL is re-checked after the probe — a frame that was
    // never-committed at the first check but commits while the probe runs
    // may now hold real content and must not be skipped.
    let url = "";
    let probeCalls = 0;
    const committing: FakeFrameSpec = {
      url: () => url,
      probe: "fail", // inconclusive probe
      onProbe: () => {
        probeCalls += 1;
        url = "https://example.com/committed"; // commits during the probe window
      },
      evaluate: async () => {
        throw new Error("evaluate: Execution context was destroyed");
      },
    };
    configureBrowserLaunch({
      launcher: async () => makeFrameBrowser([healthyFrame([]), committing], '- heading "Fake"'),
    });
    await openSession(openInput());
    try {
      await expect(snapshot(SESSION)).rejects.toMatchObject({ code: "snapshot_unredactable" });
      expect(probeCalls).toBe(1);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a scan-listed frame that detaches during phase 3: the refused cycle's capture is discarded and the retry succeeds without the frame", async () => {
    // Review fix, round-2 extension: a frame present at scan start may have
    // rendered editable content into the already-captured text, so the cycle
    // that saw the detach REFUSES (fail-closed) and its capture is discarded.
    // The retry re-lists frames and re-captures from scratch — the detached
    // frame is gone from the page, so the new capture provably excludes it
    // and the snapshot can succeed. (A detach that persists as an attached
    // but unevaluable committed frame still refuses every cycle — see the
    // committed-frame test above.)
    const frameOps: string[] = [];
    let detached = false;
    const vanishing: FakeFrameSpec = {
      url: "https://example.com/vanishing",
      attached: () => !detached,
      evaluate: async (_fn, arg) => {
        const request = arg as AnyFrameOpRequest;
        frameOps.push(request.op);
        if (request.op === "prep") {
          // One non-empty editable region, cleared+stashed by the fused prep.
          return preppedEditableResult(request.tier ?? "clear", request.isMainFrame === true);
        }
        // Scan phase: the op fails and the frame detaches mid-scan.
        detached = true;
        throw new Error("frame detached");
      },
    };
    configureBrowserLaunch({
      launcher: async () => makeFrameBrowser([vanishing], '- heading "Fake"'),
    });
    await openSession(openInput());
    try {
      const { snapshot: out } = await snapshot(SESSION);
      expect(out).toContain("Fake");
      // Cycle 1: prep, then 4 bounded scan attempts (the detach fires on
      // the first) — refused. Cycle 2: the frame is absent from the fresh
      // listing, so it receives no further ops and the capture succeeds.
      expect(frameOps).toEqual(["prep", "scan", "scan", "scan", "scan"]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("frames cleared before a later frame refuses are still restored", async () => {
    // Review fix: the succeeded-set is filled incrementally, so the finally's
    // restore refills the frames cleared so far even when a later frame
    // refuses the snapshot mid-clear.
    //
    // 0.9.21: the fused prep phase fills the caller's stashedFrames out-param
    // incrementally during aggregation, BEFORE a rejection is thrown, and the
    // cycle's try/finally wraps the prep call — so a prep-phase refusal still
    // reaches the restore for every frame that prepped successfully (the
    // pre-0.9.21 invariant: a refused cycle never leaves cleared content
    // unrestored).
    const goodOps: string[] = [];
    const good: FakeFrameSpec = {
      url: "https://example.com/",
      evaluate: async (_fn, arg) => {
        const request = arg as AnyFrameOpRequest;
        goodOps.push(request.op);
        if (request.op === "prep") {
          // One non-empty editable region, cleared+stashed by the fused prep.
          return preppedEditableResult(request.tier ?? "clear", request.isMainFrame === true);
        }
        if (request.op === "scan") return { found: false };
        return { restored: 1, skipped: 0 };
      },
    };
    const badOps: string[] = [];
    const bad: FakeFrameSpec = {
      url: "https://example.com/bad",
      evaluate: async (_fn, arg) => {
        badOps.push((arg as AnyFrameOpRequest).op);
        throw new Error("evaluate: Execution context was destroyed");
      },
    };
    configureBrowserLaunch({
      launcher: async () => makeFrameBrowser([good, bad], '- heading "Fake"'),
    });
    await openSession(openInput());
    try {
      await expect(snapshot(SESSION)).rejects.toMatchObject({ code: "snapshot_unredactable" });
      // The good frame was cleared, then the bad frame refused mid-prep:
      // the finally must still restore the good frame's stash — in every one
      // of the 3 refused cycles (round-2 retry driver).
      expect(goodOps).toEqual(["prep", "restore", "prep", "restore", "prep", "restore"]);
      expect(badOps).toEqual(Array(12).fill("prep")); // no stash, no restore
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an empty-URL frame whose capturability probe succeeds still refuses (fail-closed guard)", async () => {
    // Guard case: a never-committed frame is skipped only when its content
    // is provably NOT capturable. If the probe succeeds, the frame's
    // (initial) document can appear in the capture — refuse rather than
    // risk leaking editable content written into it.
    let probeCalls = 0;
    const guarded: FakeFrameSpec = {
      url: "",
      probe: "ok",
      onProbe: () => {
        probeCalls += 1;
      },
      evaluate: async () => {
        throw new Error("evaluate: Execution context was destroyed");
      },
    };
    configureBrowserLaunch({
      launcher: async () => makeFrameBrowser([healthyFrame([]), guarded], '- heading "Fake"'),
    });
    await openSession(openInput());
    try {
      await expect(snapshot(SESSION)).rejects.toMatchObject({ code: "snapshot_unredactable" });
      expect(probeCalls).toBeGreaterThanOrEqual(1);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a transiently failing frame is retried bounded and then succeeds", async () => {
    const ops: string[] = [];
    let failures = 2;
    const flaky: FakeFrameSpec = {
      url: "https://example.com/flaky",
      evaluate: async (_fn, arg) => {
        const request = arg as AnyFrameOpRequest;
        ops.push(request.op);
        if (failures > 0) {
          failures -= 1;
          throw new Error("evaluate: Execution context was destroyed");
        }
        if (request.op === "prep") {
          // One non-empty editable region, cleared+stashed by the fused prep
          // (so the scan and restore still run around the capture).
          return preppedEditableResult(request.tier ?? "clear", request.isMainFrame === true);
        }
        if (request.op === "scan") return { found: false };
        return { restored: 0, skipped: 0 };
      },
    };
    configureBrowserLaunch({
      launcher: async () => makeFrameBrowser([flaky], '- heading "Fake"'),
    });
    await openSession(openInput());
    try {
      const { snapshot: out } = await snapshot(SESSION);
      expect(out).toContain("Fake");
      // prep failed twice then succeeded; scan and restore succeeded first try.
      expect(ops).toEqual(["prep", "prep", "prep", "scan", "restore"]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a timeout error is not retried and keeps its structured code", async () => {
    const ops: string[] = [];
    const wedged: FakeFrameSpec = {
      url: "https://example.com/wedged",
      evaluate: async (_fn, arg) => {
        ops.push((arg as AnyFrameOpRequest).op);
        // Simulates the withTimeout rejection (a wedged evaluate).
        throw new NavigatorError("snapshot timed out", "snapshot_timeout");
      },
    };
    configureBrowserLaunch({
      launcher: async () => makeFrameBrowser([wedged], '- heading "Fake"'),
    });
    await openSession(openInput());
    try {
      await expect(snapshot(SESSION)).rejects.toMatchObject({ code: "snapshot_timeout" });
      // The prep phase attempted the frame exactly once (no retry loop on
      // timeouts); the prep never succeeded, so no stash exists and the
      // finally's restore does not attempt the frame at all.
      expect(ops).toEqual(["prep"]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a wedged frame next to a real editable secret: snapshot succeeds and the secret never leaks", async () => {
    // The full Turnstile-page shape with the REAL in-page op on the main
    // frame: an editable region holding a secret, plus the wedged widget
    // iframe. The capture renders the editable's CURRENT text, so the
    // secret can only stay out of the snapshot if the clear actually ran.
    class N {
      readonly nodeType: number = 0;
      childNodes: N[] = [];
      parent: N | null = null;
      get isConnected(): boolean {
        let node: N | null = this;
        while (node !== null) {
          if ((node as unknown as { __doc?: boolean }).__doc === true) return true;
          node = node.parent;
        }
        return false;
      }
      append(...nodes: N[]): void {
        for (const node of nodes) {
          node.parent = this;
          this.childNodes.push(node);
        }
      }
      replaceChildren(...nodes: N[]): void {
        for (const child of this.childNodes) child.parent = null;
        this.childNodes = [];
        this.append(...nodes);
      }
      get textContent(): string {
        return this.childNodes.map((child) => child.textContent).join("");
      }
    }
    class T extends N {
      override readonly nodeType = 3;
      constructor(private readonly text: string) {
        super();
      }
      override get textContent(): string {
        return this.text;
      }
    }
    class E extends N {
      override readonly nodeType = 1;
      isContentEditable = false;
      shadowRoot: N | null = null;
    }
    class D extends N {
      override readonly nodeType = 9;
      readonly __doc = true;
    }

    const doc = new D();
    const editable = new E();
    editable.isContentEditable = true;
    editable.append(new T("typed secret"));
    doc.append(editable);

    const g = globalThis as unknown as Record<string, unknown>;
    const previous = g.document;
    g.document = doc;
    try {
      const mainFrame: FakeFrameSpec = {
        url: "https://example.com/",
        // Run the REAL in-page function against the fake document.
        evaluate: async (fn, arg) => (fn as (a: unknown) => unknown)(arg),
      };
      const wedged: FakeFrameSpec = {
        url: "",
        probe: "fail",
        evaluate: async () => {
          throw new Error(
            "evaluate: Execution context was destroyed, most likely because of a navigation.",
          );
        },
      };
      configureBrowserLaunch({
        launcher: async () =>
          makeFrameBrowser(
            [mainFrame, wedged],
            async () =>
              // The capture renders the editable's CURRENT text.
              `- generic [ref=e1]:\n  - generic "Notes" [ref=e2]${
                editable.textContent === "" ? "" : `: ${editable.textContent}`
              }`,
          ),
      });
      await openSession(openInput());
      try {
        const { snapshot: out } = await snapshot(SESSION);
        expect(out).not.toContain("typed secret");
        expect(out).toContain('- generic "Notes" [ref=e2]');
        // The region was restored afterwards.
        expect(editable.textContent).toBe("typed secret");
      } finally {
        await closeSession(SESSION);
      }
    } finally {
      if (previous === undefined) delete g.document;
      else g.document = previous;
    }
  });
});

// ---------------------------------------------------------------------------
// Result shapes: act post-action state, fill_secret status, navigate challenge
//
// A richer fake page than makeFakeBrowser: mutable URL/title, action stubs,
// visible-field control, and a frame whose evaluate runs the REAL in-page
// functions (editableContentOp / detectChallengeInPage) against a fake
// document — the same wiring Playwright provides in the browser.
// ---------------------------------------------------------------------------

describe("op result shapes (act / fill_secret / navigate)", () => {
  const SESSION = "bs_open-test-1";

  interface FakePageState {
    url: string;
    title: string;
    /** Marker text the challenge scan sees (title + body). */
    challengeTitle?: string;
    challengeText?: string;
    /** selector -> visible, for the generic fill selectors. */
    visible?: Record<string, boolean>;
    /** Called when an aria-ref action lands; may mutate the state. */
    onAction?: (action: string) => void;
    /** Tag/type the fill target-type check reads. */
    fieldInfo?: { tag: string; type: string };
    /** Set false to model a cross-origin fill target (default: same-origin). */
    fieldSameOrigin?: boolean;
    /** Whether the fill target reports isContentEditable (act fill gate). */
    fieldEditable?: boolean;
    /** Recorded fill values (selector, value) via the handle path. */
    fillValues?: Array<{ selector: string; value: string }>;
    /** Viewport reported by page.viewportSize(); undefined = default 1280x720, null = no fixed viewport. */
    viewport?: { width: number; height: number } | null;
    /** window.innerWidth/innerHeight the page.evaluate fallback reads (noViewport mode). */
    windowSize?: { innerWidth: number; innerHeight: number };
    /** When set, the page.evaluate viewport read throws (wedged frame). */
    windowReadError?: boolean;
    /** Every page.mouse.click(x, y) call, in order. */
    mouseClicks?: [number, number][];
    /** Called when a coordinate click lands; may mutate the state. */
    onMouseClick?: (x: number, y: number) => void;
    /** When set, page.mouse.click throws this raw (unsanitized) error. */
    mouseClickError?: Error;
    /** When set, page.goto rejects with this error (after onGoto ran). */
    gotoError?: Error;
    /** Hook run INSIDE page.goto before it resolves/rejects. */
    onGoto?: () => void;
    /** Playwright-style event handlers, wired through page.on/off. */
    handlers?: Record<string, Array<(arg: unknown) => void>>;
    /** The fake main frame (assigned by makeStateFakeBrowser); response events must carry it. */
    mainFrame?: unknown;
  }

  function makeStateFakeBrowser(state: FakePageState): Browser {
    const g = globalThis as unknown as Record<string, unknown>;

    const fieldInfo = () => {
      const base = state.fieldInfo ?? { tag: "input", type: "text" };
      // 0.10.4 T19a: canned assertFillTarget response in the new shape
      // (IDL property + content attribute + own-accessor flags). The legacy
      // `type` key and the click-precheck keys stay: this canned response
      // serves every handle.evaluate consumer (fill gate, click precheck).
      return {
        tag: base.tag,
        type: base.type,
        typeProp: base.type,
        typeAttr: base.type === "" ? null : base.type,
        ownTypeAccessor: false,
        ownTagAccessor: false,
        sameOriginWithTop: state.fieldSameOrigin !== false,
        editable: state.fieldEditable === true,
        syntheticCheckbox: false,
        downloadLink: false,
      };
    };

    /** A fake ElementHandle — the fill path resolves targets to handles. */
    const makeHandle = (selector: string) => ({
      evaluate: async () => fieldInfo(),
      evaluateHandle: async () => ({ asElement: () => null, dispose: async () => {} }),
      fill: async (value: string) => {
        state.fillValues?.push({ selector, value });
        state.onAction?.("fill");
      },
      dispose: async () => {},
    });

    const frame = {
      url: () => state.url,
      evaluate: async (fn: (arg?: unknown) => unknown, arg?: unknown) => {
        // Run the real in-page function against a fake document, like
        // Playwright would inside the browser.
        const previous = g.document;
        g.document = {
          title: state.challengeTitle ?? "",
          body: { innerText: state.challengeText ?? "" },
          childNodes: [],
        };
        try {
          return fn(arg);
        } finally {
          if (previous === undefined) delete g.document;
          else g.document = previous;
        }
      },
      locator: (selector: string) => locatorStub(selector),
    };
    const locatorStub = (selector: string) => ({
      ariaSnapshot: async () => '- heading "Fake"',
      first: () => locatorStub(selector),
      nth: (i: number) => ({
        isVisible: async () => (i === 0 ? state.visible?.[selector] === true : false),
        elementHandle: async () =>
          i === 0 && state.visible?.[selector] === true ? makeHandle(selector) : null,
      }),
      isVisible: async () => state.visible?.[selector] === true,
      evaluate: async () => fieldInfo(),
      elementHandle: async () => (state.visible?.[selector] === true ? makeHandle(selector) : null),
      click: async () => state.onAction?.("click"),
      fill: async () => state.onAction?.("fill"),
      pressSequentially: async () => state.onAction?.("type"),
      press: async () => state.onAction?.("press"),
    });
    const handlers: Record<string, Array<(arg: unknown) => void>> = {};
    state.handlers = handlers;
    state.mainFrame = frame;
    const page = {
      frames: () => [frame],
      mainFrame: () => frame,
      locator: (selector: string) => locatorStub(selector),
      goto: async (url: string) => {
        state.onGoto?.();
        if (state.gotoError !== undefined) throw state.gotoError;
        state.url = url;
        return null;
      },
      on: (event: string, cb: (arg: unknown) => void) => {
        const list = handlers[event] ?? [];
        list.push(cb);
        handlers[event] = list;
      },
      off: (event: string, cb: (arg: unknown) => void) => {
        handlers[event] = (handlers[event] ?? []).filter((h) => h !== cb);
      },
      url: () => state.url,
      title: async () => state.title,
      screenshot: async () => Buffer.alloc(0),
      viewportSize: () =>
        state.viewport === undefined ? { width: 1280, height: 720 } : state.viewport,
      setViewportSize: async () => {},
      mouse: {
        click: async (x: number, y: number) => {
          if (state.mouseClickError !== undefined) throw state.mouseClickError;
          state.mouseClicks?.push([x, y]);
          state.onMouseClick?.(x, y);
        },
      },
      evaluate: async (fn: () => unknown) => {
        // Run the real in-page function with a fake `window`, like
        // Playwright would inside the browser.
        if (state.windowReadError === true) {
          throw new Error("evaluate: Execution context was destroyed");
        }
        const previous = g.window;
        g.window = state.windowSize ?? { innerWidth: 1280, innerHeight: 720 };
        try {
          return fn();
        } finally {
          if (previous === undefined) delete g.window;
          else g.window = previous;
        }
      },
    } as unknown as Page;
    const context = {
      newPage: async () => page,
      close: async () => {},
    } as unknown as BrowserContext;
    return {
      newContext: async () => context,
      close: async () => {},
    } as unknown as Browser;
  }

  /** Fire a Playwright-style event ("response" / "download") on the fake page. */
  function fireStateEvent(state: FakePageState, event: string, arg: unknown): void {
    for (const cb of state.handlers?.[event] ?? []) cb(arg);
  }

  /** A fake main-frame navigation "response" event payload. */
  function fakeNavigationResponse(
    state: FakePageState,
    init: { status: number; url: string; headers?: Record<string, string> },
  ): unknown {
    return {
      url: () => init.url,
      status: () => init.status,
      headers: () => init.headers ?? {},
      request: () => ({ isNavigationRequest: () => true }),
      frame: () => state.mainFrame,
    };
  }

  /** A fake Playwright Download whose ingestion stores `init.data`. */
  function makeStateFakeDownload(init: {
    suggestedFilename: string;
    data: Buffer;
    url: string;
    deleted: boolean;
  }): Download {
    return {
      suggestedFilename: () => init.suggestedFilename,
      url: () => init.url,
      createReadStream: async () => Readable.from([init.data]),
      failure: async () => null,
      cancel: async () => {},
      delete: async () => {
        init.deleted = true;
      },
    } as unknown as Download;
  }

  test("act returns the post-action state {url, title, urlChanged}", async () => {
    const state: FakePageState = {
      url: "https://example.com/",
      title: "Before",
      // 0.9.1: the click pre-check resolves the ref first; declare it visible.
      visible: { "aria-ref=e5": true },
      onAction: () => {
        state.url = "https://example.com/after";
        state.title = "After";
      },
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      const result = await act(SESSION, { action: "click", ref: "e5" });
      expect(result).toEqual({
        ok: true,
        url: "https://example.com/after",
        title: "After",
        urlChanged: true,
      });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("act reports urlChanged: false when the action does not navigate", async () => {
    // 0.9.1: the click pre-check resolves the ref first; declare it visible.
    const state: FakePageState = {
      url: "https://example.com/",
      title: "Same",
      visible: { "aria-ref=f1e2": true },
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      const result = await act(SESSION, { action: "click", ref: "f1e2" });
      expect(result.urlChanged).toBe(false);
      expect(result.url).toBe("https://example.com/");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("act click_at calls page.mouse.click with the exact viewport coordinates", async () => {
    const state: FakePageState = {
      url: "https://example.com/challenge",
      title: "Just a moment...",
      mouseClicks: [],
      onMouseClick: () => {
        state.title = "Verified";
      },
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      const result = await act(SESSION, { action: "click_at", x: 350, y: 175 });
      expect(state.mouseClicks).toEqual([[350, 175]]);
      expect(result).toEqual({
        ok: true,
        url: "https://example.com/challenge",
        title: "Verified",
        urlChanged: false,
      });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("act click_at accepts the viewport corner coordinates (0,0) and (width-1, height-1)", async () => {
    const state: FakePageState = {
      url: "https://example.com/",
      title: "T",
      mouseClicks: [],
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      await act(SESSION, { action: "click_at", x: 0, y: 0 });
      await act(SESSION, { action: "click_at", x: 1279, y: 719 });
      expect(state.mouseClicks).toEqual([
        [0, 0],
        [1279, 719],
      ]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("act click_at fails closed outside the viewport and never calls mouse.click", async () => {
    const state: FakePageState = {
      url: "https://example.com/",
      title: "T",
      mouseClicks: [],
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      // Default fake viewport is 1280x720: x >= 1280 or y >= 720 is outside;
      // negative and non-integer coordinates are refused as well (the DTO
      // already rejects them on the wire; act() is the runtime backstop).
      const outside: [number, number][] = [
        [1280, 0],
        [0, 720],
        [100_000, 100_000],
        [-1, 5],
        [5, -1],
        [1.5, 5],
        [5, 2.5],
      ];
      for (const [x, y] of outside) {
        await expect(act(SESSION, { action: "click_at", x, y })).rejects.toMatchObject({
          code: "click_at_out_of_viewport",
          message: "click_at coordinates are outside the viewport",
        });
      }
      expect(state.mouseClicks).toEqual([]);
      // A refused coordinate click does not taint the session.
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("act click_at under noViewport falls back to window.innerWidth/innerHeight", async () => {
    // camoucat launches with noViewport (the spoofed window IS the viewport),
    // so page.viewportSize() is null and the live inner size is the coordinate
    // space: (1500, 900) is inside a 1920x1080 window but outside the default
    // 1280x720 fixed viewport — it must be accepted here.
    const state: FakePageState = {
      url: "https://example.com/",
      title: "T",
      viewport: null,
      windowSize: { innerWidth: 1920, innerHeight: 1080 },
      mouseClicks: [],
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      await act(SESSION, { action: "click_at", x: 350, y: 175 });
      await act(SESSION, { action: "click_at", x: 1500, y: 900 });
      expect(state.mouseClicks).toEqual([
        [350, 175],
        [1500, 900],
      ]);
      // ...but still outside the 1920x1080 window bounds.
      await expect(act(SESSION, { action: "click_at", x: 1920, y: 10 })).rejects.toMatchObject({
        code: "click_at_out_of_viewport",
      });
      await expect(act(SESSION, { action: "click_at", x: 10, y: 1080 })).rejects.toMatchObject({
        code: "click_at_out_of_viewport",
      });
      expect(state.mouseClicks).toEqual([
        [350, 175],
        [1500, 900],
      ]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("act click_at fails closed when neither viewportSize nor the window read works", async () => {
    const state: FakePageState = {
      url: "https://example.com/",
      title: "T",
      viewport: null,
      windowReadError: true,
      mouseClicks: [],
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      await expect(act(SESSION, { action: "click_at", x: 10, y: 10 })).rejects.toMatchObject({
        code: "click_at_out_of_viewport",
      });
      expect(state.mouseClicks).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("act click_at requires x+y and rejects ref/text/key companions without clicking", async () => {
    const state: FakePageState = {
      url: "https://example.com/",
      title: "T",
      mouseClicks: [],
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      await expect(act(SESSION, { action: "click_at", x: 5 })).rejects.toMatchObject({
        message: "click_at requires x and y",
      });
      await expect(act(SESSION, { action: "click_at", y: 5 })).rejects.toMatchObject({
        message: "click_at requires x and y",
      });
      await expect(
        act(SESSION, { action: "click_at", x: 5, y: 5, ref: "e1" }),
      ).rejects.toMatchObject({ message: "click_at takes no ref/text/key — coordinates only" });
      await expect(
        act(SESSION, { action: "click_at", x: 5, y: 5, text: "a" }),
      ).rejects.toMatchObject({ message: "click_at takes no ref/text/key — coordinates only" });
      await expect(
        act(SESSION, { action: "click_at", x: 5, y: 5, key: "Enter" }),
      ).rejects.toMatchObject({ message: "click_at takes no ref/text/key — coordinates only" });
      expect(state.mouseClicks).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("act click_at sanitizes a raw mouse error (no page content leaks into the message)", async () => {
    const state: FakePageState = {
      url: "https://example.com/",
      title: "T",
      mouseClicks: [],
      mouseClickError: new Error(
        'Timeout 30000ms exceeded. waiting for element "CHALLENGE-SECRET-CONTENT"',
      ),
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      const err = await act(SESSION, { action: "click_at", x: 5, y: 5 }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      // A native-timeout-shaped error maps to the structured act_timeout
      // code with a fixed message — the raw error (which echoed page
      // content) is never propagated.
      expect((err as NavigatorError).code).toBe("act_timeout");
      expect((err as NavigatorError).message).toBe("action click_at timed out");
      expect((err as NavigatorError).message).not.toContain("CHALLENGE-SECRET-CONTENT");
      expect(String(err)).not.toContain("CHALLENGE-SECRET-CONTENT");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("navigate surfaces the challenge state of the final page", async () => {
    const state: FakePageState = {
      url: "https://example.com/",
      title: "Just a moment...",
      challengeTitle: "Just a moment...",
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      const result = await navigate(SESSION, "https://example.com/");
      expect(result.challenge).toEqual({ detected: true, kind: "cloudflare" });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("navigate on a clean page reports no challenge", async () => {
    const state: FakePageState = {
      url: "https://example.com/",
      title: "Welcome",
      challengeTitle: "Welcome",
      challengeText: "ordinary content",
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      const result = await navigate(SESSION, "https://example.com/");
      expect(result.challenge).toEqual({ detected: false, kind: null });
    } finally {
      await closeSession(SESSION);
    }
  });

  // -------------------------------------------------------------------------
  // Browser-error branches (F23 adapter consumption, ticket 10332)
  //
  // page.goto rejects with a pinned engine string (the pinned browser
  // build's version quirks — see browser-error-adapter.ts) and the test
  // asserts the adapter-classified outcome. The strings appear only as
  // rejection inputs, never as surfaced messages.
  // -------------------------------------------------------------------------

  test("F23 proxy_forbidden: goto rejecting with NS_ERROR_PROXY_FORBIDDEN maps to not_allowed", async () => {
    const state: FakePageState = { url: "https://example.com/", title: "Fake" };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      state.gotoError = new Error("NS_ERROR_PROXY_FORBIDDEN: CONNECT refused by egress policy");
      const err = await navigate(SESSION, "https://example.com/").catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("not_allowed");
      expect((err as Error).message).toBe("navigation blocked by egress policy");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("F23 empty_http_error: a captured 5xx with NS_ERROR_NET_EMPTY_RESPONSE resolves with the status", async () => {
    const state: FakePageState = { url: "https://example.com/", title: "Fake" };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      state.gotoError = new Error("goto: NS_ERROR_NET_EMPTY_RESPONSE");
      state.onGoto = () =>
        fireStateEvent(
          state,
          "response",
          fakeNavigationResponse(state, { status: 500, url: "https://example.com/err" }),
        );
      const result = await navigate(SESSION, "https://example.com/err");
      expect(result.httpStatus).toBe(500);
      expect(result.url).toBe("https://example.com/err");
      expect(result.download).toBeUndefined();
    } finally {
      await closeSession(SESSION);
    }
  });

  test("F23 attachment_aborted: a captured 404 attachment with NS_BINDING_ABORTED resolves with no download", async () => {
    const state: FakePageState = { url: "https://example.com/", title: "Fake" };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      state.gotoError = new Error("goto: NS_BINDING_ABORTED");
      state.onGoto = () =>
        fireStateEvent(
          state,
          "response",
          fakeNavigationResponse(state, {
            status: 404,
            url: "https://example.com/missing.bin",
            headers: { "content-disposition": 'attachment; filename="missing.bin"' },
          }),
        );
      const result = await navigate(SESSION, "https://example.com/missing.bin");
      expect(result.httpStatus).toBe(404);
      expect(result.url).toBe("https://example.com/missing.bin");
      expect(result.download).toBeUndefined();
    } finally {
      await closeSession(SESSION);
    }
  });

  test("F23 download_starting: 'Download is starting' resolves with the descriptor and the Download URL", async () => {
    const state: FakePageState = { url: "https://example.com/", title: "Fake" };
    const dl = {
      suggestedFilename: "report.pdf",
      data: Buffer.from("file-bytes-0123"),
      url: "https://example.com/report.pdf",
      deleted: false,
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      state.gotoError = new Error("Page.navigate failed: Download is starting");
      state.onGoto = () => fireStateEvent(state, "download", makeStateFakeDownload(dl));
      const result = await navigate(SESSION, "https://example.com/report.pdf");
      expect(result.download).toBeDefined();
      expect(result.download?.filename).toBe("report.pdf");
      expect(result.download?.byteLength).toBe("file-bytes-0123".length);
      // URL precedence without a captured response: the Download's own URL
      // (set at event time), not the previous page URL.
      expect(result.url).toBe("https://example.com/report.pdf");
      // The Playwright temp file never outlives the ingestion.
      expect(dl.deleted).toBe(true);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("F23 download_starting: the captured response URL wins the URL precedence", async () => {
    const state: FakePageState = { url: "https://example.com/", title: "Fake" };
    const dl = {
      suggestedFilename: "report.pdf",
      data: Buffer.from("file-bytes-0123"),
      url: "https://example.com/download-url.pdf",
      deleted: false,
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      state.gotoError = new Error("Page.navigate failed: Download is starting");
      state.onGoto = () => {
        fireStateEvent(
          state,
          "response",
          fakeNavigationResponse(state, {
            status: 200,
            url: "https://example.com/captured-url.pdf",
            headers: { "content-disposition": 'attachment; filename="report.pdf"' },
          }),
        );
        fireStateEvent(state, "download", makeStateFakeDownload(dl));
      };
      const result = await navigate(SESSION, "https://example.com/requested-url.pdf");
      // capturedNavigation.url ?? downloadWaiter.downloadUrl ?? url — the
      // captured response URL wins over both the Download URL and the
      // requested URL.
      expect(result.url).toBe("https://example.com/captured-url.pdf");
      expect(result.httpStatus).toBe(200);
      expect(result.download?.filename).toBe("report.pdf");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("F23 unknown: an unrecognized rejection throws the sanitized generic error", async () => {
    const state: FakePageState = { url: "https://example.com/", title: "Fake" };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      // A raw engine error can echo page content — it must never surface.
      state.gotoError = new Error("NS_ERROR_FAILURE: secret content MARKER-77ab leaked");
      const err = await navigate(SESSION, "https://example.com/").catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBeUndefined();
      expect((err as Error).message).toBe("navigation failed");
      expect(String(err)).not.toContain("MARKER-77ab");
      expect(String(err)).not.toContain("NS_ERROR_FAILURE");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("F23 timeout classification: a typed Playwright TimeoutError maps to act_timeout", async () => {
    const state: FakePageState = {
      url: "https://example.com/",
      title: "T",
      mouseClickError: new playwrightErrors.TimeoutError("Timeout 30000ms exceeded."),
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      const err = await act(SESSION, { action: "click_at", x: 5, y: 5 }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("act_timeout");
      expect((err as Error).message).toBe("action click_at timed out");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("F23 timeout classification: a mocked TimeoutError-name error maps to act_timeout (fallback)", async () => {
    // Cross-realm/mocked errors fail the typed instanceof check but keep
    // Playwright's timeout name — the documented fallback classifies them.
    const timeoutShaped = new Error("wait for selector failed");
    timeoutShaped.name = "TimeoutError";
    const state: FakePageState = {
      url: "https://example.com/",
      title: "T",
      mouseClickError: timeoutShaped,
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      const err = await act(SESSION, { action: "click_at", x: 5, y: 5 }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("act_timeout");
      expect((err as Error).message).toBe("action click_at timed out");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("fill_secret with no matching form and no challenge → status no_form", async () => {
    const state: FakePageState = {
      url: "https://example.com/",
      title: "Welcome",
      challengeText: "ordinary content",
      visible: {},
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      const result = await fillSecret(SESSION, {
        username: "alice",
        password: "s3cret",
        expectedHost: "example.com",
      });
      expect(result).toEqual({ filled: [], status: "no_form" });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("fill_secret on a challenge page → status challenge (not a blind empty fill)", async () => {
    const state: FakePageState = {
      url: "https://example.com/",
      title: "Just a moment...",
      challengeTitle: "Just a moment...",
      visible: {},
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      const result = await fillSecret(SESSION, {
        username: "alice",
        password: "s3cret",
        expectedHost: "example.com",
      });
      expect(result.status).toBe("challenge");
      expect(result.filled).toEqual([]);
      expect(result.challenge).toEqual({ detected: true, kind: "cloudflare" });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("fill_secret that fills reports status filled", async () => {
    const state: FakePageState = {
      url: "https://example.com/",
      title: "Login",
      challengeText: "sign in",
      visible: { 'input[autocomplete="username"]': true },
      fieldInfo: { tag: "input", type: "text" },
    };
    configureBrowserLaunch({ launcher: async () => makeStateFakeBrowser(state) });
    await openSession(openInput());
    try {
      const result = await fillSecret(SESSION, {
        username: "alice",
        expectedHost: "example.com",
      });
      expect(result).toEqual({ filled: ["username"], status: "filled" });
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// Screenshot disclosure protection (ticket
// bafyreiatux7irhvxoqaww643lbqd33pxqcjspxkwtej6cuxea5j6bo6gba)
//
// A purpose-built fake browser using node:vm contexts to simulate the
// browser's per-document globalThis: each VM context is a fresh globalThis,
// so a "navigation" (new context) is a fresh document — exactly like a real
// browser. The REAL revealScanOp runs against a mutable fake DOM via
// frame.evaluate. 0.10.4 T1: the injected-password lifecycle runs on
// host-side driver state (page 'load' events + the driver-side URL), so the
// fake page wires an event registry and __simulateNavigation() fires 'load'
// like a real cross-document navigation.
// ---------------------------------------------------------------------------

describe("screenshot disclosure protection", () => {
  const SESSION = "bs_open-test-1";
  const PASSWORD = "s3cret-disclosure-pass";

  // --- minimal fake DOM (same shape as reveal-scan.test.ts) ---
  class FakeNode {
    readonly nodeType: number = 0;
    childNodes: FakeNode[] = [];
    parent: FakeNode | null = null;
    append(...nodes: FakeNode[]): void {
      for (const node of nodes) {
        node.parent = this;
        this.childNodes.push(node);
      }
    }
    get textContent(): string {
      let out = "";
      for (const child of this.childNodes) out += child.textContent;
      return out;
    }
  }
  class FakeText extends FakeNode {
    override readonly nodeType = 3;
    constructor(private readonly text: string) {
      super();
    }
    override get textContent(): string {
      return this.text;
    }
  }
  class FakeEl extends FakeNode {
    override readonly nodeType = 1;
    tagName = "div";
    type = "";
    value = "";
    hidden = false;
    style: { display?: string; visibility?: string } | null = null;
    shadowRoot: FakeNode | null = null;
  }
  class FakeDocument extends FakeNode {
    override readonly nodeType = 9;
  }

  interface DisclosureFakeState {
    /** The fake DOM the reveal scan runs against. Mutable between ops. */
    document: FakeDocument;
    /** When true, frame.evaluate throws (wedged/detached frame). */
    evaluateThrows: boolean;
    /** Recorded page.screenshot options, one entry per capture call. */
    screenshotOptions: Array<Record<string, unknown>>;
    /** Hook run after each screenshot capture (simulates mid-capture page JS). */
    afterCapture?: () => void;
    /** Recorded fill values. */
    fillValues: string[];
    /** Tag/type the fill target-type check reads. */
    fieldInfo: { tag: string; type: string };
    /** Whether the generic password selector matches a visible input. */
    passwordVisible: boolean;
    /** Whether the generic username selector matches a visible input. */
    usernameVisible: boolean;
    /** Whether an aria-ref locator resolves to a visible element (ref fills). */
    ariaRefVisible?: boolean;
    /** Current page URL. */
    url: string;
    /** Screenshot buffer size in bytes. */
    screenshotBytes: number;
    /** Extra frames to include in page.frames() (for cross-origin tests). */
    extraFrames?: Array<{
      url: string;
      evaluateResult?: unknown;
      evaluateThrows?: boolean;
      /** 0.10.4 T19a: model a sandboxed (opaque-origin) about:blank/srcdoc frame. */
      sandboxed?: boolean;
    }>;
    /** Recorded frame.evaluate calls: which frames received the passwords. */
    evaluatedFrames: Array<{ url: string; arg: unknown }>;
    /** When set, page.frames() returns this instead of the default. */
    framesOverride?: "empty";
    /** When set, frame.evaluate returns this malformed result. */
    malformedResult?: unknown;
  }

  function makeDisclosureFakeBrowser(state: DisclosureFakeState): Browser {
    const g = globalThis as unknown as Record<string, unknown>;

    // Each VM context simulates one document's globalThis. A "navigation"
    // creates a fresh context — a fresh document, exactly like a real
    // browser navigation.
    let currentContext = vm.createContext({});

    const runInPage = (fn: (arg?: unknown) => unknown, arg?: unknown): unknown => {
      const fnStr = fn.toString();
      const argStr = arg === undefined ? "undefined" : JSON.stringify(arg);
      return vm.runInContext(`(${fnStr})(${argStr})`, currentContext);
    };

    /** A fake ElementHandle — the fill path resolves targets to handles. */
    const makeHandle = () => ({
      evaluate: async () => disclosureFieldInfo(state),
      evaluateHandle: async () => ({ asElement: () => null, dispose: async () => {} }),
      fill: async (value: string) => {
        state.fillValues.push(value);
      },
      dispose: async () => {},
    });

    const isSelectorVisible = (selector: string): boolean => {
      if (selector.startsWith("aria-ref=")) return state.ariaRefVisible === true;
      if (selector === 'input[type="password"]') return state.passwordVisible;
      if (selector === 'input[autocomplete="username"]') return state.usernameVisible;
      return false;
    };

    const makeFrame = (
      frameUrl: string,
      opts?: { evaluateResult?: unknown; evaluateThrows?: boolean; sandboxed?: boolean },
    ) => ({
      url: () => frameUrl,
      locator: (selector: string) => locatorStub(selector),
      evaluate: async (fn: (arg?: unknown) => unknown, arg?: unknown) => {
        state.evaluatedFrames.push({ url: frameUrl, arg });
        if (opts?.evaluateThrows === true || state.evaluateThrows) {
          throw new Error("frame detached");
        }
        if (opts?.evaluateResult !== undefined) return opts.evaluateResult;
        if (state.malformedResult !== undefined) return state.malformedResult;
        // Run the REAL in-page function against the fake document, like
        // Playwright would inside the browser. A fake `top` is swapped in so
        // the 0.10.4 T19a SOP probe sees an inherited origin — or a
        // SecurityError for sandboxed (opaque-origin) frames.
        const previous = g.document;
        const previousTop = g.top;
        g.document = state.document;
        g.top =
          opts?.sandboxed === true
            ? {
                get location(): never {
                  throw new Error("SecurityError: sandboxed frame");
                },
              }
            : { location: { href: state.url } };
        try {
          return fn(arg);
        } finally {
          if (previous === undefined) delete g.document;
          else g.document = previous;
          if (previousTop === undefined) delete g.top;
          else g.top = previousTop;
        }
      },
    });

    const mainFrame = makeFrame(state.url);

    const locatorStub = (selector: string) => ({
      first: () => locatorStub(selector),
      nth: (i: number) => ({
        isVisible: async () => (i === 0 ? isSelectorVisible(selector) : false),
        elementHandle: async () => (i === 0 && isSelectorVisible(selector) ? makeHandle() : null),
      }),
      isVisible: async () => isSelectorVisible(selector),
      evaluate: async () => disclosureFieldInfo(state),
      elementHandle: async () => (isSelectorVisible(selector) ? makeHandle() : null),
      fill: async (value: string) => {
        state.fillValues.push(value);
      },
      ariaSnapshot: async () => '- heading "Fake"',
    });

    const pageHandlers: Record<string, Array<(arg: unknown) => void>> = {};
    const page = {
      frames: () => {
        if (state.framesOverride === "empty") return [];
        const extra = (state.extraFrames ?? []).map((f) =>
          makeFrame(f.url, {
            evaluateResult: f.evaluateResult,
            evaluateThrows: f.evaluateThrows,
            sandboxed: f.sandboxed,
          }),
        );
        return [mainFrame, ...extra];
      },
      locator: (selector: string) => locatorStub(selector),
      // page.evaluate runs in-page functions inside the current VM context
      // (simulating the page's globalThis).
      evaluate: async (fn: (arg?: unknown) => unknown, arg?: unknown) => runInPage(fn, arg),
      goto: async (url: string) => {
        state.url = url;
      },
      url: () => state.url,
      title: async () => "Fake",
      screenshot: async (options: Record<string, unknown>) => {
        state.screenshotOptions.push(options);
        state.afterCapture?.();
        return Buffer.alloc(state.screenshotBytes, 0xab);
      },
      viewportSize: () => ({ width: 1280, height: 720 }),
      setViewportSize: async () => {},
      on: (event: string, cb: (arg: unknown) => void) => {
        const handlers = pageHandlers[event] ?? [];
        handlers.push(cb);
        pageHandlers[event] = handlers;
      },
      // Test seam: simulate a real document navigation (fresh globalThis +
      // the driver 'load' event a real cross-document navigation fires —
      // 0.10.4 T1 host-side detection).
      __simulateNavigation: () => {
        currentContext = vm.createContext({});
        for (const cb of pageHandlers.load ?? []) cb(undefined);
      },
    } as unknown as Page & { __simulateNavigation: () => void };
    const context = {
      newPage: async () => page,
      close: async () => {},
    } as unknown as BrowserContext;
    return {
      newContext: async () => context,
      close: async () => {},
    } as unknown as Browser;
  }

  /**
   * Canned assertFillTarget evaluate response (0.10.4 T19a shape) built from
   * the state's fieldInfo: IDL property + consistent content attribute, no
   * own-accessor spoof flags.
   */
  function disclosureFieldInfo(state: DisclosureFakeState) {
    return {
      tag: state.fieldInfo.tag,
      typeProp: state.fieldInfo.type,
      typeAttr: state.fieldInfo.type === "" ? null : state.fieldInfo.type,
      ownTypeAccessor: false,
      ownTagAccessor: false,
      sameOriginWithTop: true,
    };
  }

  function makeState(overrides: Partial<DisclosureFakeState> = {}): DisclosureFakeState {
    return {
      document: new FakeDocument(),
      evaluateThrows: false,
      screenshotOptions: [],
      fillValues: [],
      fieldInfo: { tag: "input", type: "password" },
      passwordVisible: true,
      usernameVisible: false,
      url: "https://example.com/",
      screenshotBytes: 100,
      evaluatedFrames: [],
      ...overrides,
    };
  }

  /** Adds a password input holding `value` to the fake DOM. */
  function addPasswordInput(state: DisclosureFakeState, value: string, type = "password"): FakeEl {
    const el = new FakeEl();
    el.tagName = "input";
    el.type = type;
    el.value = value;
    state.document.append(el);
    return el;
  }

  /**
   * Returns the page object from the fake browser so tests can call
   * __simulateNavigation(). The launcher closure captures the browser.
   */
  let lastPage: (Page & { __simulateNavigation: () => void }) | null = null;
  function makeTrackedFakeBrowser(state: DisclosureFakeState): Browser {
    const browser = makeDisclosureFakeBrowser(state);
    return {
      newContext: async () => {
        const ctx = await browser.newContext();
        return {
          newPage: async () => {
            const p = await ctx.newPage();
            lastPage = p as Page & { __simulateNavigation: () => void };
            return p;
          },
          close: async () => {},
        } as unknown as BrowserContext;
      },
      close: async () => {},
    } as unknown as Browser;
  }

  test("fillSecret(password) with input still type=password -> screenshot succeeds, mask+maskColor passed", async () => {
    const state = makeState();
    addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      const fill = await fillSecret(SESSION, {
        password: PASSWORD,
        expectedHost: "example.com",
      });
      expect(fill.status).toBe("filled");
      expect(state.fillValues).toEqual([PASSWORD]);

      const result = await screenshot(SESSION);
      expect(result.mimeType).toBe("image/jpeg");
      expect(state.screenshotOptions.length).toBeGreaterThan(0);
      for (const opts of state.screenshotOptions) {
        expect(opts.maskColor).toBe("#000000");
        expect(Array.isArray(opts.mask)).toBe(true);
        // One frame × two selectors (input[type=password], input[autocomplete*=password]).
        expect((opts.mask as unknown[]).length).toBe(2);
      }
    } finally {
      await closeSession(SESSION);
    }
  });

  test("Show password (input type flips to text) -> screenshot blocked with screenshot_blocked_sensitive", async () => {
    const state = makeState();
    const input = addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      input.type = "text";
      await expect(screenshot(SESSION)).rejects.toMatchObject({
        code: "screenshot_blocked_sensitive",
      });
      expect(state.screenshotOptions.length).toBe(0);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("password copied into a visible div/text -> screenshot blocked", async () => {
    const state = makeState();
    addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      const toast = new FakeEl();
      toast.append(new FakeText(`Saved password: ${PASSWORD}`));
      state.document.append(toast);
      await expect(screenshot(SESSION)).rejects.toMatchObject({
        code: "screenshot_blocked_sensitive",
      });
      expect(state.screenshotOptions.length).toBe(0);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("reveal scan evaluate throws -> fail closed with screenshot_blocked_sensitive", async () => {
    const state = makeState();
    addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      state.evaluateThrows = true;
      await expect(screenshot(SESSION)).rejects.toMatchObject({
        code: "screenshot_blocked_sensitive",
      });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("navigation to a new document clears injectedPasswords -> screenshot succeeds", async () => {
    const state = makeState();
    addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      // Simulate a real document navigation: fresh VM context (fresh
      // document) + the driver 'load' event + fresh DOM.
      lastPage?.__simulateNavigation();
      state.document = new FakeDocument();
      await navigate(SESSION, "https://example.com/other");
      const result = await screenshot(SESSION);
      expect(result.mimeType).toBe("image/jpeg");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("hash-only navigation (same document, no load event) does NOT clear injectedPasswords", async () => {
    const state = makeState();
    const input = addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      // Hash-only navigation: same document, no 'load' event, same
      // stripHash scope. The page then reveals the password — protection
      // must still be active.
      input.type = "text";
      await navigate(SESSION, "https://example.com/#section");
      await expect(screenshot(SESSION)).rejects.toMatchObject({
        code: "screenshot_blocked_sensitive",
      });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("0.10.4 T1: page JS overriding Object.getOwnPropertyDescriptor does NOT clear the set", async () => {
    // The removed main-world marker was read back via
    // Object.getOwnPropertyDescriptor — page JS could override it to fake a
    // navigation and drop the protection while the password was still on
    // screen. The lifecycle now runs on host-side driver state, so the
    // override is irrelevant: the set must stay armed.
    const state = makeState();
    const input = addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      // Page JS neuters the descriptor read (the old marker read path).
      lastPage?.evaluate(async () => {
        Object.getOwnPropertyDescriptor = () => undefined;
      });
      // Reveal the password and capture: the screenshot path reconciles
      // first — the set must still be armed (no navigation happened), so
      // the reveal scan blocks the capture. Under the old marker read this
      // override faked a navigation and the capture sailed through.
      input.type = "text";
      await expect(screenshot(SESSION)).rejects.toMatchObject({
        code: "screenshot_blocked_sensitive",
      });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("username-only fill leaves injectedPasswords empty -> screenshot succeeds without scan", async () => {
    const state = makeState({
      fieldInfo: { tag: "input", type: "text" },
      passwordVisible: false,
      usernameVisible: true,
    });
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      const fill = await fillSecret(SESSION, {
        username: "alice",
        expectedHost: "example.com",
      });
      expect(fill).toEqual({ filled: ["username"], status: "filled" });
      const result = await screenshot(SESSION);
      expect(result.mimeType).toBe("image/jpeg");
      expect(state.screenshotOptions.length).toBeGreaterThan(0);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("screenshot with no fill at all succeeds (no scan, mask still passed)", async () => {
    const state = makeState();
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      const result = await screenshot(SESSION);
      expect(result.mimeType).toBe("image/jpeg");
      for (const opts of state.screenshotOptions) {
        expect(opts.maskColor).toBe("#000000");
      }
    } finally {
      await closeSession(SESSION);
    }
  });

  test("TOCTOU: reveal appearing during capture discards the buffer", async () => {
    const state = makeState();
    const input = addPasswordInput(state, PASSWORD, "password");
    state.afterCapture = () => {
      input.type = "text";
    };
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      await expect(screenshot(SESSION)).rejects.toMatchObject({
        code: "screenshot_blocked_sensitive",
      });
      expect(state.screenshotOptions.length).toBeGreaterThan(0);
    } finally {
      await closeSession(SESSION);
    }
  });

  // -------------------------------------------------------------------------
  // Antigravity security review fixes
  // -------------------------------------------------------------------------

  test("0.10.4 T1: a real navigation (driver load event) clears the set", async () => {
    const state = makeState();
    addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      // Real navigation: fresh document + driver 'load' event. The
      // host-side load-count delta clears the set at the next reconcile.
      lastPage?.__simulateNavigation();
      state.document = new FakeDocument();
      await navigate(SESSION, "https://example.com/other");
      // Plant the password as visible text on the NEW document — a cleared
      // set cannot block; a stale armed set would.
      const toast = new FakeEl();
      toast.append(new FakeText(`leaked ${PASSWORD}`));
      state.document.append(toast);
      const result = await screenshot(SESSION);
      expect(result.mimeType).toBe("image/jpeg");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("FIX 3: cross-origin frames are never scanned and no evaluate arg ever carries a password (0.10.4 T19a)", async () => {
    const state = makeState({
      extraFrames: [
        { url: "https://evil.example/iframe" },
        { url: "https://ads.tracker.com/pixel" },
      ],
    });
    addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      await screenshot(SESSION);
      // 0.10.4 T19a: the scan request carries NO password values anywhere —
      // matching happens in the navigator process. Pin both halves:
      // (1) no evaluate argument on ANY frame contains the secret;
      for (const call of state.evaluatedFrames) {
        expect(JSON.stringify(call.arg ?? null)).not.toContain(PASSWORD);
        expect((call.arg as { passwords?: unknown } | undefined)?.passwords).toBeUndefined();
      }
      // (2) reveal-scan calls (object args without an `op` key) hit only
      // same-origin frames — cross-origin frames are never scanned.
      const scanCalls = state.evaluatedFrames.filter(
        (c) =>
          c.arg !== undefined &&
          typeof c.arg === "object" &&
          !("op" in (c.arg as Record<string, unknown>)),
      );
      expect(scanCalls.length).toBeGreaterThan(0);
      for (const call of scanCalls) {
        expect(call.url).toBe("https://example.com/");
      }
    } finally {
      await closeSession(SESSION);
    }
  });

  test("FIX 3: about:blank iframe (inherits origin) IS scanned after the SOP probe (0.10.4 T19a)", async () => {
    const state = makeState({
      extraFrames: [{ url: "about:blank" }],
    });
    addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      await screenshot(SESSION);
      // The no-argument SOP probe proves the inherited origin (the fake top
      // is same-origin), so the frame is scanned: its evaluate calls include
      // the probe AND the candidate extraction.
      const calls = state.evaluatedFrames.filter((f) => f.url === "about:blank");
      expect(calls.length).toBeGreaterThanOrEqual(2);
      const scanCalls = calls.filter(
        (c) =>
          c.arg !== undefined &&
          typeof c.arg === "object" &&
          !("op" in (c.arg as Record<string, unknown>)),
      );
      expect(scanCalls.length).toBeGreaterThan(0);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("0.10.4 T19a: a sandboxed about:blank iframe (opaque origin) is NOT scanned", async () => {
    const state = makeState({
      extraFrames: [{ url: "about:blank", sandboxed: true }],
    });
    addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      await screenshot(SESSION);
      // The SOP probe throws for the sandboxed frame (fake top raises a
      // SecurityError), so the frame is excluded from the scan: only the
      // probe call itself touches it, and no scan call does.
      const calls = state.evaluatedFrames.filter((f) => f.url === "about:blank");
      expect(calls.length).toBeGreaterThan(0);
      const scanCalls = calls.filter(
        (c) =>
          c.arg !== undefined &&
          typeof c.arg === "object" &&
          !("op" in (c.arg as Record<string, unknown>)),
      );
      expect(scanCalls).toEqual([]);
      // And no evaluate argument anywhere carries the secret.
      for (const call of state.evaluatedFrames) {
        expect(JSON.stringify(call.arg ?? null)).not.toContain(PASSWORD);
      }
    } finally {
      await closeSession(SESSION);
    }
  });

  test("FIX 4: mask locators are built across all frames", async () => {
    const state = makeState({
      extraFrames: [
        {
          url: "https://example.com/iframe1",
          evaluateResult: { candidates: [], truncated: false },
        },
        {
          url: "https://example.com/iframe2",
          evaluateResult: { candidates: [], truncated: false },
        },
      ],
    });
    addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      await screenshot(SESSION);
      // 3 frames (main + 2 same-origin iframes) × 2 selectors = 6 mask locators.
      for (const opts of state.screenshotOptions) {
        expect((opts.mask as unknown[]).length).toBe(6);
      }
    } finally {
      await closeSession(SESSION);
    }
  });

  test("FIX 5: empty page.frames() fails closed with screenshot_blocked_sensitive", async () => {
    // The password is injected via the ref+field path (the generic path
    // searches page.frames(), which is empty here — a detached page has no
    // fillable targets either), then the screenshot gate must fail closed
    // because the reveal scan cannot enumerate any frame.
    const state = makeState({ framesOverride: "empty", ariaRefVisible: true });
    addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      const fill = await fillSecret(SESSION, {
        password: PASSWORD,
        ref: "e1",
        field: "password",
        expectedHost: "example.com",
      });
      expect(fill.status).toBe("filled");
      await expect(screenshot(SESSION)).rejects.toMatchObject({
        code: "screenshot_blocked_sensitive",
      });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("FIX 5: malformed scan result (found undefined) fails closed", async () => {
    const state = makeState({ malformedResult: {} });
    addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      await expect(screenshot(SESSION)).rejects.toMatchObject({
        code: "screenshot_blocked_sensitive",
      });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("FIX 5: malformed scan result (found null) fails closed", async () => {
    const state = makeState({ malformedResult: { found: null } });
    addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      await expect(screenshot(SESSION)).rejects.toMatchObject({
        code: "screenshot_blocked_sensitive",
      });
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// Screenshot mask frame classification (challenge-page wedged frames, ticket
// bafyreia45kletk72gpwbyjxoycalfkh5p7tcdjq47rntjkta5otf3cfxkm)
//
// The fake page.screenshot below simulates Playwright's mask resolution: it
// resolves EVERY mask locator by evaluating in the locator's frame, so a
// wedged frame in the mask throws a raw Playwright-style error — exactly the
// real-site failure (POST /sessions/<id>/screenshot -> 500 generic internal
// error on the Turnstile interstitial).
// ---------------------------------------------------------------------------

describe("screenshot mask frame classification (wedged challenge frames)", () => {
  const SESSION = "bs_open-test-1";
  const WEDGED_ERROR =
    "evaluate: Execution context was destroyed, most likely because of a navigation.";

  interface MaskFrameSpec {
    /** frame.url() — "" models a frame that never committed a document. */
    url: string | (() => string);
    /** Op behavior, like Playwright's frame.evaluate(fn, arg). */
    evaluate: (fn: (arg?: unknown) => unknown, arg?: unknown) => Promise<unknown>;
    /** Attachment check (default: always attached). */
    attached?: () => boolean;
    /** When true, evaluate never settles (a hanging frame). */
    hanging?: boolean;
  }

  interface MaskCapture {
    /** Recorded page.screenshot options, one entry per capture call. */
    options: Array<Record<string, unknown>>;
    /** When set, the capture throws this raw error (mid-capture failure). */
    throwOnCapture?: Error;
  }

  interface MaskBrowserOut {
    browser: Browser;
    capture: MaskCapture;
    /** Recorded frame.locator calls (which frames contributed mask locators). */
    locatorCalls: Array<{ url: string; selector: string }>;
  }

  function makeMaskBrowser(frames: MaskFrameSpec[]): MaskBrowserOut {
    const capture: MaskCapture = { options: [] };
    const locatorCalls: Array<{ url: string; selector: string }> = [];
    const built = frames.map((spec) => {
      const frameUrl = () => (typeof spec.url === "function" ? spec.url() : spec.url);
      const frame = {
        url: frameUrl,
        evaluate: spec.hanging
          ? (_fn: unknown, _arg?: unknown) => new Promise<unknown>(() => {})
          : spec.evaluate,
        locator: (selector: string) => {
          locatorCalls.push({ url: frameUrl(), selector });
          // The mask locator stub carries its frame so the fake capture can
          // simulate Playwright's per-frame mask resolution.
          return { selector, __frame: frame };
        },
      };
      return { spec, frame };
    });
    const page = {
      frames: () =>
        built
          .filter(({ spec }) => (spec.attached ? spec.attached() : true))
          .map(({ frame }) => frame),
      locator: (selector: string) =>
        selector.startsWith("aria-ref=")
          ? {
              evaluate: async () => ({
                tag: "input",
                typeProp: "password",
                typeAttr: "password",
                ownTypeAccessor: false,
                ownTagAccessor: false,
                sameOriginWithTop: true,
              }),
              elementHandle: async () => ({
                evaluate: async () => ({
                  tag: "input",
                  typeProp: "password",
                  typeAttr: "password",
                  ownTypeAccessor: false,
                  ownTagAccessor: false,
                  sameOriginWithTop: true,
                }),
                fill: async () => {},
                dispose: async () => {},
              }),
              fill: async () => {},
            }
          : { ariaSnapshot: async () => '- heading "Fake"' },
      evaluate: async () => undefined,
      screenshot: async (options: Record<string, unknown>) => {
        capture.options.push(options);
        // Simulate Playwright mask resolution: every mask locator is
        // resolved by evaluating in its frame — a wedged frame in the mask
        // throws here, exactly like the real page.screenshot does.
        for (const loc of (options.mask ?? []) as Array<{
          __frame: {
            evaluate: (fn: (arg?: unknown) => unknown, arg?: unknown) => Promise<unknown>;
          };
        }>) {
          await loc.__frame.evaluate(() => true);
        }
        if (capture.throwOnCapture !== undefined) throw capture.throwOnCapture;
        return Buffer.alloc(100, 0xab);
      },
      url: () => "https://example.com/",
      title: async () => "Fake",
      viewportSize: () => ({ width: 1280, height: 720 }),
      setViewportSize: async () => {},
    } as unknown as Page;
    const context = {
      newPage: async () => page,
      close: async () => {},
    } as unknown as BrowserContext;
    const browser = {
      newContext: async () => context,
      close: async () => {},
    } as unknown as Browser;
    return { browser, capture, locatorCalls };
  }

  /**
   * A healthy, evaluable frame. Records reveal-scan calls — 0.10.4 T19a:
   * the scan request is an object without an `op` key (editable ops carry
   * one; mask probes pass no argument) and carries no passwords.
   */
  function healthyFrame(scans: string[], url = "https://example.com/"): MaskFrameSpec {
    return {
      url,
      evaluate: async (_fn, arg) => {
        if (arg !== undefined && typeof arg === "object" && !("op" in (arg as object))) {
          scans.push("scan");
          return { candidates: [], truncated: false };
        }
        return true; // mask probe
      },
    };
  }

  /** The wedged Turnstile-widget shape: never committed, every evaluate fails. */
  function wedgedFrame(): MaskFrameSpec {
    return {
      url: "",
      evaluate: async () => {
        throw new Error(WEDGED_ERROR);
      },
    };
  }

  test("a wedged never-committed frame is skipped from the mask and the screenshot succeeds (Turnstile case)", async () => {
    const scans: string[] = [];
    const { browser, capture, locatorCalls } = makeMaskBrowser([
      healthyFrame(scans),
      wedgedFrame(),
    ]);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      const result = await screenshot(SESSION);
      expect(result.mimeType).toBe("image/jpeg");
      expect(capture.options.length).toBeGreaterThan(0);
      for (const opts of capture.options) {
        // Only the healthy frame contributed mask locators (2 selectors).
        expect((opts.mask as unknown[]).length).toBe(2);
        expect(opts.maskColor).toBe("#000000");
      }
      // The wedged frame's locators were never built.
      expect(locatorCalls.some((c) => c.url === "")).toBe(false);
      expect(locatorCalls.length).toBe(2);
      expect(sessionCount()).toBe(1); // succeeded, not tainted
    } finally {
      await closeSession(SESSION);
    }
  });

  test("every capturable frame keeps both mask locators (masking is not weakened)", async () => {
    const scans: string[] = [];
    const { browser, capture, locatorCalls } = makeMaskBrowser([
      healthyFrame(scans),
      healthyFrame(scans, "https://example.com/child"),
      healthyFrame(scans, "https://other.example/widget"), // cross-origin frame is masked too
    ]);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      const result = await screenshot(SESSION);
      expect(result.mimeType).toBe("image/jpeg");
      for (const opts of capture.options) {
        // 3 frames x 2 selectors = 6 mask locators.
        expect((opts.mask as unknown[]).length).toBe(6);
      }
      const childSelectors = locatorCalls
        .filter((c) => c.url === "https://example.com/child")
        .map((c) => c.selector);
      expect(childSelectors).toEqual([
        'input[type="password"]',
        'input[autocomplete*="password" i]',
      ]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a committed-but-unevaluable frame fails closed with a sanitized screenshot_unmaskable error", async () => {
    const stuck: MaskFrameSpec = {
      url: "https://example.com/widget",
      evaluate: async () => {
        throw new Error(WEDGED_ERROR);
      },
    };
    const { browser, capture } = makeMaskBrowser([healthyFrame([]), stuck]);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      const err = await screenshot(SESSION).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("screenshot_unmaskable");
      // Sanitized: the raw Playwright error text must not leak.
      expect((err as Error).message).not.toContain("Execution context");
      expect((err as Error).message).not.toContain("example.com");
      // The capture never ran (fail closed BEFORE capturing).
      expect(capture.options.length).toBe(0);
      expect(sessionCount()).toBe(1); // refused, not tainted
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a raw capture error (frame context destroyed mid-capture) is wrapped, never a generic internal error", async () => {
    const { browser, capture } = makeMaskBrowser([healthyFrame([])]);
    capture.throwOnCapture = new Error(
      'page.screenshot: Execution context was destroyed; page content: "secret page text"',
    );
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      const err = await screenshot(SESSION).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("screenshot_unmaskable");
      expect((err as Error).message).not.toContain("secret page text");
      expect((err as Error).message).not.toContain("Execution context");
      expect(capture.options.length).toBe(1); // the capture was attempted
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a frame that detached before the mask build is skipped and the screenshot succeeds", async () => {
    let listings = 0;
    const detached: MaskFrameSpec = {
      url: "",
      attached: () => {
        listings += 1;
        return listings === 1; // present in the first listing, gone on re-check
      },
      evaluate: async () => {
        throw new Error("frame detached");
      },
    };
    const { browser, capture } = makeMaskBrowser([healthyFrame([]), detached]);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      const result = await screenshot(SESSION);
      expect(result.mimeType).toBe("image/jpeg");
      expect(capture.options.length).toBeGreaterThan(0);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an empty page.frames() list fails closed with screenshot_unmaskable (no fill, so no scan gate)", async () => {
    const { browser } = makeMaskBrowser([]);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      const err = await screenshot(SESSION).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("screenshot_unmaskable");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a hanging never-committed frame is skipped after the bounded probe (no hang, no taint)", async () => {
    const hanging: MaskFrameSpec = { url: "", hanging: true, evaluate: async () => true };
    const { browser, capture, locatorCalls } = makeMaskBrowser([healthyFrame([]), hanging]);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      const started = Date.now();
      const result = await screenshot(SESSION);
      expect(result.mimeType).toBe("image/jpeg");
      // Bounded: the probe gives up long before the 60s capture timeout.
      expect(Date.now() - started).toBeLessThan(30_000);
      expect(capture.options.length).toBeGreaterThan(0);
      expect(locatorCalls.some((c) => c.url === "")).toBe(false);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("artifact path: screenshotArtifact succeeds on the wedged-frame page and stores the capture (ordering preserved)", async () => {
    const scans: string[] = [];
    const { browser, capture } = makeMaskBrowser([healthyFrame(scans), wedgedFrame()]);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      const { artifact } = await screenshotArtifact(SESSION);
      expect(artifact.mimeType).toBe("image/jpeg");
      expect(artifact.byteLength).toBe(100);
      expect(capture.options.length).toBe(1);
      expect(artifactStore.artifactCount(SESSION)).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("with an injected password, pre/post reveal scans still run on capturable frames while the wedged frame is skipped", async () => {
    const scans: string[] = [];
    const { browser, capture, locatorCalls } = makeMaskBrowser([
      healthyFrame(scans),
      wedgedFrame(),
    ]);
    configureBrowserLaunch({ launcher: async () => browser });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      const fill = await fillSecret(SESSION, {
        password: "hunter2-wedged-frame",
        ref: "e1",
        field: "password",
        expectedHost: "example.com",
      });
      expect(fill.filled).toEqual(["password"]);
      const result = await screenshot(SESSION);
      expect(result.mimeType).toBe("image/jpeg");
      // Pre-capture + post-capture TOCTOU scan ran on the healthy frame only.
      expect(scans).toEqual(["scan", "scan"]);
      // The wedged frame never got a mask locator and never got the scan.
      expect(locatorCalls.some((c) => c.url === "")).toBe(false);
      expect(capture.options.length).toBeGreaterThan(0);
      const firstMask = capture.options[0]?.mask as unknown[] | undefined;
      expect(firstMask?.length).toBe(2);
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// 0.9.2 compact interactive-only snapshot mode (pipeline)
// ---------------------------------------------------------------------------

describe("0.9.2 compact snapshot pipeline", () => {
  const SESSION = "bs_open-test-1";

  function controls(overrides: Partial<FakeBrowserControls> = {}): FakeBrowserControls {
    return {
      browserClosed: false,
      contextClosed: false,
      snapshotText: '- heading "Fake"',
      screenshotBytes: 0,
      ...overrides,
    };
  }

  test("a large raw snapshot over the wire budget fails in full mode but compacts under it", async () => {
    // 3000 chars of static text plus one control: full ~3 KB (over the
    // 1000-byte budget), compact ~200 B, interactive ~30 B.
    const longText = "a".repeat(3000);
    const snapshotText = [`- text "${longText}"`, '- button "Save" [ref=e5]'].join("\n");
    configureBrowserLaunch({
      launcher: async () => makeFakeBrowser(controls({ snapshotText })),
    });
    await openSession(openInput({ maxResultBytes: 1000 }));
    try {
      // Full mode: the wire budget is enforced on the output - refused.
      await expect(snapshot(SESSION)).rejects.toMatchObject({ code: "snapshot_too_large" });
      // Compact mode: the long static text is truncated under the budget.
      const compact = await snapshot(SESSION, { mode: "compact" });
      expect(compact.snapshot).toContain('- button "Save" [ref=e5]');
      expect(compact.snapshot).not.toContain(longText);
      expect(compact.snapshot.length).toBeLessThan(1000);
      // Interactive mode: only the actionable control survives.
      const interactive = await snapshot(SESSION, { mode: "interactive" });
      expect(interactive.snapshot).toBe('- button "Save" [ref=e5]');
      // The session survived every refusal (refused, not tainted).
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("the OOM guard refuses a raw capture over 2 MiB in every mode, before compaction", async () => {
    // A single 2 MiB raw line compacts to "" in interactive mode (no
    // interactive elements) - without the raw OOM guard that would succeed.
    const snapshotText = "x".repeat(2 * 1024 * 1024 + 100);
    configureBrowserLaunch({
      launcher: async () => makeFakeBrowser(controls({ snapshotText })),
    });
    // A budget above the wire cap, so only the raw OOM guard can fire.
    await openSession(openInput({ maxResultBytes: 16 * 1024 * 1024 }));
    try {
      await expect(snapshot(SESSION, { mode: "interactive" })).rejects.toMatchObject({
        code: "snapshot_too_large",
      });
      await expect(snapshot(SESSION, { mode: "compact" })).rejects.toMatchObject({
        code: "snapshot_too_large",
      });
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test('a settled page with zero interactive elements returns "" in interactive mode (no snapshot_not_settled retry)', async () => {
    const snapshotText = '- heading "Static page"\n- text "nothing to click here"';
    configureBrowserLaunch({
      launcher: async () => makeFakeBrowser(controls({ snapshotText })),
    });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      // rawEmpty comes from the RAW capture (non-empty here), so the driver
      // does not retry and does not throw snapshot_not_settled.
      const interactive = await snapshot(SESSION, { mode: "interactive" });
      expect(interactive.snapshot).toBe("");
      // Full mode still returns the static content.
      const full = await snapshot(SESSION);
      expect(full.snapshot).toBe(snapshotText);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("the editable-content gates run identically in interactive mode (prep/capture/scan/restore + redaction)", async () => {
    const ops: string[] = [];
    configureBrowserLaunch({
      launcher: async () =>
        makeFakeBrowser(controls(), {
          frameEvaluate: async (_fn, arg) => {
            const request = arg as AnyFrameOpRequest;
            ops.push(request.op);
            if (request.op === "prep") {
              return preppedEditableResult(request.tier ?? "clear", request.isMainFrame === true);
            }
            if (request.op === "scan") return { found: false };
            return { restored: 1, skipped: 0 };
          },
          ariaSnapshot: async () =>
            '- textbox "Password" [ref=e2]: s3cret\n- text "static paragraph"',
        }),
    });
    await openSession(openInput());
    try {
      const { snapshot: out } = await snapshot(SESSION, { mode: "interactive" });
      expect(ops).toEqual(["prep", "scan", "restore"]);
      // Value redaction still applies; the static text is pruned by the mode.
      expect(out).not.toContain("s3cret");
      expect(out).toContain("[REDACTED]");
      expect(out).toContain('- textbox "Password" [ref=e2]');
      expect(out).not.toContain("static paragraph");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("maxDepth is forwarded through the pipeline with a truncation marker", async () => {
    const snapshotText = [
      '- form "Login":',
      '  - textbox "User" [ref=e1]',
      '  - textbox "Password" [ref=e2]',
    ].join("\n");
    configureBrowserLaunch({
      launcher: async () => makeFakeBrowser(controls({ snapshotText })),
    });
    await openSession(openInput({ maxResultBytes: 100_000 }));
    try {
      const out = await snapshot(SESSION, { mode: "full", maxDepth: 1 });
      expect(out.snapshot).toBe(['- form "Login":', "  - ... [truncated]"].join("\n"));
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// 0.9.18 egress identity: per-session locale/timezone into the Camoucat
// launch (geoip: false) and the persistent-profile freeze/restore precedence.
// ---------------------------------------------------------------------------

describe("egress identity launch options and profile freeze (0.9.18)", () => {
  const SESSION = "bs_open-egress-id";
  const PROFILE_ID = "bp_open-egress-id";
  let profilesDir: string;
  let store: ProfileStore;

  beforeEach(() => {
    profilesDir = mkdtempSync(join(tmpdir(), "muzzle-navigator-open-egress-"));
    store = new ProfileStore({
      rootDir: profilesDir,
      browserVersion: "test-browser-1",
      generateFingerprint: () => ({ navigator: { userAgent: "Fake/1.0" } }),
    });
    useService(new SessionService({ egressIngress: ingress, artifactStore, profileStore: store }));
    setProfileFlushGraceMsForTest(0);
    setProfilePostUnloadSettleMsForTest(0);
  });

  afterEach(async () => {
    await killAll().catch(() => {});
    useService(defaultService);
    setProfileFlushGraceMsForTest(null);
    setProfilePostUnloadSettleMsForTest(null);
    rmSync(profilesDir, { recursive: true, force: true });
  });

  /** A persistent-context fake (camoucore returns the BrowserContext directly). */
  function makePersistentContext(): BrowserContext {
    const page = {
      frames: () => [
        { evaluate: async () => false, url: () => "https://example.com/", locator: () => ({}) },
      ],
      locator: () => ({ ariaSnapshot: async () => '- heading "Fake"' }),
      screenshot: async () => Buffer.alloc(0),
      viewportSize: () => ({ width: 1280, height: 720 }),
      setViewportSize: async () => {},
      url: () => "https://example.com/",
      title: async () => "Fake",
    } as unknown as Page;
    return {
      pages: () => [page],
      newPage: async () => page,
      close: async () => {},
    } as unknown as BrowserContext;
  }

  /** Capture the launch options; write fake profile data like a real browser. */
  function captureLaunch(): { options: () => CamoucatLaunchOptions | null } {
    let captured: CamoucatLaunchOptions | null = null;
    configureBrowserLaunch({
      launcher: async (options) => {
        captured = options;
        const context = makePersistentContext();
        if (options.user_data_dir !== undefined) {
          // Persistent launch: camoucore returns the BrowserContext directly.
          writeFileSync(join(options.user_data_dir, "prefs.js"), "// fake profile data");
          return context as unknown as Browser;
        }
        // Ephemeral launch: a Browser whose newContext yields the context.
        return {
          newContext: async () => context,
          close: async () => {},
        } as unknown as Browser;
      },
    });
    return {
      options: () => captured,
    };
  }

  function readSavedMeta(): Record<string, unknown> {
    return JSON.parse(readFileSync(join(profilesDir, PROFILE_ID, "meta.json"), "utf8")) as Record<
      string,
      unknown
    >;
  }

  /** Seed a saved profile directly through the store (frozen identity optional). */
  async function seedProfile(identity: { locale?: string; timezone?: string } = {}): Promise<void> {
    const prepared = store.prepare(PROFILE_ID, "bs_seed");
    writeFileSync(join(prepared.stagingDir, "prefs.js"), "// seeded");
    await store.commit(PROFILE_ID, "bs_seed", {
      browserVersion: "test-browser-1",
      fingerprint: prepared.fingerprint,
      ...identity,
    });
  }

  test("an ephemeral open passes locale + config.timezone to the launcher at geoip: false", async () => {
    const launch = captureLaunch();
    await openSession(
      openInput({
        sessionId: SESSION,
        locale: "pl-PL",
        timezone: "Europe/Warsaw",
      }),
    );
    try {
      const options = launch.options();
      if (options === null) throw new Error("launcher was not called");
      expect(options.geoip).toBe(false);
      expect(options.locale).toBe("pl-PL");
      expect(options.config).toEqual({ timezone: "Europe/Warsaw" });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an open without egress identity omits locale/config entirely (Camoucat defaults apply)", async () => {
    const launch = captureLaunch();
    await openSession(openInput({ sessionId: SESSION }));
    try {
      const options = launch.options();
      if (options === null) throw new Error("launcher was not called");
      expect(options.geoip).toBe(false);
      expect("locale" in options).toBe(false);
      expect("config" in options).toBe(false);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a profile created with resolved values freezes them into meta.json at the save close", async () => {
    const launch = captureLaunch();
    const opened = await openSession(
      openInput({
        sessionId: SESSION,
        profileId: PROFILE_ID,
        locale: "pl-PL",
        timezone: "Europe/Warsaw",
      }),
    );
    expect(opened.profileStatus).toBe("created");
    const options = launch.options();
    if (options === null) throw new Error("launcher was not called");
    expect(options.locale).toBe("pl-PL");
    expect(options.config).toEqual({ timezone: "Europe/Warsaw" });
    const closed = await closeSession(SESSION, { saveProfile: true });
    expect(closed.profileSaved).toBe(true);
    const meta = readSavedMeta();
    expect(meta.locale).toBe("pl-PL");
    expect(meta.timezone).toBe("Europe/Warsaw");
  });

  test("a restore prefers the profile's frozen values over the incoming per-open ones", async () => {
    await seedProfile({ locale: "pl-PL", timezone: "Europe/Warsaw" });
    const launch = captureLaunch();
    // The exclave now resolves a DIFFERENT region (VPN flip): the incoming
    // values must NOT flap the restored profile's frozen identity.
    const opened = await openSession(
      openInput({
        sessionId: SESSION,
        profileId: PROFILE_ID,
        locale: "de-DE",
        timezone: "Europe/Berlin",
      }),
    );
    expect(opened.profileStatus).toBe("restored");
    const options = launch.options();
    if (options === null) throw new Error("launcher was not called");
    expect(options.locale).toBe("pl-PL");
    expect(options.config).toEqual({ timezone: "Europe/Warsaw" });
    // The re-commit preserves the frozen values (a repeat close never erases).
    const closed = await closeSession(SESSION, { saveProfile: true });
    expect(closed.profileSaved).toBe(true);
    const meta = readSavedMeta();
    expect(meta.locale).toBe("pl-PL");
    expect(meta.timezone).toBe("Europe/Warsaw");
  });

  test("an old profile without frozen fields adopts the live values and freezes them at commit", async () => {
    await seedProfile(); // pre-0.9.18 meta: no locale/timezone keys
    const launch = captureLaunch();
    const opened = await openSession(
      openInput({
        sessionId: SESSION,
        profileId: PROFILE_ID,
        locale: "pl-PL",
        timezone: "Europe/Warsaw",
      }),
    );
    expect(opened.profileStatus).toBe("restored");
    const options = launch.options();
    if (options === null) throw new Error("launcher was not called");
    // No frozen value -> the incoming live values apply.
    expect(options.locale).toBe("pl-PL");
    expect(options.config).toEqual({ timezone: "Europe/Warsaw" });
    await closeSession(SESSION, { saveProfile: true });
    // ...and the commit freezes them for the next restore.
    const meta = readSavedMeta();
    expect(meta.locale).toBe("pl-PL");
    expect(meta.timezone).toBe("Europe/Warsaw");
  });

  test("a profile created during the fallback freezes NOTHING (no en-US/UTC poisoning)", async () => {
    const launch = captureLaunch();
    const opened = await openSession(openInput({ sessionId: SESSION, profileId: PROFILE_ID }));
    expect(opened.profileStatus).toBe("created");
    const options = launch.options();
    if (options === null) throw new Error("launcher was not called");
    expect("locale" in options).toBe(false);
    expect("config" in options).toBe(false);
    await closeSession(SESSION, { saveProfile: true });
    const meta = readSavedMeta();
    expect("locale" in meta).toBe(false);
    expect("timezone" in meta).toBe(false);
    // The next restore (worker recovered) adopts the live values again.
    const launch2 = captureLaunch();
    const reopened = await openSession(
      openInput({
        sessionId: "bs_open-egress-id-2",
        profileId: PROFILE_ID,
        locale: "de-DE",
        timezone: "Europe/Berlin",
      }),
    );
    expect(reopened.profileStatus).toBe("restored");
    const options2 = launch2.options();
    if (options2 === null) throw new Error("launcher was not called");
    expect(options2.locale).toBe("de-DE");
    expect(options2.config).toEqual({ timezone: "Europe/Berlin" });
    await closeSession("bs_open-egress-id-2", { saveProfile: true });
  });
});

// ---------------------------------------------------------------------------
// 0.9.21 fused snapshot cycle — fast-path orchestration tests
//
// The fused prep (ONE frame.evaluate per frame merging the clear/hide op,
// the main-frame root selector and the challenge detection) makes a provably
// clean page cost exactly one evaluate per cycle: the phase-3 scan and the
// phase-4 restore are skipped, and no separate root-selector or challenge
// evaluate exists anymore. Every gate stays fail-closed: any editable element
// (even an empty one), any armed injected password, or a frame that appears
// in page.frames() only after the prep forces the full phase-3 scan.
// ---------------------------------------------------------------------------

describe("0.9.21 fused snapshot fast path", () => {
  const SESSION = "bs_open-test-1";

  function controls(overrides: Partial<FakeBrowserControls> = {}): FakeBrowserControls {
    return {
      browserClosed: false,
      contextClosed: false,
      snapshotText: '- heading "Fake"',
      screenshotBytes: 0,
      ...overrides,
    };
  }

  test("a clean page runs exactly ONE frame.evaluate per cycle (the fused prep) — no scan, no restore, no separate root-selector or challenge evaluate", async () => {
    const evaluateCalls: Array<{ fn: string; arg: unknown }> = [];
    const locatorSelectors: string[] = [];
    configureBrowserLaunch({
      launcher: async () =>
        makeFakeBrowser(controls(), {
          frameEvaluate: async (fn, arg) => {
            evaluateCalls.push({ fn: (fn as { name?: string }).name ?? "?", arg });
            return defaultFrameEvaluate(fn, arg);
          },
          onPageLocator: (selector) => locatorSelectors.push(selector),
        }),
    });
    await openSession(openInput());
    try {
      // Count only the snapshot cycle itself.
      evaluateCalls.length = 0;
      locatorSelectors.length = 0;
      const result = await snapshot(SESSION);
      expect(result.snapshot).toContain("Fake");
      // Exactly one evaluate in the whole cycle: the fused prep op.
      expect(evaluateCalls).toHaveLength(1);
      const call = evaluateCalls[0];
      if (call === undefined) throw new Error("no evaluate recorded");
      expect(call.fn).toBe("snapshotPrepOp");
      const request = call.arg as SnapshotPrepRequest;
      expect(request.op).toBe("prep");
      expect(request.tier).toBe("clear");
      expect(request.isMainFrame).toBe(true);
      // The capture root comes from the prep result — no separate
      // root-selector evaluate exists anymore.
      expect(locatorSelectors).toEqual(["body"]);
      // The challenge state comes from the prep result (a clean page).
      expect(result.challenge).toEqual({ detected: false, kind: null });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a prep reporting an EMPTY contenteditable (editableElementsFound 1, cleared 0, stashed false) still runs the phase-3 scan (fail-closed) but skips the restore", async () => {
    const ops: string[] = [];
    configureBrowserLaunch({
      launcher: async () =>
        makeFakeBrowser(controls(), {
          frameEvaluate: async (_fn, arg) => {
            const request = arg as AnyFrameOpRequest;
            ops.push(request.op);
            if (request.op === "prep") {
              // An EMPTY contenteditable: counted in editableElementsFound
              // (an editor hydrated mid-capture would otherwise evade a
              // cleared===0-only gate), but nothing to clear, no stash.
              const prep: SnapshotPrepResult = {
                cleared: 0,
                hidden: 0,
                editableElementsFound: 1,
                stashed: false,
                challengeKind: null,
                rootSelector: "body",
              };
              return prep;
            }
            if (request.op === "scan") return { found: false };
            return { restored: 0, skipped: 0 };
          },
        }),
    });
    await openSession(openInput());
    try {
      const { snapshot: out } = await snapshot(SESSION);
      expect(out).toContain("Fake");
      // The empty editable forces the fail-closed scan; nothing was stashed,
      // so the restore is skipped entirely.
      expect(ops).toEqual(["prep", "scan"]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an armed injected password runs the phase-3 scan even when the prep reports a clean page", async () => {
    const PASSWORD = "s3cret-fast-path-pass";
    const ops: string[] = [];
    let revealScans = 0;
    const filledValues: string[] = [];
    // A fake ElementHandle for the generic password fill.
    const handle = {
      evaluate: async () => ({
        tag: "input",
        typeProp: "password",
        typeAttr: "password",
        ownTypeAccessor: false,
        ownTagAccessor: false,
        sameOriginWithTop: true,
      }),
      evaluateHandle: async () => ({ asElement: () => null, dispose: async () => {} }),
      fill: async (value: string) => {
        filledValues.push(value);
      },
      dispose: async () => {},
    };
    configureBrowserLaunch({
      launcher: async () =>
        makeFakeBrowser(controls(), {
          frameEvaluate: async (_fn, arg) => {
            const request = arg as AnyFrameOpRequest | undefined;
            if (request === undefined) return true; // mask probe
            if (!("op" in request)) {
              // Reveal scan (pre/post capture), 0.10.4 T19a wire format —
              // nothing revealed. The request carries no passwords.
              revealScans += 1;
              return { candidates: [], truncated: false };
            }
            ops.push(request.op);
            if (request.op === "prep") {
              // A clean page: nothing editable, nothing cleared, no stash.
              const prep: SnapshotPrepResult = {
                cleared: 0,
                hidden: 0,
                editableElementsFound: 0,
                stashed: false,
                challengeKind: null,
                rootSelector: "body",
              };
              return prep;
            }
            if (request.op === "scan") return { found: false };
            return { restored: 0, skipped: 0 };
          },
          // The generic fill resolves its candidates through frame.locator.
          frameLocator: (selector: string) => ({
            nth: (i: number) => ({
              isVisible: async () => i === 0 && selector === 'input[type="password"]',
              elementHandle: async () =>
                i === 0 && selector === 'input[type="password"]' ? handle : null,
            }),
          }),
        }),
    });
    await openSession(openInput());
    try {
      const fill = await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      expect(fill.status).toBe("filled");
      expect(filledValues).toEqual([PASSWORD]);
      ops.length = 0;
      revealScans = 0;
      const { snapshot: out } = await snapshot(SESSION);
      expect(out).toContain("Fake");
      // The prep reports a clean page, but the armed password keeps the
      // fail-closed phase-3 scan ON; nothing was stashed, so no restore.
      expect(ops).toEqual(["prep", "scan"]);
      // The independent reveal backstop still ran pre- and post-capture.
      expect(revealScans).toBe(2);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a frame appearing in page.frames() only AFTER the prep (mid-capture iframe insertion) forces the phase-3 scan", async () => {
    const mainOps: string[] = [];
    const lateOps: string[] = [];
    let lateAdded = false;
    const mainEvaluate = async (_fn: (arg: unknown) => unknown, arg: unknown) => {
      const request = arg as AnyFrameOpRequest;
      mainOps.push(request.op);
      if (request.op === "prep") {
        // A clean main frame: nothing editable, no stash.
        const prep: SnapshotPrepResult = {
          cleared: 0,
          hidden: 0,
          editableElementsFound: 0,
          stashed: false,
          challengeKind: null,
          rootSelector: "body",
        };
        return prep;
      }
      if (request.op === "scan") return { found: false };
      return { restored: 0, skipped: 0 };
    };
    const lateEvaluate = async (_fn: (arg: unknown) => unknown, arg: unknown) => {
      const request = arg as AnyFrameOpRequest;
      lateOps.push(request.op);
      // The late frame was never prepped — the fail-closed scan covers it.
      if (request.op === "scan") return { found: false };
      return { restored: 0, skipped: 0 };
    };
    // 0.10.4 T19a: phase-1 ops run through evaluateHandle.
    const mainFrame = {
      evaluate: mainEvaluate,
      evaluateHandle: async (fn: (arg: unknown) => unknown, arg: unknown) =>
        makeHostOpHandle(await mainEvaluate(fn, arg)),
      url: () => "https://example.com/",
      locator: () => ({}),
    };
    const lateFrame = {
      evaluate: lateEvaluate,
      evaluateHandle: async (fn: (arg: unknown) => unknown, arg: unknown) =>
        makeHostOpHandle(await lateEvaluate(fn, arg)),
      url: () => "https://example.com/late",
      locator: () => ({}),
    };
    const page = {
      frames: () => (lateAdded ? [mainFrame, lateFrame] : [mainFrame]),
      mainFrame: () => mainFrame,
      locator: () => ({
        ariaSnapshot: async () => {
          // The iframe is inserted DURING the capture window.
          lateAdded = true;
          return '- heading "Fake"';
        },
      }),
      url: () => "https://example.com/",
      title: async () => "Fake",
      screenshot: async () => Buffer.alloc(0),
      viewportSize: () => ({ width: 1280, height: 720 }),
      setViewportSize: async () => {},
    } as unknown as Page;
    const context = {
      newPage: async () => page,
      close: async () => {},
    } as unknown as BrowserContext;
    configureBrowserLaunch({
      launcher: async () =>
        ({
          newContext: async () => context,
          close: async () => {},
        }) as unknown as Browser,
    });
    await openSession(openInput());
    try {
      const { snapshot: out } = await snapshot(SESSION);
      expect(out).toContain("Fake");
      // The frame set grew during the capture, so the phase-3 scan ran on
      // BOTH frames — including the late frame that was never prepped.
      expect(mainOps).toEqual(["prep", "scan"]);
      expect(lateOps).toEqual(["scan"]);
    } finally {
      await closeSession(SESSION);
    }
  });
});

// ---------------------------------------------------------------------------
// 0.9.21 diff snapshot mode (opt-in) — baseline lifecycle and fallbacks.
//
// The pure diff engine is tested in snapshot-diff.test.ts; these tests pin
// the session-service integration: when a diff is emitted vs when it falls
// back to compact, and every baseline reset rule (navigate, URL scope
// change, mode switch, the 256 KiB RAM cap, cross-session isolation).
// ---------------------------------------------------------------------------

describe("0.9.21 diff snapshot mode (opt-in)", () => {
  const SESSION = "bs_open-test-1";

  function controls(overrides: Partial<FakeBrowserControls> = {}): FakeBrowserControls {
    return {
      browserClosed: false,
      contextClosed: false,
      snapshotText: '- heading "Fake"',
      screenshotBytes: 0,
      ...overrides,
    };
  }

  /** A flat 38-line dashboard fixture (compact-stable: short lines, refs). */
  const DASH_A = [
    '- heading "Dashboard" [level=1]',
    '- button "Refresh" [ref=e1]',
    ...Array.from({ length: 35 }, (_, i) => `- text "Row ${i + 1}: ok"`),
    '- link "Details" [ref=e2]',
  ].join("\n");
  /** Same dashboard with one text line changed and the link ref shifted. */
  const DASH_B = DASH_A.replace('- text "Row 20: ok"', '- text "Row 20: failed"').replace(
    '- link "Details" [ref=e2]',
    '- link "Details" [ref=e3]',
  );
  /** A completely different page (every line changed). */
  const OTHER = [
    '- heading "Settings" [level=1]',
    '- button "Save" [ref=e10]',
    '- text "Option alpha enabled"',
    '- text "Option beta disabled"',
    '- text "Option gamma enabled"',
    '- text "Option delta disabled"',
    '- text "Option epsilon enabled"',
    '- text "Option zeta disabled"',
    '- text "Option eta enabled"',
    '- link "Back" [ref=e11]',
  ].join("\n");

  function launchWithText(getText: () => string, pageUrl?: () => string): void {
    configureBrowserLaunch({
      launcher: async () =>
        makeFakeBrowser(controls(), {
          ariaSnapshot: async () => getText(),
          ...(pageUrl !== undefined ? { pageUrl } : {}),
        }),
    });
  }

  test("a first diff capture falls back to compact and primes the baseline; an identical second capture emits the no-changes header", async () => {
    const current = DASH_A;
    launchWithText(() => current);
    await openSession(openInput());
    try {
      const first = await snapshot(SESSION, { mode: "diff" });
      // No baseline yet → compact fallback, and the compact output primes
      // the baseline for the next capture.
      expect(first.modeEffective).toBe("compact");
      expect(first.snapshot).toBe(compactSnapshot(DASH_A, { mode: "compact" }));

      const second = await snapshot(SESSION, { mode: "diff" });
      expect(second.modeEffective).toBe("diff");
      expect(second.snapshot).toBe("# snapshot diff: no changes since previous snapshot");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a small change emits a collapsed diff with the new refs verbatim and no stale refs", async () => {
    let current = DASH_A;
    launchWithText(() => current);
    await openSession(openInput());
    try {
      await snapshot(SESSION, { mode: "diff" }); // primes the baseline (fallback)
      current = DASH_B;
      const result = await snapshot(SESSION, { mode: "diff" });
      expect(result.modeEffective).toBe("diff");
      const out = result.snapshot;
      expect(out).toContain("# snapshot diff (vs previous; unchanged sections collapsed)");
      // The changed lines are emitted verbatim with their CURRENT refs.
      expect(out).toContain('- text "Row 20: failed"');
      expect(out).toContain('- link "Details" [ref=e3]');
      // Unchanged runs of >= 3 lines collapse to a marker.
      expect(out).toContain("- ... [21 unchanged lines]");
      expect(out).toContain("- ... [15 unchanged lines]");
      // Removed lines never appear verbatim — no stale ref, no old text.
      expect(out).not.toContain("[ref=e2]");
      expect(out).not.toContain("Row 20: ok");
      expect(out).toContain("- ... [1 line removed]");
      // The diff is much smaller than the compact output.
      expect(Buffer.byteLength(out, "utf8")).toBeLessThan(
        Buffer.byteLength(compactSnapshot(DASH_B, { mode: "compact" }), "utf8"),
      );
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a >60% change falls back to compact with modeEffective compact", async () => {
    let current = DASH_A;
    launchWithText(() => current);
    await openSession(openInput());
    try {
      await snapshot(SESSION, { mode: "diff" }); // primes the baseline
      current = OTHER; // every line changed
      const result = await snapshot(SESSION, { mode: "diff" });
      expect(result.modeEffective).toBe("compact");
      expect(result.snapshot).toBe(compactSnapshot(OTHER, { mode: "compact" }));
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a compact capture primes the baseline so a later diff emits a diff on step 1", async () => {
    let current = DASH_A;
    launchWithText(() => current);
    await openSession(openInput());
    try {
      const primed = await snapshot(SESSION, { mode: "compact" });
      expect(primed.modeEffective).toBe("compact");
      current = DASH_B;
      const result = await snapshot(SESSION, { mode: "diff" });
      expect(result.modeEffective).toBe("diff");
      expect(result.snapshot).toContain("Row 20: failed");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("navigate clears the baseline before running, so the next diff falls back", async () => {
    const current = DASH_A;
    launchWithText(() => current);
    await openSession(openInput());
    try {
      await snapshot(SESSION, { mode: "compact" }); // primes the baseline
      await navigate(SESSION, "https://example.com/other");
      const result = await snapshot(SESSION, { mode: "diff" });
      expect(result.modeEffective).toBe("compact");
      expect(result.snapshot).toBe(compactSnapshot(DASH_A, { mode: "compact" }));
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a URL scope change without a navigate (SPA route change) falls back to compact", async () => {
    let current = DASH_A;
    let url = "https://example.com/page1";
    launchWithText(
      () => current,
      () => url,
    );
    await openSession(openInput());
    try {
      await snapshot(SESSION, { mode: "compact" }); // primes the baseline at /page1
      url = "https://example.com/page2"; // SPA route change, same document
      const result = await snapshot(SESSION, { mode: "diff" });
      expect(result.modeEffective).toBe("compact");
      // The slot is overwritten with the new scope: the NEXT diff works.
      current = DASH_B;
      const second = await snapshot(SESSION, { mode: "diff" });
      expect(second.modeEffective).toBe("diff");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a full-mode capture clears the baseline (mode switch is fail-safe)", async () => {
    const current = DASH_A;
    launchWithText(() => current);
    await openSession(openInput());
    try {
      await snapshot(SESSION, { mode: "compact" }); // primes the baseline
      await snapshot(SESSION, { mode: "full" }); // clears it
      const result = await snapshot(SESSION, { mode: "diff" });
      expect(result.modeEffective).toBe("compact");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a compact text over the 256 KiB RAM cap is never stored as a baseline", async () => {
    // ~355 KiB of compact-stable short lines: fits the 1 MiB result budget
    // and the 2 MiB raw guard, but exceeds MAX_SNAPSHOT_BASELINE_BYTES.
    const huge = Array.from(
      { length: 5000 },
      (_, i) => `- text "Row ${i} status ok with some padding text to reach the size"`,
    ).join("\n");
    expect(Buffer.byteLength(compactSnapshot(huge, { mode: "compact" }), "utf8")).toBeGreaterThan(
      256 * 1024,
    );
    launchWithText(() => huge);
    await openSession(openInput());
    try {
      const first = await snapshot(SESSION, { mode: "diff" });
      expect(first.modeEffective).toBe("compact");
      // Identical second capture: if the oversized baseline had been stored,
      // this would emit the no-changes diff header — it must fall back again.
      const second = await snapshot(SESSION, { mode: "diff" });
      expect(second.modeEffective).toBe("compact");
      expect(second.snapshot).not.toBe("# snapshot diff: no changes since previous snapshot");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("baselines are isolated per session (no cross-session leak)", async () => {
    // The launcher hands each open its own page text, in open order.
    const texts = [DASH_A, OTHER];
    let openCount = 0;
    configureBrowserLaunch({
      launcher: async () => {
        const text = texts[openCount] ?? DASH_A;
        openCount += 1;
        return makeFakeBrowser(controls(), { ariaSnapshot: async () => text });
      },
    });
    await openSession(openInput({ sessionId: "bs_diff-a" }));
    await openSession(openInput({ sessionId: "bs_diff-b" }));
    try {
      // Session A primes its baseline with DASH_A.
      await snapshot("bs_diff-a", { mode: "compact" });
      // Session B has NEVER captured: its first diff must fall back even
      // though session A holds a baseline (cross-session isolation).
      const bFirst = await snapshot("bs_diff-b", { mode: "diff" });
      expect(bFirst.modeEffective).toBe("compact");
      expect(bFirst.snapshot).toBe(compactSnapshot(OTHER, { mode: "compact" }));
      // Session A's own baseline still works for A.
      const aSecond = await snapshot("bs_diff-a", { mode: "diff" });
      expect(aSecond.modeEffective).toBe("diff");
      expect(aSecond.snapshot).toBe("# snapshot diff: no changes since previous snapshot");
    } finally {
      await closeSession("bs_diff-a");
      await closeSession("bs_diff-b");
    }
  });
});
