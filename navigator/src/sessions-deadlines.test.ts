/**
 * F05 contract test: the navigator's internal op bounds are the innermost
 * layer of the per-method deadline matrix owned by
 * `@muzzle/protocol/op-deadlines` (client/wire deadline > Hub-enforced
 * deadline > navigator bound). This pins the two owners together — a bound
 * changed here without the matrix (or vice versa) fails loudly instead of
 * drifting silently.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  OP_DEADLINE_BROWSER_OP,
  OP_DEADLINE_BROWSER_OPEN,
  OP_DEADLINE_BROWSER_SCREENSHOT,
  opClientDeadlineMs,
  opHubDeadlineMs,
} from "@muzzle/protocol/op-deadlines";
import { makeHarness, type PageRuntime, type TicketPageSpec } from "../test/fake-browser";
import { EgressIngress } from "./egress-ingress";
import { SessionService } from "./session-service";
import {
  ACT_TIMEOUT_MS,
  CONTEXT_CREATE_TIMEOUT_MS,
  DOWNLOAD_STREAM_TIMEOUT_MS,
  FILL_TIMEOUT_MS,
  LAUNCH_TIMEOUT_MS,
  NAVIGATE_TIMEOUT_MS,
  SCREENSHOT_TIMEOUT_MS,
  SNAPSHOT_TIMEOUT_MS,
  setOpCaptureBudgetMsForTests,
} from "./sessions";

describe("navigator bounds vs the op deadline matrix (F05)", () => {
  test("the launch bound is the matrix's browser.open navigatorMs, below the Hub deadline", () => {
    const openBound = OP_DEADLINE_BROWSER_OPEN.navigatorMs;
    if (openBound === undefined) throw new Error("matrix browser.open navigatorMs is missing");
    expect(LAUNCH_TIMEOUT_MS).toBe(openBound);
    expect(LAUNCH_TIMEOUT_MS).toBeLessThan(opHubDeadlineMs("browser.open"));
    expect(opHubDeadlineMs("browser.open")).toBeLessThan(opClientDeadlineMs("browser.open"));
    // Context setup during openSession shares the launch group's bound.
    expect(CONTEXT_CREATE_TIMEOUT_MS).toBeLessThanOrEqual(openBound);
  });

  test("the screenshot bound is the matrix's browser.screenshot navigatorMs", () => {
    const screenshotBound = OP_DEADLINE_BROWSER_SCREENSHOT.navigatorMs;
    if (screenshotBound === undefined) {
      throw new Error("matrix browser.screenshot navigatorMs is missing");
    }
    expect(SCREENSHOT_TIMEOUT_MS).toBe(screenshotBound);
    expect(SCREENSHOT_TIMEOUT_MS).toBeLessThan(opHubDeadlineMs("browser.screenshot"));
    expect(opHubDeadlineMs("browser.screenshot")).toBeLessThan(
      opClientDeadlineMs("browser.screenshot"),
    );
  });

  test("the 30 s op bounds fit the matrix's browser-op group navigatorMs", () => {
    const groupBound = OP_DEADLINE_BROWSER_OP.navigatorMs ?? 0;
    for (const bound of [
      SNAPSHOT_TIMEOUT_MS,
      NAVIGATE_TIMEOUT_MS,
      ACT_TIMEOUT_MS,
      FILL_TIMEOUT_MS,
      DOWNLOAD_STREAM_TIMEOUT_MS,
    ]) {
      expect(bound).toBeLessThanOrEqual(groupBound);
    }
    // Every method of the group keeps the layer ordering.
    for (const method of [
      "browser.navigate",
      "browser.act",
      "browser.snapshot",
      "browser.fill_secret",
      "browser.downloads",
      "browser.close",
      "browser.profiles.list",
      "browser.profile.delete",
    ]) {
      expect(opHubDeadlineMs(method)).toBeGreaterThan(groupBound);
      expect(opHubDeadlineMs(method)).toBeLessThan(opClientDeadlineMs(method));
    }
  });
});

// ---------------------------------------------------------------------------
// 0.9.19: op capture budgets for drag and reload. The included-snapshot
// capture owns a 60 s overall bound that could outlive the 30 s navigator op
// bound; for a drag act op and for reload the capture phase gets only the
// REMAINING op budget (ACT_TIMEOUT_MS from act entry / NAVIGATE_TIMEOUT_MS
// from reload entry) and degrades to structured omission markers on
// exhaustion instead of hanging past the outer deadline. These tests shrink
// the budget through the setOpCaptureBudgetMsForTests seam and use
// NEVER-RESOLVING captures to prove the op returns with omission markers
// within the outer deadline.
// ---------------------------------------------------------------------------

let act: SessionService["act"];
let closeSession: SessionService["closeSession"];
let configureBrowserLaunch: SessionService["configureBrowserLaunch"];
let killAll: SessionService["killAll"];
let openSession: SessionService["openSession"];
let reload: SessionService["reload"];
let sessionCount: SessionService["sessionCount"];

function useService(next: SessionService): void {
  ({ act, closeSession, configureBrowserLaunch, killAll, openSession, reload, sessionCount } =
    next);
}

const hasOpenssl = Bun.which("openssl") !== null;

const TOKEN = "a".repeat(64);
const BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";
const SESSION = "bs_deadlines-test";

let dir: string;
let ingress: EgressIngress;

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for these tests");
  dir = mkdtempSync(join(tmpdir(), "muzzle-navigator-deadlines-"));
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

afterEach(async () => {
  await killAll().catch(() => {});
  configureBrowserLaunch({});
  setOpCaptureBudgetMsForTests(null);
});

afterAll(async () => {
  await ingress.stop().catch(() => {});
  rmSync(dir, { recursive: true, force: true });
});

function openInput(overrides: Record<string, unknown> = {}) {
  return {
    sessionId: SESSION,
    exclaveId: "ex_deadlines-test",
    token: TOKEN,
    grantExpiresAt: Date.now() + 60_000,
    hubBootId: BOOT_ID,
    maxResultBytes: 100_000,
    ...overrides,
  };
}

const budgetSpec = (overrides: Partial<TicketPageSpec> = {}): TicketPageSpec => ({
  url: "https://example.com/",
  title: "Fake",
  snapshotText: '- heading "Fake"',
  frames: [
    {
      url: "https://example.com/",
      fields: [
        {
          id: "src",
          matches: [],
          tag: "div",
          ref: "e1",
          box: { x: 10, y: 10, width: 100, height: 20 },
        },
      ],
    },
  ],
  ...overrides,
});

/**
 * 0.9.21: the fused snapshot prep phase calls page.mainFrame() and
 * identity-compares frame === mainFrame to set the prep request's
 * isMainFrame. The shared fake-browser harness predates that call, so patch
 * mainFrame onto its pages from THIS file (test/fake-browser.ts is migrated
 * separately; the guard keeps this a no-op once the harness gains
 * mainFrame). The patch returns the SAME wrapper identity page.frames()
 * yields for the main frame — the fake caches one wrapper per frame and
 * index 0 is the main frame by construction, so the production
 * identity comparison holds. The frame evaluates still run the REAL
 * snapshotPrepOp inside the harness's vm contexts (its fake document
 * already carries title/body/querySelector/querySelectorAll/
 * documentElement/designMode/childNodes), so the fused op flow is exercised
 * for real, not stubbed.
 */
const patchMainFrame = (pageRt: PageRuntime): void => {
  const page = pageRt.page;
  if (typeof page.mainFrame === "function") return;
  page.mainFrame = () => {
    const frame = page.frames()[0];
    if (frame === undefined) throw new Error("fake page has no main frame");
    return frame;
  };
};

const makeSession = async (pageSpec: TicketPageSpec) => {
  const harness = makeHarness(pageSpec);
  patchMainFrame(harness.mainPage);
  const openPopup = harness.openPopup;
  harness.openPopup = (popupSpec) => {
    const popupRt = openPopup(popupSpec);
    patchMainFrame(popupRt);
    return popupRt;
  };
  configureBrowserLaunch({ launcher: async () => harness.browser });
  await openSession(openInput());
  return harness;
};

describe("0.9.19 op capture budgets (drag act / reload)", () => {
  test("a drag op with a never-resolving included snapshot returns with snapshotOmitted within the op budget", async () => {
    await makeSession(budgetSpec({ hangAriaSnapshot: true }));
    setOpCaptureBudgetMsForTests(300);
    try {
      const started = Date.now();
      const result = await act(SESSION, {
        action: "drag",
        from: { ref: "e1" },
        to: { x: 700, y: 500 },
        includeSnapshot: true,
      });
      const elapsed = Date.now() - started;
      // The drag itself succeeded; the wedged capture degraded to a
      // structured omission instead of hanging for the 60 s capture bound.
      expect(result.ok).toBe(true);
      expect(result.snapshot).toBeUndefined();
      expect(result.snapshotOmitted).toBe("snapshot_timeout");
      // The budget wait actually happened (~300 ms) and the op returned far
      // inside the 30 s op bound / 60 s capture bound.
      expect(elapsed).toBeGreaterThanOrEqual(250);
      expect(elapsed).toBeLessThan(10_000);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a drag op with a never-resolving inline capture returns with screenshotOmitted within the op budget", async () => {
    await makeSession(budgetSpec({ screenshotBody: () => new Promise<Buffer>(() => {}) }));
    setOpCaptureBudgetMsForTests(400);
    try {
      const started = Date.now();
      const result = await act(SESSION, {
        action: "drag",
        from: { ref: "e1" },
        to: { x: 700, y: 500 },
        includeScreenshot: true,
      });
      const elapsed = Date.now() - started;
      expect(result.ok).toBe(true);
      expect(result.screenshot).toBeUndefined();
      expect(result.screenshotOmitted).toBe("screenshot_timeout");
      expect(elapsed).toBeGreaterThanOrEqual(350);
      expect(elapsed).toBeLessThan(10_000);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a reload with never-resolving captures returns with omission markers within the op budget", async () => {
    await makeSession(
      budgetSpec({
        hangAriaSnapshot: true,
        screenshotBody: () => new Promise<Buffer>(() => {}),
      }),
    );
    setOpCaptureBudgetMsForTests(300);
    try {
      const started = Date.now();
      const result = await reload(SESSION, { includeSnapshot: true, includeScreenshot: true });
      const elapsed = Date.now() - started;
      // The reload itself succeeded; both wedged captures degraded to
      // structured omissions instead of outliving the op deadline.
      expect(result.url).toBe("https://example.com/");
      expect(result.snapshot).toBeUndefined();
      expect(result.snapshotOmitted).toBe("snapshot_timeout");
      expect(result.screenshot).toBeUndefined();
      expect(result.screenshotOmitted).toBe("screenshot_timeout");
      expect(elapsed).toBeGreaterThanOrEqual(250);
      expect(elapsed).toBeLessThan(10_000);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a non-drag act op keeps the standalone capture bounds (no op budget threaded)", async () => {
    // Defense of the "keep existing behavior for non-drag actions" rule: a
    // click_at op with a slow-but-resolving capture still succeeds even when
    // the (unset) op budget would have exhausted — the capture bound is the
    // standalone snapshotOverallTimeoutMs, not an op deadline.
    await makeSession(budgetSpec({ ariaSnapshotDelayMs: 150 }));
    try {
      const result = await act(SESSION, {
        action: "click_at",
        x: 10,
        y: 10,
        includeSnapshot: true,
      });
      expect(result.ok).toBe(true);
      expect(result.snapshot).toBe('- heading "Fake"');
      expect(result.snapshotOmitted).toBeUndefined();
    } finally {
      await closeSession(SESSION);
    }
  });
});
