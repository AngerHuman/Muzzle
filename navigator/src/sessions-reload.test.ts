/**
 * 0.9.19 navigator reload runtime tests (browser.reload) plus the
 * screenshot scale:"css" contract.
 *
 * Covers:
 * - reload success returns the NavigateResult shape (url/title/challenge/
 *   httpStatus) and forwards waitUntil to page.reload;
 * - a non-HTTPS current document (about:blank, http:) is refused with
 *   not_allowed BEFORE page.reload is ever called;
 * - error mapping: a Playwright-native timeout -> reload_timeout without
 *   taint; a wedged backstop -> reload_timeout WITH taint; any other
 *   failure -> sanitized reload_failed without taint;
 * - capture problems degrade to omission markers, never fail the reload;
 * - an included snapshot rides in the reload result on success;
 * - scale:"css" is passed on every capture path (legacy base64 screenshot,
 *   screenshot artifact, inline capture) so 1 screenshot pixel = 1 CSS
 *   pixel at any DPR.
 *
 * Uses the shared fake-browser harness (../test/fake-browser) against a real
 * egress ingress and loopback proxy — the same pattern as
 * sessions-tickets.test.ts.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { makeHarness, type TicketPageSpec } from "../test/fake-browser";
import { ArtifactStore } from "./artifact-store";
import { EgressIngress } from "./egress-ingress";
import { SessionService } from "./session-service";
import {
  NAVIGATE_TIMEOUT_MS,
  NavigatorError,
  setNavigateBackstopMsForTests,
  setSnapshotOverallTimeoutMsForTests,
} from "./sessions";

// ---------------------------------------------------------------------------
// SessionService wiring (same pattern as sessions-tickets.test.ts; a real
// ArtifactStore is injected so the screenshotArtifact capture path runs)
// ---------------------------------------------------------------------------

let act: SessionService["act"];
let closeSession: SessionService["closeSession"];
let configureBrowserLaunch: SessionService["configureBrowserLaunch"];
let killAll: SessionService["killAll"];
let openSession: SessionService["openSession"];
let reload: SessionService["reload"];
let screenshot: SessionService["screenshot"];
let screenshotArtifact: SessionService["screenshotArtifact"];
let sessionCount: SessionService["sessionCount"];

function useService(next: SessionService): void {
  ({
    act,
    closeSession,
    configureBrowserLaunch,
    killAll,
    openSession,
    reload,
    screenshot,
    screenshotArtifact,
    sessionCount,
  } = next);
}

const hasOpenssl = Bun.which("openssl") !== null;

const TOKEN = "a".repeat(64);
const BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";
const SESSION = "bs_reload-test";

let dir: string;
let ingress: EgressIngress;

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for these tests");
  dir = mkdtempSync(join(tmpdir(), "muzzle-navigator-reload-"));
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
    new SessionService({
      egressIngress: ingress,
      artifactStore: new ArtifactStore(),
      profileStore: null,
    }),
  );
});

afterEach(async () => {
  await killAll().catch(() => {});
  configureBrowserLaunch({});
  setNavigateBackstopMsForTests(null);
  setSnapshotOverallTimeoutMsForTests(null);
});

afterAll(async () => {
  await ingress.stop().catch(() => {});
  rmSync(dir, { recursive: true, force: true });
});

function openInput(overrides: Record<string, unknown> = {}) {
  return {
    sessionId: SESSION,
    exclaveId: "ex_reload-test",
    token: TOKEN,
    grantExpiresAt: Date.now() + 60_000,
    hubBootId: BOOT_ID,
    maxResultBytes: 100_000,
    ...overrides,
  };
}

const reloadSpec = (overrides: Partial<TicketPageSpec> = {}): TicketPageSpec => ({
  url: "https://example.com/",
  title: "Fake",
  snapshotText: '- heading "Fake"',
  frames: [{ url: "https://example.com/", fields: [] }],
  ...overrides,
});

// ---------------------------------------------------------------------------
// 0.9.21 fused snapshot cycle: the prep phase identity-compares every frame
// against page.mainFrame() to set isMainFrame on the fused prep request. The
// shared fake-browser harness predates that call, so each fake page gets a
// mainFrame() returning the same cached wrapper page.frames()[0] yields
// (frame wrappers are cached per frame, so the identity comparison holds).
// Defensive no-op once the harness grows its own mainFrame.
// ---------------------------------------------------------------------------
function patchMainFrame(page: unknown): void {
  const p = page as { mainFrame?: unknown; frames: () => unknown[] };
  if (typeof p.mainFrame !== "function") {
    p.mainFrame = () => p.frames()[0];
  }
}

const makeSession = async (pageSpec: TicketPageSpec) => {
  const harness = makeHarness(pageSpec);
  patchMainFrame(harness.mainPage.page);
  const openPopup = harness.openPopup;
  harness.openPopup = (popupSpec: TicketPageSpec) => {
    const popupRt = openPopup(popupSpec);
    patchMainFrame(popupRt.page);
    return popupRt;
  };
  configureBrowserLaunch({ launcher: async () => harness.browser });
  await openSession(openInput());
  return harness;
};

describe("0.9.19 reload: success shape and option forwarding", () => {
  test("reload returns the NavigateResult shape and calls page.reload with the fixed timeout", async () => {
    const harness = await makeSession(
      reloadSpec({
        reloadBody: () => ({
          status: () => 200,
          url: () => "https://example.com/",
        }),
      }),
    );
    try {
      const result = await reload(SESSION);
      expect(result.url).toBe("https://example.com/");
      expect(result.title).toBe("Fake");
      expect(result.challenge).toEqual({ detected: false, kind: null });
      expect(result.httpStatus).toBe(200);
      expect(result.snapshot).toBeUndefined();
      expect(result.screenshot).toBeUndefined();
      expect(harness.state.reloadOptions).toEqual([
        { timeout: NAVIGATE_TIMEOUT_MS, waitUntil: "load" },
      ]);
      // Reload is NOT a goto: no navigation to a URL happened.
      expect(harness.state.gotoOptions).toEqual([]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("waitUntil is forwarded to page.reload", async () => {
    const harness = await makeSession(reloadSpec());
    try {
      await reload(SESSION, { waitUntil: "domcontentloaded" });
      expect(harness.state.reloadOptions).toEqual([
        { timeout: NAVIGATE_TIMEOUT_MS, waitUntil: "domcontentloaded" },
      ]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an included snapshot rides in the reload result on success", async () => {
    const harness = await makeSession(reloadSpec());
    try {
      const result = await reload(SESSION, { includeSnapshot: true });
      expect(result.snapshot).toBe('- heading "Fake"');
      expect(result.snapshotOmitted).toBeUndefined();
      expect(harness.state.reloadOptions.length).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });
});

describe("0.9.19 reload: non-HTTPS current document refused before reloading", () => {
  test("about:blank is refused with not_allowed and page.reload is never called", async () => {
    const harness = await makeSession(reloadSpec({ url: "about:blank" }));
    try {
      const err = await reload(SESSION).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("not_allowed");
      expect(harness.state.reloadOptions).toEqual([]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an http: document is refused with not_allowed and page.reload is never called", async () => {
    const harness = await makeSession(
      reloadSpec({
        url: "http://example.com/",
        frames: [{ url: "http://example.com/", fields: [] }],
      }),
    );
    try {
      const err = await reload(SESSION).catch((e: unknown) => e);
      expect((err as NavigatorError).code).toBe("not_allowed");
      expect(harness.state.reloadOptions).toEqual([]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });
});

describe("0.9.19 reload: error code mapping", () => {
  test("a Playwright-native timeout maps to reload_timeout WITHOUT tainting", async () => {
    const timeoutError = Object.assign(new Error("Timeout 30000ms exceeded"), {
      name: "TimeoutError",
    });
    await makeSession(
      reloadSpec({
        reloadBody: () => {
          throw timeoutError;
        },
      }),
    );
    try {
      const err = await reload(SESSION).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("reload_timeout");
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a wedged reload hits the backstop: reload_timeout AND taint", async () => {
    await makeSession(reloadSpec({ reloadBody: () => new Promise(() => {}) }));
    setNavigateBackstopMsForTests(100);
    try {
      const err = await reload(SESSION).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("reload_timeout");
      expect(sessionCount()).toBe(0);
    } finally {
      await closeSession(SESSION).catch(() => {});
    }
  });

  test("any other failure maps to a sanitized reload_failed WITHOUT tainting", async () => {
    await makeSession(
      reloadSpec({
        reloadBody: () => {
          throw new Error("raw engine detail that must not leak");
        },
      }),
    );
    try {
      const err = await reload(SESSION).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("reload_failed");
      expect((err as NavigatorError).message).toBe("reload failed");
      expect((err as NavigatorError).message).not.toContain("raw engine detail");
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });
});

describe("0.9.19 reload: capture problems degrade to omission markers", () => {
  test("a failed inline capture never fails the reload", async () => {
    await makeSession(
      reloadSpec({
        screenshotBody: () => {
          throw new Error("capture exploded");
        },
      }),
    );
    try {
      const result = await reload(SESSION, { includeScreenshot: true });
      expect(result.url).toBe("https://example.com/");
      expect(result.screenshot).toBeUndefined();
      expect(result.screenshotOmitted).toBeDefined();
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a wedged included snapshot degrades to snapshotOmitted, never fails the reload", async () => {
    await makeSession(reloadSpec({ hangAriaSnapshot: true }));
    setSnapshotOverallTimeoutMsForTests(100);
    try {
      const result = await reload(SESSION, { includeSnapshot: true });
      expect(result.url).toBe("https://example.com/");
      expect(result.snapshot).toBeUndefined();
      expect(result.snapshotOmitted).toBe("snapshot_timeout");
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });
});

describe("0.9.19 screenshot scale: css on every capture path", () => {
  test("the legacy base64 screenshot passes scale css", async () => {
    const harness = await makeSession(reloadSpec());
    try {
      const result = await screenshot(SESSION);
      expect(result.mimeType).toBe("image/jpeg");
      const options = harness.state.screenshotOptions.at(-1);
      expect(options?.scale).toBe("css");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("the screenshot artifact path passes scale css", async () => {
    const harness = await makeSession(reloadSpec());
    try {
      const { artifact } = await screenshotArtifact(SESSION);
      expect(artifact.mimeType).toBe("image/jpeg");
      const options = harness.state.screenshotOptions.at(-1);
      expect(options?.scale).toBe("css");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("the inline capture path (reload includeScreenshot) passes scale css", async () => {
    const harness = await makeSession(reloadSpec());
    try {
      const result = await reload(SESSION, { includeScreenshot: true });
      expect(result.screenshot?.mimeType).toBe("image/jpeg");
      expect(harness.state.screenshotOptions.length).toBeGreaterThan(0);
      for (const options of harness.state.screenshotOptions) {
        expect(options.scale).toBe("css");
      }
    } finally {
      await closeSession(SESSION);
    }
  });

  test("the inline capture path (act includeScreenshot) passes scale css", async () => {
    const harness = await makeSession(reloadSpec());
    try {
      const result = await act(SESSION, {
        action: "click_at",
        x: 10,
        y: 10,
        includeScreenshot: true,
      });
      expect(result.ok).toBe(true);
      expect(result.screenshot?.mimeType).toBe("image/jpeg");
      expect(harness.state.screenshotOptions.length).toBeGreaterThan(0);
      for (const options of harness.state.screenshotOptions) {
        expect(options.scale).toBe("css");
      }
    } finally {
      await closeSession(SESSION);
    }
  });
});
