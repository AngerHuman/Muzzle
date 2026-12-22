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
 *   — the per-session Xvfb display) and the sanitized launcher-failure path.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Browser, BrowserContext, Page } from "playwright-core";
import { EgressIngress } from "./egress-ingress";
import {
  type CamoucatLaunchOptions,
  closeSession,
  configureBrowserLaunch,
  killAll,
  NavigatorError,
  openSession,
  revokeStaleHubSessions,
  screenshot,
  screenshotBase64Limit,
  sessionCount,
  setEgressIngress,
  snapshot,
  snapshotByteLimit,
} from "./sessions";

const hasOpenssl = Bun.which("openssl") !== null;

const TOKEN = "a".repeat(64);
const BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";

let dir: string;
let ingress: EgressIngress;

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
  setEgressIngress(ingress);
});

afterEach(async () => {
  await killAll().catch(() => {});
  configureBrowserLaunch({});
});

afterAll(async () => {
  setEgressIngress(null);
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

function makeFakeBrowser(controls: FakeBrowserControls): Browser {
  const frame = {
    evaluate: async () => false, // no contenteditable content
  };
  const page = {
    frames: () => [frame],
    locator: () => ({
      ariaSnapshot: async () => controls.snapshotText,
    }),
    screenshot: async () => Buffer.alloc(controls.screenshotBytes, 0xab),
    viewportSize: () => ({ width: 1280, height: 720 }),
    setViewportSize: async () => {},
    url: () => "https://example.com/",
    title: async () => "Fake",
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
    allowlist: ["example.com"],
    allowedPorts: [443],
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Per-result size budget (s8)
// ---------------------------------------------------------------------------

describe("per-result size budget", () => {
  test("limit helpers clamp to the absolute caps", () => {
    expect(snapshotByteLimit(100)).toBe(100);
    expect(snapshotByteLimit(10 * 1024 * 1024)).toBe(1024 * 1024);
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
      const out = await snapshot("bs_open-test-1");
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
// Launch options passed to the Camoucat launcher (virtual-display spike)
// ---------------------------------------------------------------------------

describe("browser launch options", () => {
  test('openSession launches with headless: "virtual" (per-session Xvfb)', async () => {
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
      // The rest of the launch contract is unchanged: per-session loopback
      // proxy with random credentials, no geoip, WebRTC blocked.
      expect(options.geoip).toBe(false);
      expect(options.block_webrtc).toBe(true);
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
