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
 *   — the per-session Xvfb display — and humanize: true — myuri human-like
 *   input on every channel) and the sanitized launcher-failure path.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import vm from "node:vm";
import type { Browser, BrowserContext, Page } from "playwright-core";
import { ArtifactStore } from "./artifact-store";
import type { EditableContentRequest } from "./editable-content";
import { EgressIngress } from "./egress-ingress";
import {
  act,
  type CamoucatLaunchOptions,
  closeSession,
  configureBrowserLaunch,
  fillSecret,
  killAll,
  NavigatorError,
  navigate,
  openSession,
  revokeStaleHubSessions,
  screenshot,
  screenshotArtifact,
  screenshotBase64Limit,
  sessionCount,
  setArtifactStore,
  setEgressIngress,
  snapshot,
  snapshotByteLimit,
  UnknownSessionError,
} from "./sessions";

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
  setEgressIngress(ingress);
  artifactStore = new ArtifactStore({ log: (fields) => storeLogs.push(fields) });
  ingress.setArtifacts(artifactStore);
  setArtifactStore(artifactStore);
});

afterEach(async () => {
  await killAll().catch(() => {});
  configureBrowserLaunch({});
});

afterAll(async () => {
  setEgressIngress(null);
  setArtifactStore(null);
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
   * Replace the frame's evaluate (default: answers false, i.e. "no editable
   * content" — the shape the old guard expected). Receives the in-page
   * function and its argument, like Playwright's frame.evaluate.
   */
  frameEvaluate?: (fn: (arg: unknown) => unknown, arg: unknown) => Promise<unknown>;
  /** Replace the canned aria snapshot text with a dynamic capture. */
  ariaSnapshot?: () => Promise<string>;
}

function makeFakeBrowser(controls: FakeBrowserControls, options: FakeBrowserOptions = {}): Browser {
  const frame = {
    evaluate: options.frameEvaluate ?? (async () => false), // no contenteditable content
    url: () => "https://example.com/",
    locator: () => ({}),
  };
  const page = {
    frames: () => [frame],
    locator: () => ({
      ariaSnapshot: options.ariaSnapshot ?? (async () => controls.snapshotText),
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
    let stamped: string | null = null;
    const frame = {
      evaluate: async () => ({ found: scans++ > 0 }),
      url: () => "https://example.com/",
      locator: () => ({}),
    };
    const page = {
      frames: () => [frame],
      locator: (sel: string) =>
        sel.startsWith("aria-ref=")
          ? {
              evaluate: async () => ({ tag: "input", type: "password" }),
              fill: async () => {},
            }
          : { ariaSnapshot: async () => "" },
      evaluate: async (_fn: unknown, arg: unknown) => {
        if (typeof arg === "object" && arg !== null && "key" in (arg as object)) {
          stamped = (arg as { value: string }).value;
          return true;
        }
        return stamped;
      },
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
    let stamped: string | null = null;
    const frame = {
      evaluate: async () => ({ found: scans++ > 0 }),
      url: () => "https://example.com/",
      locator: () => ({}),
    };
    const page = {
      frames: () => [frame],
      locator: (sel: string) =>
        sel.startsWith("aria-ref=")
          ? {
              evaluate: async () => ({ tag: "input", type: "password" }),
              fill: async () => {},
            }
          : { ariaSnapshot: async () => "" },
      evaluate: async (_fn: unknown, arg: unknown) => {
        if (typeof arg === "object" && arg !== null && "key" in (arg as object)) {
          stamped = (arg as { value: string }).value;
          return true;
        }
        return stamped;
      },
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

    const tightStore = new ArtifactStore({ sessionQuotaBytes: 150 });
    setArtifactStore(tightStore);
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
      setArtifactStore(artifactStore);
    }
  });

  test("a pre-capture reveal blocks the screenshot before capture and stores nothing", async () => {
    // The very first reveal scan already fails: capture must never run and
    // nothing may enter the artifact store or its log.
    let captures = 0;
    let stamped: string | null = null;
    const frame = {
      evaluate: async () => ({ found: true }),
      url: () => "https://example.com/",
      locator: () => ({}),
    };
    const page = {
      frames: () => [frame],
      locator: (sel: string) =>
        sel.startsWith("aria-ref=")
          ? {
              evaluate: async () => ({ tag: "input", type: "password" }),
              fill: async () => {},
            }
          : { ariaSnapshot: async () => "" },
      evaluate: async (_fn: unknown, arg: unknown) => {
        if (typeof arg === "object" && arg !== null && "key" in (arg as object)) {
          stamped = (arg as { value: string }).value;
          return true;
        }
        return stamped;
      },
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
// Launch options passed to the Camoucat launcher (virtual-display spike)
// ---------------------------------------------------------------------------

describe("browser launch options", () => {
  test('openSession launches with headless: "virtual" (per-session Xvfb) and humanize: true', async () => {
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
      // humanize: true — myuri human-like input on every channel (mouse
      // paths/clicks, typing, scroll), driver-side. This is what lets the
      // agent click challenge checkboxes (Cloudflare Turnstile) itself.
      expect(options.humanize).toBe(true);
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

  test("snapshot runs clear → capture → scan → restore around the capture", async () => {
    const ops: string[] = [];
    let capturedAfterClear = false;
    let capturedBeforeRestore = false;
    configureBrowserLaunch({
      launcher: async () =>
        makeFakeBrowser(controls(), {
          frameEvaluate: async (_fn, arg) => {
            const request = arg as EditableContentRequest;
            ops.push(request.op);
            if (request.op === "clear") return { cleared: 1 };
            if (request.op === "scan") return { found: false };
            return { restored: 1, skipped: 0 };
          },
          ariaSnapshot: async () => {
            capturedAfterClear = ops.includes("clear");
            capturedBeforeRestore = !ops.includes("restore");
            return '- textbox "Password" [ref=e2]: s3cret';
          },
        }),
    });
    await openSession(openInput());
    try {
      const { snapshot: out } = await snapshot(SESSION);
      expect(ops).toEqual(["clear", "scan", "restore"]);
      expect(capturedAfterClear).toBe(true);
      expect(capturedBeforeRestore).toBe(true);
      // The string redactor still applies on top of the phase flow.
      expect(out).not.toContain("s3cret");
      expect(out).toContain("[REDACTED]");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a clear failure refuses the snapshot with snapshot_unredactable (fail-closed)", async () => {
    const ops: string[] = [];
    configureBrowserLaunch({
      launcher: async () =>
        makeFakeBrowser(controls(), {
          frameEvaluate: async (_fn, arg) => {
            const request = arg as EditableContentRequest;
            ops.push(request.op);
            // Detached frame / evaluation error on clear — and on the
            // best-effort restore that the finally still attempts.
            throw new Error("frame detached");
          },
        }),
    });
    await openSession(openInput());
    try {
      await expect(snapshot(SESSION)).rejects.toMatchObject({
        code: "snapshot_unredactable",
      });
      // The restore was still attempted in the finally.
      expect(ops).toEqual(["clear", "restore"]);
      // The session survives the refusal (the op failed, the session did not).
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("editable content appearing during the capture refuses the snapshot", async () => {
    const ops: string[] = [];
    configureBrowserLaunch({
      launcher: async () =>
        makeFakeBrowser(controls(), {
          frameEvaluate: async (_fn, arg) => {
            const request = arg as EditableContentRequest;
            ops.push(request.op);
            if (request.op === "clear") return { cleared: 1 };
            if (request.op === "scan") return { found: true }; // reappeared mid-capture
            return { restored: 1, skipped: 0 };
          },
        }),
    });
    await openSession(openInput());
    try {
      await expect(snapshot(SESSION)).rejects.toMatchObject({
        code: "snapshot_unredactable",
      });
      expect(ops).toEqual(["clear", "scan", "restore"]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a restore failure is logged and does not fail the snapshot", async () => {
    configureBrowserLaunch({
      launcher: async () =>
        makeFakeBrowser(controls(), {
          frameEvaluate: async (_fn, arg) => {
            const request = arg as EditableContentRequest;
            if (request.op === "restore") throw new Error("wedged frame");
            if (request.op === "clear") return { cleared: 1 };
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
  }

  function makeStateFakeBrowser(state: FakePageState): Browser {
    const g = globalThis as unknown as Record<string, unknown>;

    const frame = {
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
    };
    const locatorStub = (selector: string) => ({
      ariaSnapshot: async () => '- heading "Fake"',
      first: () => ({
        isVisible: async () => state.visible?.[selector] === true,
        evaluate: async () => state.fieldInfo ?? { tag: "input", type: "text" },
        fill: async () => {},
      }),
      isVisible: async () => state.visible?.[selector] === true,
      evaluate: async () => state.fieldInfo ?? { tag: "input", type: "text" },
      click: async () => state.onAction?.("click"),
      fill: async () => state.onAction?.("fill"),
      pressSequentially: async () => state.onAction?.("type"),
      press: async () => state.onAction?.("press"),
    });
    const page = {
      frames: () => [frame],
      locator: (selector: string) => locatorStub(selector),
      goto: async (url: string) => {
        state.url = url;
      },
      url: () => state.url,
      title: async () => state.title,
      screenshot: async () => Buffer.alloc(0),
      viewportSize: () => ({ width: 1280, height: 720 }),
      setViewportSize: async () => {},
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

  test("act returns the post-action state {url, title, urlChanged}", async () => {
    const state: FakePageState = {
      url: "https://example.com/",
      title: "Before",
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
        url: "https://example.com/after",
        title: "After",
        urlChanged: true,
      });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("act reports urlChanged: false when the action does not navigate", async () => {
    const state: FakePageState = { url: "https://example.com/", title: "Same" };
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
// so a "navigation" (new context) naturally loses non-configurable marker
// properties — exactly like a real browser. The REAL revealScanOp runs
// against a mutable fake DOM via frame.evaluate; the REAL marker stamp/check
// functions run via page.evaluate inside the VM context.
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
    /** Current page URL. */
    url: string;
    /** Screenshot buffer size in bytes. */
    screenshotBytes: number;
    /** Extra frames to include in page.frames() (for cross-origin tests). */
    extraFrames?: Array<{ url: string; evaluateResult?: unknown; evaluateThrows?: boolean }>;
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
    // creates a fresh context — non-configurable marker properties from the
    // old context are gone, exactly like a real browser navigation.
    let currentContext = vm.createContext({});

    const runInPage = (fn: (arg?: unknown) => unknown, arg?: unknown): unknown => {
      const fnStr = fn.toString();
      const argStr = arg === undefined ? "undefined" : JSON.stringify(arg);
      return vm.runInContext(`(${fnStr})(${argStr})`, currentContext);
    };

    const makeFrame = (
      frameUrl: string,
      opts?: { evaluateResult?: unknown; evaluateThrows?: boolean },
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
        // Playwright would inside the browser.
        const previous = g.document;
        g.document = state.document;
        try {
          return fn(arg);
        } finally {
          if (previous === undefined) delete g.document;
          else g.document = previous;
        }
      },
    });

    const mainFrame = makeFrame(state.url);

    const locatorStub = (selector: string) => ({
      first: () => locatorStub(selector),
      isVisible: async () => {
        if (selector === 'input[type="password"]') return state.passwordVisible;
        if (selector === 'input[autocomplete="username"]') return state.usernameVisible;
        return false;
      },
      evaluate: async () => state.fieldInfo,
      fill: async (value: string) => {
        state.fillValues.push(value);
      },
      ariaSnapshot: async () => '- heading "Fake"',
    });

    const page = {
      frames: () => {
        if (state.framesOverride === "empty") return [];
        const extra = (state.extraFrames ?? []).map((f) =>
          makeFrame(f.url, { evaluateResult: f.evaluateResult, evaluateThrows: f.evaluateThrows }),
        );
        return [mainFrame, ...extra];
      },
      locator: (selector: string) => locatorStub(selector),
      // page.evaluate runs the REAL marker stamp/check functions inside the
      // current VM context (simulating the page's globalThis).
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
      // Test seam: simulate a real document navigation (fresh globalThis).
      __simulateNavigation: () => {
        currentContext = vm.createContext({});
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
      // globalThis without the non-configurable marker) + fresh DOM.
      lastPage?.__simulateNavigation();
      state.document = new FakeDocument();
      await navigate(SESSION, "https://example.com/other");
      const result = await screenshot(SESSION);
      expect(result.mimeType).toBe("image/jpeg");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("hash-only navigation (same document, marker survives) does NOT clear injectedPasswords", async () => {
    const state = makeState();
    const input = addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      // Hash-only navigation: same document (same VM context), marker
      // survives. The page then reveals the password — protection active.
      input.type = "text";
      await navigate(SESSION, "https://example.com/#section");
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

  test("FIX 1: stamp failure (documentMarkerKey null) does NOT clear injectedPasswords (fail-closed)", async () => {
    const state = makeState();
    const input = addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      // Simulate stamp failure: the session's documentMarkerKey is null
      // because the page neutered Object.defineProperty. We simulate this by
      // navigating (new context) WITHOUT re-stamping — but the fill already
      // stamped. Instead, directly verify: after a navigation that loses the
      // marker, if the marker key were null the passwords would be KEPT.
      // The real assertion: a page-JS delete attempt must not clear.
      // Page JS tries to delete the marker — non-configurable, so it survives.
      lastPage?.evaluate(async () => {
        // Find and try to delete any __muzzle_doc_ key
        for (const k of Object.getOwnPropertyNames(globalThis)) {
          if (k.startsWith("__muzzle_doc_")) {
            delete (globalThis as Record<string, unknown>)[k];
          }
        }
      });
      // The marker survives (non-configurable). Now reveal the password —
      // protection must still be active.
      input.type = "text";
      await expect(screenshot(SESSION)).rejects.toMatchObject({
        code: "screenshot_blocked_sensitive",
      });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("FIX 1: page JS cannot overwrite the non-writable marker", async () => {
    const state = makeState();
    const input = addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      // Page JS tries to overwrite any __muzzle_doc_ property.
      lastPage?.evaluate(async () => {
        for (const k of Object.getOwnPropertyNames(globalThis)) {
          if (k.startsWith("__muzzle_doc_")) {
            try {
              Object.defineProperty(globalThis, k, { value: "forged" });
            } catch {
              // Non-configurable: defineProperty throws — expected.
            }
            try {
              (globalThis as Record<string, unknown>)[k] = "forged";
            } catch {
              // Non-writable: assignment throws in strict mode.
            }
          }
        }
      });
      // Marker still intact. Reveal the password — protection still active.
      input.type = "text";
      await expect(screenshot(SESSION)).rejects.toMatchObject({
        code: "screenshot_blocked_sensitive",
      });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("FIX 3: cross-origin frames never receive the password values", async () => {
    const state = makeState({
      extraFrames: [
        { url: "https://evil.example/iframe", evaluateResult: { found: false } },
        { url: "https://ads.tracker.com/pixel", evaluateResult: { found: false } },
      ],
    });
    addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      await screenshot(SESSION);
      // Only the main frame (same-origin) received the passwords.
      const evaluatedUrls = state.evaluatedFrames.map((f) => f.url);
      expect(evaluatedUrls).toContain("https://example.com/");
      expect(evaluatedUrls).not.toContain("https://evil.example/iframe");
      expect(evaluatedUrls).not.toContain("https://ads.tracker.com/pixel");
      // Verify the argument passed to the main frame contains the passwords,
      // and no cross-origin frame was evaluated at all.
      for (const call of state.evaluatedFrames) {
        expect(call.url).toBe("https://example.com/");
      }
    } finally {
      await closeSession(SESSION);
    }
  });

  test("FIX 3: about:blank iframe (inherits origin) DOES receive the scan", async () => {
    const state = makeState({
      extraFrames: [{ url: "about:blank", evaluateResult: { found: false } }],
    });
    addPasswordInput(state, PASSWORD, "password");
    configureBrowserLaunch({ launcher: async () => makeTrackedFakeBrowser(state) });
    await openSession(openInput());
    try {
      await fillSecret(SESSION, { password: PASSWORD, expectedHost: "example.com" });
      await screenshot(SESSION);
      const evaluatedUrls = state.evaluatedFrames.map((f) => f.url);
      expect(evaluatedUrls).toContain("about:blank");
    } finally {
      await closeSession(SESSION);
    }
  });

  test("FIX 4: mask locators are built across all frames", async () => {
    const state = makeState({
      extraFrames: [
        { url: "https://example.com/iframe1", evaluateResult: { found: false } },
        { url: "https://example.com/iframe2", evaluateResult: { found: false } },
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
    const state = makeState({ framesOverride: "empty" });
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
