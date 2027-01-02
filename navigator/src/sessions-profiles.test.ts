/**
 * Phase 1 persistent-profile session tests (navigator side): openSession with
 * a profileId stages the saved profile and launches a PERSISTENT context
 * (persistent_context / user_data_dir / fingerprint launch options), a normal
 * close commits the staging dir back to the saved profile (profileSaved),
 * every forced path discards it, and corrupt / version-mismatched / symlinked
 * profiles fail closed with profile_unrestorable.
 *
 * Uses the configureBrowserLaunch launcher seam with a fake persistent
 * browser, a real egress ingress and a real ProfileStore on a tmp dir.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import fs, { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Browser, BrowserContext, Page } from "playwright-core";
import { ArtifactStore } from "./artifact-store";
import { EgressIngress } from "./egress-ingress";
import { detectHostOs, ProfileStore } from "./profile-store";
import { SessionService } from "./session-service";
import {
  type CamoucatLaunchOptions,
  HUMANIZE_SETTINGS,
  NavigatorError,
  setProfileFlushGraceMsForTest,
  setProfilePostUnloadSettleMsForTest,
} from "./sessions";

// ---------------------------------------------------------------------------
// SessionService wiring (ticket 6f274): the stateful session operations are
// bound instance properties of a constructor-injected SessionService. The
// file default service carries the live ingress + artifact store; each test
// re-points the shared bindings to a fresh service with its own ProfileStore
// (beforeEach) via useService().
// ---------------------------------------------------------------------------

let defaultService: SessionService;
let closeSession: SessionService["closeSession"];
let configureBrowserLaunch: SessionService["configureBrowserLaunch"];
let deleteSavedProfile: SessionService["deleteSavedProfile"];
let gcSavedProfiles: SessionService["gcSavedProfiles"];
let killAll: SessionService["killAll"];
let openSession: SessionService["openSession"];
let sessionCount: SessionService["sessionCount"];

function useService(next: SessionService): void {
  ({
    closeSession,
    configureBrowserLaunch,
    deleteSavedProfile,
    gcSavedProfiles,
    killAll,
    openSession,
    sessionCount,
  } = next);
}

const hasOpenssl = Bun.which("openssl") !== null;

const TOKEN = "a".repeat(64);
const BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";
const PROFILE_ID = "bp_test-profile-1";

/** The fake fpgen draw every new profile gets in these tests. */
const FAKE_FINGERPRINT = {
  navigator: { userAgent: "Mozilla/5.0 (X11; Linux x86_64) Fake/1.0" },
  screen: { width: 1920, height: 1080 },
};

let dir: string;
let ingress: EgressIngress;
let artifactStore: ArtifactStore;
let profilesDir: string;
let store: ProfileStore;

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for these tests");
  dir = mkdtempSync(join(tmpdir(), "muzzle-navigator-profiles-"));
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
  artifactStore = new ArtifactStore({ log: () => {} });
  ingress.setArtifacts(artifactStore);
  defaultService = new SessionService({
    egressIngress: ingress,
    artifactStore,
    profileStore: null,
  });
  useService(defaultService);
});

beforeEach(() => {
  // A fresh profile volume per test. The fingerprint generator is faked:
  // tests must never load the real camoucore fpgen draw (hermetic).
  profilesDir = mkdtempSync(join(tmpdir(), "muzzle-profiles-volume-"));
  store = new ProfileStore({
    rootDir: profilesDir,
    browserVersion: "test-browser-1",
    generateFingerprint: () => FAKE_FINGERPRINT,
  });
  useService(new SessionService({ egressIngress: ingress, artifactStore, profileStore: store }));
  // The production flush grace (6 s, round-4 finding 1) would slow every
  // save-path close past the test timeout; existing tests run with the grace
  // disabled and the dedicated grace tests set their own short override.
  setProfileFlushGraceMsForTest(0);
  // Same for the 0.9.22 post-unload settle (6 s production): disabled here,
  // the dedicated settle tests set their own short override.
  setProfilePostUnloadSettleMsForTest(0);
});

afterEach(async () => {
  await killAll().catch(() => {});
  configureBrowserLaunch({});
  useService(defaultService);
  setProfileFlushGraceMsForTest(null);
  setProfilePostUnloadSettleMsForTest(null);
  rmSync(profilesDir, { recursive: true, force: true });
});

afterAll(async () => {
  artifactStore.wipeAll();
  await ingress.stop().catch(() => {});
  rmSync(dir, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// Fake browser surface — mirrors the REAL camoucore return shapes:
// Camoucat({persistent_context: true}) resolves to the BrowserContext
// DIRECTLY (no .contexts()/.newContext() on it); a normal launch resolves to
// a Browser. Mocking a Browser for the persistent path is what masked the
// contexts()[0] TypeError in review round 1.
// ---------------------------------------------------------------------------

interface FakeControls {
  browserClosed: boolean;
  contextClosed: boolean;
  /** When true, the fake context's close() rejects (fix-4 regression seam). */
  failContextClose?: boolean;
  /** Files the fake "browser" writes into the user_data_dir at launch. */
  writeOnLaunch?: (userDataDir: string) => void;
  /** URLs the fake pages were navigated to (0.9.22 flush seam). */
  pageGotos?: string[];
  /** Ordered teardown events ("page.goto" / "context.close") for order asserts. */
  events?: string[];
  /** When true, the fake page's goto() rejects (fail-safe seam). */
  failPageGoto?: boolean;
  /** When true, the fake page's goto() never resolves (wedged-page seam). */
  wedgePageGoto?: boolean;
  /** Delay before the fake page's goto() resolves (mid-flush revocation seam). */
  pageGotoDelayMs?: number;
  /** When true, the fake context reports NO open pages (no-pages seam). */
  noPages?: boolean;
}

interface CapturedLaunch {
  options: CamoucatLaunchOptions | null;
}

function makeFakePage(controls: FakeControls): Page {
  return {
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
    goto: async (url: string) => {
      controls.pageGotos?.push(url);
      controls.events?.push("page.goto");
      if (controls.failPageGoto === true) {
        throw new Error("fake page goto failure");
      }
      if (controls.pageGotoDelayMs !== undefined) {
        await sleep(controls.pageGotoDelayMs);
      }
      if (controls.wedgePageGoto === true) {
        // Never resolves — the flush's total bound must fire.
        await new Promise(() => {});
      }
      return null;
    },
  } as unknown as Page;
}

function makeFakeContext(controls: FakeControls): BrowserContext {
  const page = makeFakePage(controls);
  return {
    newPage: async () => page,
    pages: () => (controls.noPages === true ? [] : [page]),
    close: async () => {
      controls.events?.push("context.close");
      if (controls.failContextClose === true) {
        throw new Error("fake context close failure");
      }
      controls.contextClosed = true;
    },
  } as unknown as BrowserContext;
}

function makeFakeBrowser(controls: FakeControls): Browser {
  const context = makeFakeContext(controls);
  return {
    contexts: () => [context],
    newContext: async () => context,
    close: async () => {
      controls.browserClosed = true;
    },
  } as unknown as Browser;
}

/**
 * Configures the launcher seam; returns the captured launch options. The fake
 * returns the handle shape camoucore really returns for the given options:
 * the context itself for persistent_context, a Browser otherwise.
 */
function captureLaunch(controls: FakeControls): CapturedLaunch {
  const captured: CapturedLaunch = { options: null };
  configureBrowserLaunch({
    launcher: async (options: CamoucatLaunchOptions) => {
      captured.options = options;
      if (options.user_data_dir !== undefined && controls.writeOnLaunch !== undefined) {
        controls.writeOnLaunch(options.user_data_dir);
      }
      return options.persistent_context === true
        ? makeFakeContext(controls)
        : makeFakeBrowser(controls);
    },
  });
  return captured;
}

function openInput(overrides: Record<string, unknown> = {}) {
  return {
    sessionId: "bs_profile-test-1",
    exclaveId: "ex_profile-test-1",
    token: TOKEN,
    grantExpiresAt: Date.now() + 60_000,
    hubBootId: BOOT_ID,
    ...overrides,
  };
}

function savedProfileDir(profileId: string = PROFILE_ID): string {
  return join(profilesDir, profileId);
}

function stagingDir(sessionId: string): string {
  return join(profilesDir, ".staging", sessionId);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("persistent profile open (Phase 1)", () => {
  test("a profile open without a configured store fails closed with profile_storage_disabled", async () => {
    useService(new SessionService({ egressIngress: ingress, artifactStore, profileStore: null }));
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    captureLaunch(controls);
    await expect(openSession(openInput({ profileId: PROFILE_ID }))).rejects.toMatchObject({
      code: "profile_storage_disabled",
    });
    expect(sessionCount()).toBe(0);
    expect(controls.browserClosed).toBe(false);
  });

  test("a first open launches a persistent context at the staging dir with a fresh fingerprint", async () => {
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    const captured = captureLaunch(controls);
    const result = await openSession(openInput({ profileId: PROFILE_ID }));
    expect(result.profileStatus).toBe("created");
    const options = captured.options as CamoucatLaunchOptions;
    expect(options.persistent_context).toBe(true);
    expect(options.user_data_dir).toBe(stagingDir("bs_profile-test-1"));
    // The full fpgen object the store drew — not a partial { seed } placeholder.
    expect(options.fingerprint).toEqual(FAKE_FINGERPRINT);
    // Ephemeral launch options are untouched.
    expect(options.headless).toBe("virtual");
    expect(options.humanize).toEqual(HUMANIZE_SETTINGS);
    // The bundled-UBO exclusion rides the persistent launch too — both paths
    // go through the same launch call (see EXCLUDED_DEFAULT_ADDONS).
    expect(options.exclude_addons).toEqual(["UBO"]);
    // The host-OS pin rides the persistent launch too (camoucore ignores os
    // when the custom fingerprint is supplied — the fingerprint itself is
    // created/migrated host-consistent by ProfileStore.prepare).
    expect(options.os).toBe(detectHostOs());
    await closeSession("bs_profile-test-1", { saveProfile: false });
  });

  test("ignoreHTTPSErrors rides the persistent launch options (newContext is never called)", async () => {
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    const captured = captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID, ignoreHTTPSErrors: true }));
    const options = captured.options as CamoucatLaunchOptions;
    expect(options.ignoreHTTPSErrors).toBe(true);
    await closeSession("bs_profile-test-1", { saveProfile: false });

    const captured2 = captureLaunch(controls);
    await openSession(openInput({ sessionId: "bs_profile-test-2", profileId: PROFILE_ID }));
    expect((captured2.options as CamoucatLaunchOptions).ignoreHTTPSErrors).toBe(false);
    await closeSession("bs_profile-test-2", { saveProfile: false });
  });

  test("a launcher that returns a Browser for a persistent open fails closed", async () => {
    // Wrong handle shape: camoucore must return the context itself for
    // persistent_context — a Browser here means the launch ignored the
    // persistent options; never fall back to an ephemeral context.
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    configureBrowserLaunch({
      launcher: async () => makeFakeBrowser(controls),
    });
    await expect(openSession(openInput({ profileId: PROFILE_ID }))).rejects.toMatchObject({
      code: "profile_unrestorable",
    });
    expect(sessionCount()).toBe(0);
    // The wrongly-shaped handle was closed, and the staging dir dropped.
    expect(controls.browserClosed).toBe(true);
    expect(fs.existsSync(stagingDir("bs_profile-test-1"))).toBe(false);
  });

  test("a launcher failure on a RESTORED profile is profile_unrestorable; on created/ephemeral is launch_failed", async () => {
    // First create and save a real saved profile.
    const good: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// saved");
      },
    };
    captureLaunch(good);
    await openSession(openInput({ profileId: PROFILE_ID }));
    await closeSession("bs_profile-test-1", { saveProfile: true });

    // Restored profile + failing launcher => profile_unrestorable (corrupt DB).
    configureBrowserLaunch({
      launcher: async () => {
        throw new Error("fake corrupt profile launch failure");
      },
    });
    await expect(
      openSession(openInput({ sessionId: "bs_profile-test-2", profileId: PROFILE_ID })),
    ).rejects.toMatchObject({ code: "profile_unrestorable" });
    expect(sessionCount()).toBe(0);
    expect(fs.existsSync(stagingDir("bs_profile-test-2"))).toBe(false);

    // Brand-new created profile + failing launcher => launch_failed, not
    // profile_unrestorable (there is no saved profile to delete).
    await expect(
      openSession(openInput({ sessionId: "bs_profile-test-3", profileId: "bp_new-profile" })),
    ).rejects.toMatchObject({ code: "launch_failed" });
    expect(sessionCount()).toBe(0);

    // Ephemeral launch failure => launch_failed.
    await expect(openSession(openInput({ sessionId: "bs_profile-test-4" }))).rejects.toMatchObject({
      code: "launch_failed",
    });
    expect(sessionCount()).toBe(0);
  });

  test("a launcher that returns a context for an ephemeral open fails closed", async () => {
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    configureBrowserLaunch({
      launcher: async () => makeFakeContext(controls),
    });
    await expect(openSession(openInput())).rejects.toThrow(NavigatorError);
    expect(sessionCount()).toBe(0);
    expect(controls.contextClosed).toBe(true);
  });

  test("an ephemeral open (no profileId) keeps the pre-profile launch shape", async () => {
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    const captured = captureLaunch(controls);
    const result = await openSession(openInput());
    expect(result.profileStatus).toBeUndefined();
    const options = captured.options as CamoucatLaunchOptions;
    expect("persistent_context" in options).toBe(false);
    expect("user_data_dir" in options).toBe(false);
    await closeSession("bs_profile-test-1");
  });
});

describe("persistent profile close (Phase 1)", () => {
  test("a normal close commits the staging dir to the saved profile (profileSaved)", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
        // Transient caches/locks must be stripped at commit.
        fs.mkdirSync(join(dir, "cache2"), { recursive: true });
        fs.writeFileSync(join(dir, "cache2", "entry"), "cache");
        fs.writeFileSync(join(dir, ".parentlock"), "lock");
      },
    };
    const captured = captureLaunch(controls);
    const open = await openSession(openInput({ profileId: PROFILE_ID }));
    const fingerprint = (captured.options as CamoucatLaunchOptions).fingerprint;
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(result.profileSaved).toBe(true);
    // The saved profile holds the data dir + meta.json; the staging dir is gone.
    expect(fs.existsSync(join(savedProfileDir(), "profile", "prefs.js"))).toBe(true);
    expect(fs.existsSync(join(savedProfileDir(), "profile", "cache2"))).toBe(false);
    expect(fs.existsSync(join(savedProfileDir(), "profile", ".parentlock"))).toBe(false);
    expect(fs.existsSync(stagingDir("bs_profile-test-1"))).toBe(false);
    const meta = JSON.parse(fs.readFileSync(join(savedProfileDir(), "meta.json"), "utf8"));
    expect(meta.schemaVersion).toBe(1);
    expect(meta.browserVersion).toBe("test-browser-1");
    expect(meta.fingerprint).toEqual(fingerprint);
    expect(open.profileStatus).toBe("created");
  });

  test("a forced close (saveProfile:false) discards the staging dir without saving", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const result = await closeSession("bs_profile-test-1", { saveProfile: false });
    expect(result.profileSaved).toBe(false);
    expect(fs.existsSync(savedProfileDir())).toBe(false);
    expect(fs.existsSync(stagingDir("bs_profile-test-1"))).toBe(false);
  });

  test("an immediate revoke never saves, even without an explicit saveProfile flag", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const result = await closeSession("bs_profile-test-1", { immediateRevoke: true });
    expect(result.profileSaved).toBe(false);
    expect(fs.existsSync(savedProfileDir())).toBe(false);
  });

  test("a symlink planted in the staging dir fails the save closed (staging wiped, nothing saved)", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
        // A compromised browser uid plants a link to a supervisor-only file.
        fs.symlinkSync("/etc/hostname", join(dir, "escape-link"));
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(result.profileSaved).toBe(false);
    expect(fs.existsSync(savedProfileDir())).toBe(false);
    expect(fs.existsSync(stagingDir("bs_profile-test-1"))).toBe(false);
  });

  test("a real Firefox lock symlink (.parentlock) does NOT block the save (e2e regression)", async () => {
    // Isolated-e2e regression: Firefox creates .parentlock as a symlink on
    // Linux, and the commit used to walk for symlinks before stripping
    // transients — refusing every real profile so profileSaved never became
    // true. Transient lockfiles are stripped first; only links that would
    // persist are refused.
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
        fs.symlinkSync("/etc/hostname", join(dir, ".parentlock"));
        fs.mkdirSync(join(dir, "cache2"), { recursive: true });
        fs.writeFileSync(join(dir, "cache2", "entry"), "cache");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(result.profileSaved).toBe(true);
    expect(fs.existsSync(join(savedProfileDir(), "profile", "prefs.js"))).toBe(true);
    expect(fs.existsSync(join(savedProfileDir(), "profile", ".parentlock"))).toBe(false);
    expect(fs.existsSync(join(savedProfileDir(), "profile", "cache2"))).toBe(false);
  });

  test("an absent saveProfile flag fails closed: no save (only an explicit true saves)", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const result = await closeSession("bs_profile-test-1");
    expect(result.profileSaved).toBe(false);
    expect(fs.existsSync(savedProfileDir())).toBe(false);
    expect(fs.existsSync(stagingDir("bs_profile-test-1"))).toBe(false);
  });

  test("a context close failure on a normal close never commits the profile (fail closed)", async () => {
    // Review fix 4: teardown used to swallow context.close() errors and
    // commit anyway — racing a potentially still-live browser writing the
    // staging dir. Now the staging dir is discarded and nothing is saved.
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      failContextClose: true,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(result.profileSaved).toBe(false);
    // Nothing was committed and the staging dir was wiped.
    expect(fs.existsSync(savedProfileDir())).toBe(false);
    expect(fs.existsSync(stagingDir("bs_profile-test-1"))).toBe(false);
    expect(sessionCount()).toBe(0);
  });

  test("a context close failure does not destroy a previously saved profile", async () => {
    // The saved profile from session one must survive session two's failed
    // close — the commit never ran, so the old saved tree is untouched.
    const good: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// session one");
      },
    };
    captureLaunch(good);
    await openSession(openInput({ profileId: PROFILE_ID }));
    await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(fs.existsSync(join(savedProfileDir(), "profile", "prefs.js"))).toBe(true);

    const bad: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      failContextClose: true,
    };
    captureLaunch(bad);
    await openSession(openInput({ sessionId: "bs_profile-test-2", profileId: PROFILE_ID }));
    const result = await closeSession("bs_profile-test-2", { saveProfile: true });
    expect(result.profileSaved).toBe(false);
    // The old saved profile is intact and still restorable.
    expect(fs.readFileSync(join(savedProfileDir(), "profile", "prefs.js"), "utf8")).toBe(
      "// session one",
    );
    expect(fs.existsSync(stagingDir("bs_profile-test-2"))).toBe(false);
  });
});

describe("persistent profile restore (Phase 1)", () => {
  test("a second open restores the saved profile with the SAME fingerprint (continuity)", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// session one");
      },
    };
    const first = captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const firstFingerprint = (first.options as CamoucatLaunchOptions).fingerprint;
    await closeSession("bs_profile-test-1", { saveProfile: true });

    // Second session: same profile id, new session id.
    const second = captureLaunch(controls);
    const result = await openSession(
      openInput({ sessionId: "bs_profile-test-2", profileId: PROFILE_ID }),
    );
    expect(result.profileStatus).toBe("restored");
    const options = second.options as CamoucatLaunchOptions;
    expect(options.user_data_dir).toBe(stagingDir("bs_profile-test-2"));
    // Fingerprint continuity: the restored launch reuses the persisted one.
    expect(options.fingerprint).toEqual(firstFingerprint);
    // The bundled-UBO exclusion applies to restored-profile launches too.
    expect(options.exclude_addons).toEqual(["UBO"]);
    expect(options.os).toBe(detectHostOs());
    // The saved data was staged into the new session's dir.
    expect(fs.readFileSync(join(stagingDir("bs_profile-test-2"), "prefs.js"), "utf8")).toBe(
      "// session one",
    );
    await closeSession("bs_profile-test-2", { saveProfile: false });
  });

  test("a corrupt meta.json fails the open closed with profile_unrestorable", async () => {
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    await closeSession("bs_profile-test-1", { saveProfile: true });
    // Corrupt the saved metadata.
    fs.writeFileSync(join(savedProfileDir(), "meta.json"), "{not json");
    await expect(
      openSession(openInput({ sessionId: "bs_profile-test-2", profileId: PROFILE_ID })),
    ).rejects.toMatchObject({ code: "profile_unrestorable" });
    expect(sessionCount()).toBe(0);
  });

  test("a browser-version mismatch fails the open closed with profile_unrestorable", async () => {
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    await closeSession("bs_profile-test-1", { saveProfile: true });
    // The browser was upgraded: a store with a different version refuses the
    // old profile instead of silently restoring an incompatible one.
    const upgraded = new ProfileStore({
      rootDir: profilesDir,
      browserVersion: "test-browser-2",
      generateFingerprint: () => FAKE_FINGERPRINT,
    });
    // The prior session was already closed and committed; a fresh service
    // with the upgraded store owns the restore attempt below.
    useService(
      new SessionService({ egressIngress: ingress, artifactStore, profileStore: upgraded }),
    );
    await expect(
      openSession(openInput({ sessionId: "bs_profile-test-2", profileId: PROFILE_ID })),
    ).rejects.toMatchObject({ code: "profile_unrestorable" });
    expect(sessionCount()).toBe(0);
  });

  test("a symlink planted in the SAVED profile fails the restore closed", async () => {
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    await closeSession("bs_profile-test-1", { saveProfile: true });
    fs.symlinkSync("/etc/hostname", join(savedProfileDir(), "profile", "escape-link"));
    await expect(
      openSession(openInput({ sessionId: "bs_profile-test-2", profileId: PROFILE_ID })),
    ).rejects.toMatchObject({ code: "profile_unrestorable" });
    expect(sessionCount()).toBe(0);
  });

  test("a failed profile open leaves no session and no staging dir behind", async () => {
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    await closeSession("bs_profile-test-1", { saveProfile: true });
    fs.writeFileSync(join(savedProfileDir(), "meta.json"), "{not json");
    try {
      await openSession(openInput({ sessionId: "bs_profile-test-2", profileId: PROFILE_ID }));
      throw new Error("expected the open to fail");
    } catch (err) {
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("profile_unrestorable");
    }
    expect(sessionCount()).toBe(0);
    expect(fs.existsSync(stagingDir("bs_profile-test-2"))).toBe(false);
  });

  test("a failed profile open emits session.open_failed with the profile_unrestorable code (R09 diagnostics)", async () => {
    const logged: Array<Record<string, unknown>> = [];
    const original = process.stdout.write;
    process.stdout.write = ((chunk: unknown) => {
      try {
        const parsed = JSON.parse(String(chunk)) as Record<string, unknown>;
        if (typeof parsed.event === "string") logged.push(parsed);
      } catch {
        // not a JSON log line
      }
      return true;
    }) as typeof process.stdout.write;
    try {
      const controls: FakeControls = { browserClosed: false, contextClosed: false };
      captureLaunch(controls);
      await openSession(openInput({ profileId: PROFILE_ID }));
      await closeSession("bs_profile-test-1", { saveProfile: true });
      // Corrupt the saved metadata so the next open fails in prepare().
      fs.writeFileSync(join(savedProfileDir(), "meta.json"), "{not json");
      logged.length = 0;
      await expect(
        openSession(openInput({ sessionId: "bs_profile-test-2", profileId: PROFILE_ID })),
      ).rejects.toMatchObject({ code: "profile_unrestorable" });
      // The session.open_failed event was logged with the stable code.
      const openFailed = logged.find((l) => l.event === "session.open_failed");
      expect(openFailed).toBeDefined();
      expect(openFailed?.code).toBe("profile_unrestorable");
      expect(openFailed?.sessionId).toBe("bs_profile-test-2");
      expect(openFailed?.profileId).toBe(PROFILE_ID);
      expect(sessionCount()).toBe(0);
    } finally {
      process.stdout.write = original;
    }
  });
});

describe("startup orphan GC protects live sessions (Phase 1)", () => {
  test("gcSavedProfiles never wipes a live session's staging dir or its profile", async () => {
    // Review fix 5: gc used to wipe .staging unconditionally, deleting the
    // running browser's user_data_dir out from under a live session.
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// live session data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    // Sanity: the live session's staging dir exists and holds browser data.
    expect(fs.existsSync(join(stagingDir("bs_profile-test-1"), "prefs.js"))).toBe(true);

    // The Hub calls startup GC with an empty keep-list (e.g. it restarted and
    // has not re-registered yet) — the live session must survive regardless.
    const removed = gcSavedProfiles([]);
    expect(removed.removedProfiles).toEqual([]);
    expect(fs.existsSync(join(stagingDir("bs_profile-test-1"), "prefs.js"))).toBe(true);

    // The session still closes cleanly and commits afterwards.
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(result.profileSaved).toBe(true);
    expect(fs.existsSync(join(savedProfileDir(), "profile", "prefs.js"))).toBe(true);
  });

  test("gcSavedProfiles still collects orphans once no session is live", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    await closeSession("bs_profile-test-1", { saveProfile: true });
    // A crash leftover staging dir from a dead session.
    store.prepare("bp_orphan", "bs_orphan-session");

    const removed = gcSavedProfiles([]);
    expect(removed.removedProfiles).toEqual([PROFILE_ID]);
    expect(fs.existsSync(savedProfileDir())).toBe(false);
    expect(fs.existsSync(stagingDir("bs_orphan-session"))).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Round-4 finding 1: the profile flush grace window
// ---------------------------------------------------------------------------

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe("profile flush grace before context close (round-4 finding 1)", () => {
  test("the normal save path waits for the flush grace BEFORE closing the context", async () => {
    // Firefox flushes buffered storage writes (localStorage/IndexedDB/
    // cookies) to the user-data dir on a ~5 s cadence; the save path must
    // hold the browser open for the grace window so the pending writes land
    // in the staging dir before context.close() kills it.
    setProfileFlushGraceMsForTest(500);
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const started = Date.now();
    const closing = closeSession("bs_profile-test-1", { saveProfile: true });
    // Mid-grace the context must still be open (the browser is holding still
    // so Firefox can flush), and the close must not have completed.
    await sleep(150);
    expect(controls.contextClosed).toBe(false);
    const result = await closing;
    expect(result.profileSaved).toBe(true);
    expect(controls.contextClosed).toBe(true);
    expect(Date.now() - started).toBeGreaterThanOrEqual(500);
    expect(fs.existsSync(join(savedProfileDir(), "profile", "prefs.js"))).toBe(true);
  });

  test("a forced close (saveProfile:false) does not wait for the grace", async () => {
    setProfileFlushGraceMsForTest(5_000);
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const started = Date.now();
    const result = await closeSession("bs_profile-test-1", { saveProfile: false });
    expect(result.profileSaved).toBe(false);
    expect(Date.now() - started).toBeLessThan(2_500);
  });

  test("an immediate revoke does not wait for the grace", async () => {
    setProfileFlushGraceMsForTest(5_000);
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const started = Date.now();
    const result = await closeSession("bs_profile-test-1", { immediateRevoke: true });
    expect(result.profileSaved).toBe(false);
    expect(Date.now() - started).toBeLessThan(2_500);
  });

  test("an absent saveProfile flag does not wait for the grace (fail closed)", async () => {
    setProfileFlushGraceMsForTest(5_000);
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const started = Date.now();
    const result = await closeSession("bs_profile-test-1");
    expect(result.profileSaved).toBe(false);
    expect(Date.now() - started).toBeLessThan(2_500);
  });

  test("SpeedUp Phase 2: a close after idle past the grace sleeps nothing when NO pages are open (idle-aware flush)", async () => {
    // Round-4 idle-aware grace, no-pages case: with no page to unload, no
    // page-JS write is possible, so the wait window stays measured from
    // lastMutationAt and idle time already counts toward it.
    setProfileFlushGraceMsForTest(400);
    const controls: FakeControls = { browserClosed: false, contextClosed: false, noPages: true };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    // Idle past the grace window (no mutating ops in between).
    await sleep(450);
    const started = Date.now();
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(result.profileSaved).toBe(true);
    expect(Date.now() - started).toBeLessThan(300);
  });

  test("0.9.22: with pages open, idle before the close does NOT skip the wait (measured from the unload)", async () => {
    // Page-JS writes are invisible to lastMutationAt, so once the pages
    // are flushed to about:blank the single wait window is measured from
    // the unload (flushCompletedAt) — prior idle does not count toward it.
    setProfileFlushGraceMsForTest(400);
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    // Idle past the grace window (no mutating ops in between).
    await sleep(450);
    const started = Date.now();
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(result.profileSaved).toBe(true);
    const elapsed = Date.now() - started;
    expect(elapsed).toBeGreaterThanOrEqual(350);
    expect(elapsed).toBeLessThan(2_000);
  });

  test("SpeedUp Phase 2: an immediate close after open still sleeps the remaining grace", async () => {
    // No idle time has accumulated, so the full remaining grace is slept —
    // the round-4 durability window is preserved for fresh writes.
    setProfileFlushGraceMsForTest(400);
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const started = Date.now();
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(result.profileSaved).toBe(true);
    expect(Date.now() - started).toBeGreaterThanOrEqual(350);
  });

  test("SpeedUp Phase 2: a close after partial idle sleeps only the remaining grace when NO pages are open", async () => {
    // No-pages case: the window stays measured from lastMutationAt, so
    // half the grace window having elapsed since the last mutation means
    // only the remainder is slept.
    setProfileFlushGraceMsForTest(600);
    const controls: FakeControls = { browserClosed: false, contextClosed: false, noPages: true };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    await sleep(400);
    const started = Date.now();
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(result.profileSaved).toBe(true);
    const elapsed = Date.now() - started;
    // Remaining grace is ~200 ms: clearly less than the full 600 ms window
    // and clearly more than zero.
    expect(elapsed).toBeLessThan(450);
    expect(elapsed).toBeGreaterThanOrEqual(120);
  });
});

// ---------------------------------------------------------------------------
// Round-4 finding 3: profile revocation is authoritative across a closing
// commit race (navigator side)
// ---------------------------------------------------------------------------

describe("profile revocation refuses a late commit (round-4 finding 3)", () => {
  test("delete-then-close: the commit is refused, nothing is resurrected", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    // The Hub revokes the profile (cascade / explicit delete) BEFORE the
    // close commits.
    expect(deleteSavedProfile(PROFILE_ID)).toBe(false); // no saved bytes yet
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(result.profileSaved).toBe(false);
    expect(fs.existsSync(savedProfileDir())).toBe(false);
    expect(fs.existsSync(stagingDir("bs_profile-test-1"))).toBe(false);
  });

  test("a revoke landing mid-close (during the flush grace) still prevents resurrection", async () => {
    // Session one saves a profile; session two restores it and is closing
    // (save path, inside the flush grace) when the Hub's cascade delete
    // arrives. The in-flight commit must be refused — the deleted bytes must
    // not come back.
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// session data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(fs.existsSync(join(savedProfileDir(), "profile", "prefs.js"))).toBe(true);

    setProfileFlushGraceMsForTest(500);
    await openSession(openInput({ sessionId: "bs_profile-test-2", profileId: PROFILE_ID }));
    const closing = closeSession("bs_profile-test-2", { saveProfile: true });
    await sleep(150); // inside the grace window, before context.close
    expect(deleteSavedProfile(PROFILE_ID)).toBe(true); // bytes deleted + tombstoned
    const result = await closing;
    expect(result.profileSaved).toBe(false);
    // No resurrection: the saved profile dir stays deleted.
    expect(fs.existsSync(savedProfileDir())).toBe(false);
    expect(fs.existsSync(stagingDir("bs_profile-test-2"))).toBe(false);
  });

  test("a revoked profile id cannot be opened (prepare refuses it)", async () => {
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(deleteSavedProfile(PROFILE_ID)).toBe(true);
    // An in-flight open that reaches prepare() after the revoke fails closed
    // instead of launching deleted bytes or fresh-creating under the id.
    await expect(
      openSession(openInput({ sessionId: "bs_profile-test-2", profileId: PROFILE_ID })),
    ).rejects.toMatchObject({ code: "profile_unrestorable" });
    expect(sessionCount()).toBe(0);
    expect(fs.existsSync(savedProfileDir())).toBe(false);
  });

  test("a normal close still saves and answers profileSaved:true when nothing was revoked", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(result.profileSaved).toBe(true);
    expect(fs.existsSync(join(savedProfileDir(), "profile", "prefs.js"))).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 0.9.22: the about:blank page flush + post-unload settle before a
// persistent profile save (localStorage/LSNG regression fix)
// ---------------------------------------------------------------------------

describe("page flush before persistent profile save (0.9.22 LSNG fix)", () => {
  test("the clean save path flushes open pages to about:blank BEFORE the context close", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      pageGotos: [],
      events: [],
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(result.profileSaved).toBe(true);
    expect(controls.pageGotos).toEqual(["about:blank"]);
    // Order: the flush navigation happens before context.close().
    expect(controls.events).toEqual(["page.goto", "context.close"]);
  });

  test("a forced close (saveProfile:false) skips the flush", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      pageGotos: [],
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const result = await closeSession("bs_profile-test-1", { saveProfile: false });
    expect(result.profileSaved).toBe(false);
    expect(controls.pageGotos).toEqual([]);
  });

  test("an immediate revoke skips the flush", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      pageGotos: [],
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const result = await closeSession("bs_profile-test-1", { immediateRevoke: true });
    expect(result.profileSaved).toBe(false);
    expect(controls.pageGotos).toEqual([]);
  });

  test("an absent saveProfile flag skips the flush (fail closed)", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      pageGotos: [],
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const result = await closeSession("bs_profile-test-1");
    expect(result.profileSaved).toBe(false);
    expect(controls.pageGotos).toEqual([]);
  });

  test("an ephemeral session (no profile) skips the flush", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      pageGotos: [],
    };
    captureLaunch(controls);
    await openSession(openInput());
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(result.profileSaved).toBe(false);
    expect(controls.pageGotos).toEqual([]);
  });

  test("a revoked profile skips the flush", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      pageGotos: [],
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    // The Hub revokes the profile before the close (cascade / explicit
    // delete) — the flush is skipped and the commit is refused either way.
    deleteSavedProfile(PROFILE_ID);
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(result.profileSaved).toBe(false);
    expect(controls.pageGotos).toEqual([]);
  });

  test("a failing page goto is swallowed and the save still commits (fail-safe)", async () => {
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      pageGotos: [],
      failPageGoto: true,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    expect(result.profileSaved).toBe(true);
    expect(controls.contextClosed).toBe(true);
  });

  test("a wedged page goto cannot wedge the close (bounded total flush)", async () => {
    // The fake page's goto never resolves; the flush's total bound
    // (PROFILE_FLUSH_PAGES_TOTAL_TIMEOUT_MS, 3 s) must fire and the close
    // must still complete and commit.
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      pageGotos: [],
      wedgePageGoto: true,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const started = Date.now();
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    const elapsed = Date.now() - started;
    expect(result.profileSaved).toBe(true);
    expect(controls.contextClosed).toBe(true);
    // The 3 s total bound fired; nothing wedged past it (generous margin
    // for CI scheduling noise).
    expect(elapsed).toBeGreaterThanOrEqual(2_500);
    expect(elapsed).toBeLessThan(10_000);
  }, 20_000);

  test("0.9.22 review: a zero-wait save close sleeps ONE bounded window, never two", async () => {
    // Both seams set: the merged window is max(grace, settle) measured
    // from the unload — ONE sleep of ~500 ms, not grace + settle
    // sequentially (~1000 ms), which is the double-sleep regression this
    // test pins.
    setProfileFlushGraceMsForTest(500);
    setProfilePostUnloadSettleMsForTest(500);
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const started = Date.now();
    const result = await closeSession("bs_profile-test-1", { saveProfile: true });
    const elapsed = Date.now() - started;
    expect(result.profileSaved).toBe(true);
    expect(controls.contextClosed).toBe(true);
    expect(elapsed).toBeGreaterThanOrEqual(450);
    expect(elapsed).toBeLessThan(900);
  });

  test("0.9.22 review: a revocation landing during the flush skips the wait and the commit", async () => {
    // The Hub revokes the profile while the about:blank flush is in flight
    // (slow fake goto). The revocation re-check immediately before the
    // wait must skip the 5 s window, and the commit must be refused — no
    // resurrection of the deleted bytes.
    setProfileFlushGraceMsForTest(5_000);
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      pageGotos: [],
      pageGotoDelayMs: 300,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const started = Date.now();
    const closing = closeSession("bs_profile-test-1", { saveProfile: true });
    await sleep(100); // mid-flush (the goto takes 300 ms), before the wait re-check
    expect(deleteSavedProfile(PROFILE_ID)).toBe(false); // no saved bytes yet; tombstones the id
    const result = await closing;
    expect(result.profileSaved).toBe(false);
    // The flush ran, but the 5 s wait was skipped after the re-check.
    expect(controls.pageGotos).toEqual(["about:blank"]);
    expect(Date.now() - started).toBeLessThan(2_500);
    expect(fs.existsSync(savedProfileDir())).toBe(false);
    expect(fs.existsSync(stagingDir("bs_profile-test-1"))).toBe(false);
  });

  test("the clean save path sleeps the single wait window BEFORE closing the context", async () => {
    setProfilePostUnloadSettleMsForTest(400);
    const controls: FakeControls = {
      browserClosed: false,
      contextClosed: false,
      writeOnLaunch: (dir) => {
        fs.writeFileSync(join(dir, "prefs.js"), "// fake profile data");
      },
    };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const started = Date.now();
    const closing = closeSession("bs_profile-test-1", { saveProfile: true });
    // Mid-settle the context must still be open (the cadence flush is
    // landing in the staging dir), and the close must not have completed.
    await sleep(150);
    expect(controls.contextClosed).toBe(false);
    const result = await closing;
    expect(result.profileSaved).toBe(true);
    expect(controls.contextClosed).toBe(true);
    expect(Date.now() - started).toBeGreaterThanOrEqual(350);
  });

  test("a forced close (saveProfile:false) does not sleep the wait window", async () => {
    setProfilePostUnloadSettleMsForTest(5_000);
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const started = Date.now();
    const result = await closeSession("bs_profile-test-1", { saveProfile: false });
    expect(result.profileSaved).toBe(false);
    expect(Date.now() - started).toBeLessThan(2_500);
  });

  test("an immediate revoke does not sleep the wait window", async () => {
    setProfilePostUnloadSettleMsForTest(5_000);
    const controls: FakeControls = { browserClosed: false, contextClosed: false };
    captureLaunch(controls);
    await openSession(openInput({ profileId: PROFILE_ID }));
    const started = Date.now();
    const result = await closeSession("bs_profile-test-1", { immediateRevoke: true });
    expect(result.profileSaved).toBe(false);
    expect(Date.now() - started).toBeLessThan(2_500);
  });
});
