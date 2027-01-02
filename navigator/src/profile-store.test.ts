/**
 * Unit tests for the navigator ProfileStore (navigator/src/profile-store.ts):
 * prepare/commit round-trip, atomic profile replacement, corrupt/mismatched
 * meta refusal, symlink-escape protection on both the saved tree and the
 * staging tree, transient cache stripping, staging lifecycle, delete/gc/
 * list semantics, and id-shape defense in depth.
 *
 * Each test gets a fresh mkdtemp rootDir (removed in afterEach); nothing
 * touches a real persistent volume.
 */
import { afterEach, describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as path from "node:path";
import { createTempDir, removeTempDir } from "../test/temp";
import {
  detectHostOs,
  FPGEN_OS_LABELS,
  fingerprintDeclaredOs,
  type HostOs,
  PROFILE_SCHEMA_VERSION,
  ProfileStore,
  ProfileStoreError,
  type ProfileStoreErrorCode,
  type ProfileStoreQuotas,
} from "./profile-store";

const tempDirs: string[] = [];

function makeRootDir(): string {
  const dir = createTempDir("muzzle-profiles-");
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    removeTempDir(tempDirs.pop() as string);
  }
});

/**
 * The fake fpgen fingerprint every test store draws for a new profile —
 * tests must never load the real camoucore generator (hermetic, no model
 * dir dependency). Shape mirrors a real fpgen draw (nested objects).
 */
const FAKE_FINGERPRINT = {
  navigator: { userAgent: "Mozilla/5.0 (X11; Linux x86_64) Fake/1.0" },
  screen: { width: 1920, height: 1080, colorDepth: 24 },
  os: "linux",
};

function makeStore(
  rootDir: string,
  browserVersion = "b1",
  quotas?: Partial<ProfileStoreQuotas>,
): ProfileStore {
  return new ProfileStore({
    rootDir,
    browserVersion,
    generateFingerprint: () => FAKE_FINGERPRINT,
    ...(quotas !== undefined ? { quotas } : {}),
  });
}

interface SavedMeta {
  schemaVersion: number;
  browserVersion: string;
  fingerprint: Record<string, unknown>;
}

function readMeta(rootDir: string, profileId: string): SavedMeta {
  return JSON.parse(
    fs.readFileSync(path.join(rootDir, profileId, "meta.json"), "utf8"),
  ) as SavedMeta;
}

/** Assert that fn throws a ProfileStoreError carrying the expected code. */
function expectStoreError(fn: () => void, code: ProfileStoreErrorCode): ProfileStoreError {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(ProfileStoreError);
    const storeErr = err as ProfileStoreError;
    expect(storeErr.code).toBe(code);
    return storeErr;
  }
  throw new Error(`expected a ProfileStoreError with code ${code}, but nothing was thrown`);
}

/**
 * Async variant of expectStoreError for the async commit path (commit
 * accounts usage with an async walk before the swap).
 */
async function expectStoreErrorAsync(
  fn: () => Promise<unknown>,
  code: ProfileStoreErrorCode,
): Promise<ProfileStoreError> {
  try {
    await fn();
  } catch (err) {
    expect(err).toBeInstanceOf(ProfileStoreError);
    const storeErr = err as ProfileStoreError;
    expect(storeErr.code).toBe(code);
    return storeErr;
  }
  throw new Error(`expected a ProfileStoreError with code ${code}, but nothing was thrown`);
}

/** Create + commit a saved profile whose user-data dir contains the given files. */
async function commitProfile(
  store: ProfileStore,
  rootDir: string,
  profileId: string,
  sessionId: string,
  files: Record<string, string>,
  browserVersion = "b1",
  fingerprint: Record<string, unknown> = { seed: "s" },
): Promise<void> {
  const prepared = store.prepare(profileId, sessionId);
  for (const [name, content] of Object.entries(files)) {
    const full = path.join(prepared.stagingDir, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  await store.commit(profileId, sessionId, { browserVersion, fingerprint });
  expect(fs.existsSync(path.join(rootDir, profileId, "profile"))).toBe(true);
}

describe("ProfileStore constructor", () => {
  test("rejects a non-absolute rootDir with a plain Error", () => {
    expect(() => new ProfileStore({ rootDir: "relative/path", browserVersion: "b1" })).toThrow(
      Error,
    );
    try {
      new ProfileStore({ rootDir: "relative/path", browserVersion: "b1" });
      throw new Error("should have thrown");
    } catch (err) {
      expect(err).toBeInstanceOf(Error);
      expect(err).not.toBeInstanceOf(ProfileStoreError);
    }
  });

  test("creates rootDir and 0711 root/.staging dirs, and exposes browserVersion", () => {
    const rootDir = path.join(makeRootDir(), "nested", "profiles");
    const store = new ProfileStore({
      rootDir,
      browserVersion: "ff-123",
      generateFingerprint: () => FAKE_FINGERPRINT,
    });
    expect(store.browserVersion).toBe("ff-123");
    expect(fs.statSync(rootDir).isDirectory()).toBe(true);
    // Traverse-only for non-owners on BOTH the root and .staging.
    expect(fs.statSync(rootDir).mode & 0o777).toBe(0o711);
    const staging = path.join(rootDir, ".staging");
    expect(fs.statSync(staging).isDirectory()).toBe(true);
    expect(fs.statSync(staging).mode & 0o777).toBe(0o711);
  });
});

describe("ProfileStore prepare", () => {
  test("prepare on an empty store returns created, makes the staging dir and draws a full fingerprint", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir);
    const prepared = store.prepare("prof-1", "sess-1");
    expect(prepared.status).toBe("created");
    expect(prepared.stagingDir).toBe(path.join(rootDir, ".staging", "sess-1"));
    expect(fs.statSync(prepared.stagingDir).isDirectory()).toBe(true);
    // The fingerprint is the full object the generator drew (camoucore
    // merges it via fromFpgen — a partial { seed } object is not valid).
    expect(prepared.fingerprint).toEqual(FAKE_FINGERPRINT);
    // No saved profile dir was created by prepare alone.
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
  });

  test("a fingerprint generator failure fails closed with profile_io and cleans the staging dir", () => {
    const rootDir = makeRootDir();
    const store = new ProfileStore({
      rootDir,
      browserVersion: "b1",
      generateFingerprint: () => {
        throw new Error("fpgen model dir not mounted");
      },
    });
    const err = expectStoreError(() => store.prepare("prof-1", "sess-1"), "profile_io");
    expect(err.message).toBe("fingerprint generation failed");
    // The half-prepared staging dir is removed — nothing lingers.
    expect(fs.existsSync(path.join(rootDir, ".staging", "sess-1"))).toBe(false);
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
  });

  test("prepare never reuses a stale staging dir from a crashed session", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir);
    const first = store.prepare("prof-1", "sess-1");
    fs.writeFileSync(path.join(first.stagingDir, "stale.txt"), "stale");
    // Simulate a crash: no commit. Re-preparing the same session id must start clean.
    const second = store.prepare("prof-1", "sess-1");
    expect(second.status).toBe("created");
    expect(fs.existsSync(path.join(second.stagingDir, "stale.txt"))).toBe(false);
  });
});

describe("ProfileStore commit/prepare round-trip", () => {
  test("commit saves profile + meta.json; a second prepare restores content and fingerprint", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    const fingerprint = { seed: "abc123", ua: "test-agent" };
    await commitProfile(
      store,
      rootDir,
      "prof-1",
      "sess-1",
      { "prefs.js": 'user_pref("x", 1);\n', "sub/data.txt": "payload" },
      "b1",
      fingerprint,
    );

    // Saved layout: <profileId>/profile/... plus meta.json, dir mode 0700.
    const profileDir = path.join(rootDir, "prof-1");
    expect(fs.statSync(profileDir).mode & 0o777).toBe(0o700);
    expect(fs.readFileSync(path.join(profileDir, "profile", "prefs.js"), "utf8")).toBe(
      'user_pref("x", 1);\n',
    );
    expect(fs.readFileSync(path.join(profileDir, "profile", "sub", "data.txt"), "utf8")).toBe(
      "payload",
    );
    const meta = readMeta(rootDir, "prof-1");
    expect(meta.schemaVersion).toBe(PROFILE_SCHEMA_VERSION);
    expect(meta.schemaVersion).toBe(1);
    expect(meta.browserVersion).toBe("b1");
    expect(meta.fingerprint).toEqual(fingerprint);
    // The staging dir was consumed by the commit rename.
    expect(fs.existsSync(path.join(rootDir, ".staging", "sess-1"))).toBe(false);

    // A second prepare restores the saved state into a fresh staging dir.
    const restored = store.prepare("prof-1", "sess-2");
    expect(restored.status).toBe("restored");
    expect(restored.stagingDir).toBe(path.join(rootDir, ".staging", "sess-2"));
    expect(restored.fingerprint).toEqual(fingerprint);
    expect(fs.readFileSync(path.join(restored.stagingDir, "prefs.js"), "utf8")).toBe(
      'user_pref("x", 1);\n',
    );
    expect(fs.readFileSync(path.join(restored.stagingDir, "sub", "data.txt"), "utf8")).toBe(
      "payload",
    );
  });

  test("commit replaces an existing saved profile with no .new-/.old- leftovers", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "old.txt": "old-content" }, "b1", {
      seed: "one",
    });

    const second = store.prepare("prof-1", "sess-2");
    expect(second.status).toBe("restored");
    fs.rmSync(path.join(second.stagingDir, "old.txt"));
    fs.writeFileSync(path.join(second.stagingDir, "new.txt"), "new-content");
    await store.commit("prof-1", "sess-2", { browserVersion: "b1", fingerprint: { seed: "two" } });

    const savedProfile = path.join(rootDir, "prof-1", "profile");
    expect(fs.existsSync(path.join(savedProfile, "old.txt"))).toBe(false);
    expect(fs.readFileSync(path.join(savedProfile, "new.txt"), "utf8")).toBe("new-content");
    expect(readMeta(rootDir, "prof-1").fingerprint).toEqual({ seed: "two" });
    const leftovers = fs
      .readdirSync(path.join(rootDir, ".staging"))
      .filter((n) => n.startsWith(".new-") || n.startsWith(".old-"));
    expect(leftovers).toEqual([]);
  });

  test("commit without a staging dir fails with profile_io", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir);
    const err = await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: {} }),
      "profile_io",
    );
    expect(err.message).toBe("staging dir missing");
  });
});

// ---------------------------------------------------------------------------
// Host-consistent fingerprint OS (the Turnstile A/B: cross-OS identities
// fail the login challenge on the production Linux host, so generation is
// pinned to the host OS and legacy foreign-OS profiles are migrated).
// ---------------------------------------------------------------------------

describe("host OS helpers", () => {
  test("detectHostOs maps process.platform values to Camoucat OS names", () => {
    expect(detectHostOs("win32")).toBe("windows");
    expect(detectHostOs("darwin")).toBe("macos");
    expect(detectHostOs("linux")).toBe("linux");
    // Anything else (freebsd, openbsd, ...) is a Linux-class host for fpgen.
    expect(detectHostOs("freebsd")).toBe("linux");
    // The default is the real process platform.
    expect(detectHostOs()).toBe(detectHostOs(process.platform));
  });

  test("fingerprintDeclaredOs reads the top-level fpgen os field case-insensitively", () => {
    expect(fingerprintDeclaredOs({ os: "Windows" })).toBe("windows");
    expect(fingerprintDeclaredOs({ os: "windows" })).toBe("windows");
    expect(fingerprintDeclaredOs({ os: "LINUX" })).toBe("linux");
    expect(fingerprintDeclaredOs({ os: "macOS" })).toBe("macos");
    // No recognizable OS: opaque fakes, non-string values, unknown strings.
    expect(fingerprintDeclaredOs({ seed: "s" })).toBeNull();
    expect(fingerprintDeclaredOs({ os: 42 })).toBeNull();
    expect(fingerprintDeclaredOs({ os: "amiga" })).toBeNull();
    expect(fingerprintDeclaredOs({})).toBeNull();
  });
});

describe("ProfileStore host-consistent fingerprint migration", () => {
  // Derived at runtime so the tests are hermetic on any host platform.
  const host: HostOs = detectHostOs();
  const hostLabel = FPGEN_OS_LABELS[host];
  const foreign: HostOs = host === "windows" ? "linux" : "windows";
  const foreignLabel = FPGEN_OS_LABELS[foreign];

  /** A fake fpgen draw declaring the given fpgen OS label. */
  function fakeDraw(label: string): Record<string, unknown> {
    return {
      navigator: { userAgent: `Mozilla/5.0 (${label}; Fake/1.0)` },
      screen: { width: 1920, height: 1080 },
      os: label,
    };
  }

  test("a saved fingerprint declaring a foreign OS is migrated to a fresh host-OS draw; data preserved; the next commit persists it", async () => {
    const rootDir = makeRootDir();
    const logs: Record<string, unknown>[] = [];
    const freshHostDraw = fakeDraw(hostLabel);
    const store = new ProfileStore({
      rootDir,
      browserVersion: "b1",
      log: (fields) => logs.push(fields),
      generateFingerprint: () => freshHostDraw,
    });
    // A legacy profile: created when the generator drew cross-OS, so its
    // meta.json declares the FOREIGN OS, with real user data (cookies).
    const legacyFingerprint = fakeDraw(foreignLabel);
    await commitProfile(
      store,
      rootDir,
      "prof-1",
      "sess-1",
      { "cookies.sqlite": "cookie-bytes" },
      "b1",
      legacyFingerprint,
    );

    const restored = store.prepare("prof-1", "sess-2");
    expect(restored.status).toBe("restored");
    // The profile DATA (cookies) is preserved in the staging dir...
    expect(fs.readFileSync(path.join(restored.stagingDir, "cookies.sqlite"), "utf8")).toBe(
      "cookie-bytes",
    );
    // ...but the fingerprint is the fresh host-OS draw, not the saved one.
    expect(restored.fingerprint).toEqual(freshHostDraw);
    expect(restored.fingerprint).not.toEqual(legacyFingerprint);

    // Metadata-only migration log (ids + OS names, never file contents).
    const migrated = logs.find((f) => f.event === "profile.fingerprint_migrated");
    expect(migrated).toBeDefined();
    expect(migrated).toMatchObject({
      profileId: "prof-1",
      sessionId: "sess-2",
      fromOs: foreign,
      toOs: host,
    });
    expect(JSON.stringify(migrated)).not.toContain("cookie-bytes");

    // The next commit persists the migrated fingerprint in meta.json...
    await store.commit("prof-1", "sess-2", {
      browserVersion: "b1",
      fingerprint: restored.fingerprint,
    });
    expect(readMeta(rootDir, "prof-1").fingerprint).toEqual(freshHostDraw);
    // ...and the following restore no longer migrates (the stored fingerprint
    // now declares the host OS).
    const logsBefore = logs.length;
    const again = store.prepare("prof-1", "sess-3");
    expect(again.status).toBe("restored");
    expect(again.fingerprint).toEqual(freshHostDraw);
    expect(logs.slice(logsBefore).some((f) => f.event === "profile.fingerprint_migrated")).toBe(
      false,
    );
  });

  test("no migration when the saved fingerprint already matches the host OS (case-insensitive)", async () => {
    const rootDir = makeRootDir();
    const logs: Record<string, unknown>[] = [];
    // The generator would draw a FOREIGN-OS fingerprint — migration must not
    // fire anyway, because the SAVED fingerprint already matches the host.
    const store = new ProfileStore({
      rootDir,
      browserVersion: "b1",
      log: (fields) => logs.push(fields),
      generateFingerprint: () => fakeDraw(foreignLabel),
    });
    // Uppercased host label: matches only via the case-insensitive comparison.
    const matching = fakeDraw(hostLabel.toUpperCase());
    await commitProfile(
      store,
      rootDir,
      "prof-1",
      "sess-1",
      { "prefs.js": "// fake" },
      "b1",
      matching,
    );

    const restored = store.prepare("prof-1", "sess-2");
    expect(restored.status).toBe("restored");
    expect(restored.fingerprint).toEqual(matching);
    expect(logs.some((f) => f.event === "profile.fingerprint_migrated")).toBe(false);
  });

  test("no migration for an opaque fake fingerprint without an os field (continuity)", async () => {
    const rootDir = makeRootDir();
    const logs: Record<string, unknown>[] = [];
    const store = new ProfileStore({
      rootDir,
      browserVersion: "b1",
      log: (fields) => logs.push(fields),
      generateFingerprint: () => fakeDraw(foreignLabel),
    });
    const opaque = { seed: "s" };
    await commitProfile(
      store,
      rootDir,
      "prof-1",
      "sess-1",
      { "prefs.js": "// fake" },
      "b1",
      opaque,
    );

    const restored = store.prepare("prof-1", "sess-2");
    expect(restored.status).toBe("restored");
    // The opaque fake rides through unchanged even though the generator
    // would draw a different (foreign-OS) fingerprint.
    expect(restored.fingerprint).toEqual(opaque);
    expect(logs.some((f) => f.event === "profile.fingerprint_migrated")).toBe(false);
  });

  test("a migration generator failure falls back to the saved fingerprint and logs metadata only", async () => {
    const rootDir = makeRootDir();
    const logs: Record<string, unknown>[] = [];
    let draws = 0;
    const store = new ProfileStore({
      rootDir,
      browserVersion: "b1",
      log: (fields) => logs.push(fields),
      generateFingerprint: () => {
        draws += 1;
        if (draws > 1) throw new Error("fpgen model dir not mounted");
        return fakeDraw(hostLabel);
      },
    });
    const legacyFingerprint = fakeDraw(foreignLabel);
    // commitProfile's initial prepare consumes the first (working) draw.
    await commitProfile(
      store,
      rootDir,
      "prof-1",
      "sess-1",
      { "cookies.sqlite": "cookie-bytes" },
      "b1",
      legacyFingerprint,
    );

    // The restore's migration draw is the second one — it throws.
    const restored = store.prepare("prof-1", "sess-2");
    expect(restored.status).toBe("restored");
    // Fallback: the saved fingerprint rides through (pre-migration behavior),
    // data preserved, and the failure is logged metadata-only.
    expect(restored.fingerprint).toEqual(legacyFingerprint);
    expect(fs.readFileSync(path.join(restored.stagingDir, "cookies.sqlite"), "utf8")).toBe(
      "cookie-bytes",
    );
    const failed = logs.find((f) => f.event === "profile.fingerprint_migration_failed");
    expect(failed).toBeDefined();
    expect(failed).toMatchObject({ profileId: "prof-1", sessionId: "sess-2" });
    expect(JSON.stringify(failed)).not.toContain("cookie-bytes");
    expect(logs.some((f) => f.event === "profile.fingerprint_migrated")).toBe(false);
  });
});

describe("ProfileStore prepare refusals (profile_unrestorable)", () => {
  test("corrupt meta.json (invalid JSON) is refused", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    fs.writeFileSync(path.join(rootDir, "prof-1", "meta.json"), "not json{");
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
  });

  test("schemaVersion mismatch is refused", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    const metaPath = path.join(rootDir, "prof-1", "meta.json");
    const meta = readMeta(rootDir, "prof-1");
    fs.writeFileSync(metaPath, JSON.stringify({ ...meta, schemaVersion: 2 }));
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
  });

  test("meta.json with a wrong shape (fingerprint not an object) is refused", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    const metaPath = path.join(rootDir, "prof-1", "meta.json");
    const meta = readMeta(rootDir, "prof-1");
    fs.writeFileSync(metaPath, JSON.stringify({ ...meta, fingerprint: ["not", "an", "object"] }));
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
  });

  test("browserVersion mismatch is refused; empty configured version skips the check", async () => {
    const rootDir = makeRootDir();
    // Store configured for b2, profile committed with b1.
    const store = makeStore(rootDir, "b2");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" }, "b1");
    const err = expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expect(err.message).toBe("profile browser version mismatch");

    // An empty configured browserVersion (local dev) skips the version check.
    const devStore = makeStore(rootDir, "");
    const restored = devStore.prepare("prof-1", "sess-3");
    expect(restored.status).toBe("restored");
  });

  test("a symlinked meta.json is refused (O_NOFOLLOW)", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    const outside = path.join(makeRootDir(), "meta.json");
    fs.writeFileSync(outside, fs.readFileSync(path.join(rootDir, "prof-1", "meta.json")));
    fs.rmSync(path.join(rootDir, "prof-1", "meta.json"));
    fs.symlinkSync(outside, path.join(rootDir, "prof-1", "meta.json"));
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
  });

  test("a symlinked profile dir is refused", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    // Move the real profile away and replace it with a symlink.
    const away = path.join(makeRootDir(), "away");
    fs.renameSync(path.join(rootDir, "prof-1"), away);
    fs.symlinkSync(away, path.join(rootDir, "prof-1"));
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
  });

  test("a symlink anywhere inside the saved profile tree is refused", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "sub/deep.txt": "deep" });
    fs.symlinkSync("/etc/passwd", path.join(rootDir, "prof-1", "profile", "sub", "evil.link"));
    const err = expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expect(err.message).toBe("profile contains an unsafe entry");
  });

  // Special files and hardlinks are refused alongside
  // symlinks — the tree walk rejects ANY entry that is not a plain regular
  // file or directory, plus regular files with link count > 1.
  test("a hardlinked regular file inside the saved profile tree is refused (round-5 finding 1)", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "prefs.js": "prefs" });
    // Create a hardlink: same inode reachable from outside the profile tree.
    const outside = path.join(makeRootDir(), "outside.txt");
    fs.writeFileSync(outside, "host-secret");
    fs.linkSync(outside, path.join(rootDir, "prof-1", "profile", "hardlinked.txt"));
    const err = expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expect(err.message).toBe("profile contains an unsafe entry");
    expect(err.entry).toBe("hardlinked.txt");
  });

  test("a FIFO inside the saved profile tree is refused (round-5 finding 1)", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "prefs.js": "prefs" });
    const fifoPath = path.join(rootDir, "prof-1", "profile", "evil.fifo");
    // mkfifo via shell; skip the test when unavailable (non-POSIX).
    try {
      Bun.spawnSync(["mkfifo", fifoPath]);
    } catch {
      return; // mkfifo unavailable — skip
    }
    if (!fs.existsSync(fifoPath)) return; // mkfifo failed — skip
    const err = expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expect(err.message).toBe("profile contains an unsafe entry");
    expect(err.entry).toBe("evil.fifo");
  });

  test("a hardlinked regular file in the staging tree refuses the commit (round-5 finding 1)", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    const prepared = store.prepare("prof-1", "sess-1");
    fs.writeFileSync(path.join(prepared.stagingDir, "prefs.js"), "prefs");
    const outside = path.join(makeRootDir(), "outside.txt");
    fs.writeFileSync(outside, "host-secret");
    fs.linkSync(outside, path.join(prepared.stagingDir, "hardlinked.txt"));
    const err = await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: { seed: "s" } }),
      "profile_unrestorable",
    );
    expect(err.message).toBe("staging contains an unsafe entry");
    // Fail closed: the tainted tree is gone and nothing was saved.
    expect(fs.existsSync(prepared.stagingDir)).toBe(false);
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
  });

  test("a FIFO in the staging tree refuses the commit and wipes the staging dir (round-5 finding 1)", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    const prepared = store.prepare("prof-1", "sess-1");
    fs.writeFileSync(path.join(prepared.stagingDir, "prefs.js"), "prefs");
    const fifoPath = path.join(prepared.stagingDir, "evil.fifo");
    try {
      Bun.spawnSync(["mkfifo", fifoPath]);
    } catch {
      return; // mkfifo unavailable — skip
    }
    if (!fs.existsSync(fifoPath)) return; // mkfifo failed — skip
    const err = await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: { seed: "s" } }),
      "profile_unrestorable",
    );
    expect(err.message).toBe("staging contains an unsafe entry");
    expect(fs.existsSync(prepared.stagingDir)).toBe(false);
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
  });

  test("a normal regular-file/directory tree still passes the safety walk (round-5 finding 1)", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    // Nested dirs, regular files, empty dirs — all valid.
    await commitProfile(store, rootDir, "prof-1", "sess-1", {
      "prefs.js": "prefs",
      "sub/deep/nested.txt": "nested",
      "another/file.txt": "data",
    });
    // An empty directory is fine too.
    const prepared = store.prepare("prof-1", "sess-2");
    expect(prepared.status).toBe("restored");
    fs.mkdirSync(path.join(prepared.stagingDir, "emptydir"));
    await store.commit("prof-1", "sess-2", { browserVersion: "b1", fingerprint: { seed: "s" } });
    expect(fs.existsSync(path.join(rootDir, "prof-1", "profile", "emptydir"))).toBe(true);
  });

  // Malformed-tree validation — empty fingerprint and
  // empty profile/ dir are refused as profile_unrestorable.
  test("an empty fingerprint object in meta.json is refused (round-5 finding 5)", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    const metaPath = path.join(rootDir, "prof-1", "meta.json");
    const meta = readMeta(rootDir, "prof-1");
    fs.writeFileSync(metaPath, JSON.stringify({ ...meta, fingerprint: {} }));
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
  });

  test("an empty profile/ user-data dir is refused (round-5 finding 5)", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    // Empty out the profile/ dir (keep the dir itself).
    const profileDataDir = path.join(rootDir, "prof-1", "profile");
    for (const entry of fs.readdirSync(profileDataDir)) {
      fs.rmSync(path.join(profileDataDir, entry), { recursive: true, force: true });
    }
    const err = expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expect(err.message).toBe("profile data dir is empty");
  });
});

describe("ProfileStore commit symlink fail-closed", () => {
  test("a symlink in the staging tree refuses the commit AND wipes the staging dir", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    const prepared = store.prepare("prof-1", "sess-1");
    fs.writeFileSync(path.join(prepared.stagingDir, "real.txt"), "data");
    fs.symlinkSync("/etc/passwd", path.join(prepared.stagingDir, "evil.link"));
    const err = await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: {} }),
      "profile_unrestorable",
    );
    expect(err.message).toBe("staging contains an unsafe entry");
    // Fail closed: the tainted tree is gone and nothing was saved.
    expect(fs.existsSync(prepared.stagingDir)).toBe(false);
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
  });

  test("a nested symlink deep in the staging tree is also caught", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    const prepared = store.prepare("prof-1", "sess-1");
    fs.mkdirSync(path.join(prepared.stagingDir, "a", "b"), { recursive: true });
    fs.symlinkSync("/etc", path.join(prepared.stagingDir, "a", "b", "link"));
    await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: {} }),
      "profile_unrestorable",
    );
    expect(fs.existsSync(prepared.stagingDir)).toBe(false);
  });
});

describe("ProfileStore commit transient stripping", () => {
  test("commit strips caches and locks from the saved profile", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    const prepared = store.prepare("prof-1", "sess-1");
    // cache2 as a directory (the real shape), the rest as files.
    fs.mkdirSync(path.join(prepared.stagingDir, "cache2"));
    fs.writeFileSync(path.join(prepared.stagingDir, "cache2", "entry"), "x");
    for (const name of [
      "startupCache",
      "thumbnails",
      "safebrowsing",
      "shader-cache",
      ".parentlock",
      "parent.lock",
      "lock",
      ".lock",
    ]) {
      fs.writeFileSync(path.join(prepared.stagingDir, name), "transient");
    }
    fs.writeFileSync(path.join(prepared.stagingDir, "keep.txt"), "keep");
    fs.mkdirSync(path.join(prepared.stagingDir, "keepdir"));
    await store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: { seed: "s" } });
    const saved = fs.readdirSync(path.join(rootDir, "prof-1", "profile")).sort();
    expect(saved).toEqual(["keep.txt", "keepdir"]);
  });

  test("a transient lock that is a SYMLINK (real Firefox .parentlock) is stripped, not refused", async () => {
    // Regression test for the isolated-e2e failure: Firefox creates
    // .parentlock as a symlink on Linux, and the commit used to walk for
    // symlinks BEFORE stripping transients — refusing every real Firefox
    // profile ("staging contains an unsafe entry") so profileSaved never became
    // true. Transients are stripped first (rmSync never follows links), then
    // the walk covers exactly what persists.
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    const prepared = store.prepare("prof-1", "sess-1");
    fs.writeFileSync(path.join(prepared.stagingDir, "prefs.js"), "// profile data");
    // The real Firefox lock shape: a symlink named .parentlock.
    fs.symlinkSync("/etc/hostname", path.join(prepared.stagingDir, ".parentlock"));
    // A symlink inside a transient cache dir is stripped with the dir.
    fs.mkdirSync(path.join(prepared.stagingDir, "cache2"));
    fs.symlinkSync("/etc/hostname", path.join(prepared.stagingDir, "cache2", "escape"));

    await store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: { seed: "s" } });

    const saved = fs.readdirSync(path.join(rootDir, "prof-1", "profile")).sort();
    expect(saved).toEqual(["prefs.js"]);
    expect(fs.readFileSync(path.join(rootDir, "prof-1", "profile", "prefs.js"), "utf8")).toBe(
      "// profile data",
    );
  });

  test("a non-transient symlink is still refused, and the log names the entry", async () => {
    const rootDir = makeRootDir();
    const logs: Record<string, unknown>[] = [];
    const store = new ProfileStore({
      rootDir,
      browserVersion: "b1",
      log: (fields) => logs.push(fields),
      generateFingerprint: () => FAKE_FINGERPRINT,
    });
    const prepared = store.prepare("prof-1", "sess-1");
    fs.writeFileSync(path.join(prepared.stagingDir, "prefs.js"), "x");
    fs.mkdirSync(path.join(prepared.stagingDir, "sub"));
    fs.symlinkSync("/etc/hostname", path.join(prepared.stagingDir, "sub", "escape-link"));

    await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: {} }),
      "profile_unrestorable",
    );
    // The tree was wiped and nothing was saved.
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
    expect(fs.existsSync(prepared.stagingDir)).toBe(false);
    const rejected = logs.find((f) => f.event === "profile.unsafe_entry_rejected");
    expect(rejected).toBeDefined();
    expect(rejected?.location).toBe("staging");
    expect(rejected?.entry).toBe(path.join("sub", "escape-link"));
  });
});

describe("ProfileStore staging lifecycle", () => {
  test("discardStaging removes one staging dir and never throws when absent", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir);
    const a = store.prepare("prof-1", "sess-1");
    const b = store.prepare("prof-2", "sess-2");
    store.discardStaging("sess-1");
    expect(fs.existsSync(a.stagingDir)).toBe(false);
    expect(fs.existsSync(b.stagingDir)).toBe(true);
    // Idempotent / best-effort on an absent dir.
    store.discardStaging("sess-1");
    store.discardStaging("sess-never-existed");
  });

  test("wipeStaging empties .staging but keeps the dir itself", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir);
    store.prepare("prof-1", "sess-1");
    store.prepare("prof-2", "sess-2");
    // A junk entry that does NOT match the commit temp shape (.new-<id>-<hex>
    // / .old-<id>-<hex>) — temp-shaped entries have crash-recovery semantics
    // (see the recovery tests below) and are not plain junk.
    fs.mkdirSync(path.join(rootDir, ".staging", "stale-junk"));
    store.wipeStaging();
    const staging = path.join(rootDir, ".staging");
    expect(fs.readdirSync(staging)).toEqual([]);
    expect(fs.statSync(staging).isDirectory()).toBe(true);
    // Still usable afterwards.
    const prepared = store.prepare("prof-3", "sess-3");
    expect(prepared.status).toBe("created");
  });
});

describe("ProfileStore deleteProfile and id validation", () => {
  test("deleteProfile removes a saved profile (true) and returns false when absent", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    expect(store.deleteProfile("prof-1")).toBe(true);
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
    expect(store.deleteProfile("prof-1")).toBe(false);
    expect(store.deleteProfile("never-existed")).toBe(false);
  });

  test("deleteProfile unlinks a symlinked entry without touching the target", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    const away = path.join(makeRootDir(), "away");
    fs.renameSync(path.join(rootDir, "prof-1"), away);
    fs.symlinkSync(away, path.join(rootDir, "prof-1"));
    expect(store.deleteProfile("prof-1")).toBe(true);
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
    // The link target survives: rm never follows the symlink.
    expect(fs.existsSync(path.join(away, "profile", "a.txt"))).toBe(true);
  });

  test("every id-taking method rejects an invalid id shape with profile_io", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    const bad = "../x";
    expectStoreError(() => store.prepare(bad, "sess-9"), "profile_io");
    expectStoreError(() => store.prepare("prof-9", bad), "profile_io");
    await expectStoreErrorAsync(
      () => store.commit(bad, "sess-9", { browserVersion: "b1", fingerprint: {} }),
      "profile_io",
    );
    await expectStoreErrorAsync(
      () => store.commit("prof-9", bad, { browserVersion: "b1", fingerprint: {} }),
      "profile_io",
    );
    expectStoreError(() => store.discardStaging(bad), "profile_io");
    expectStoreError(() => store.deleteProfile(bad), "profile_io");
    expectStoreError(() => store.gc([bad]), "profile_io");
    // The store is unharmed by the refused calls.
    expect(store.listProfileIds()).toEqual(["prof-1"]);
    expect(fs.existsSync(path.join(rootDir, "prof-1", "profile", "a.txt"))).toBe(true);
  });

  test("leading-dot ids (path traversal: ., .., .staging, .new-*) are rejected everywhere", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    // These matched the old /^[A-Za-z0-9._-]{1,64}$/ shape and would make
    // path.join(root, id) escape the store root on rmSync.
    for (const bad of [".", "..", ".staging", ".new-x", ".old-x", "..x"]) {
      expectStoreError(() => store.prepare(bad, "sess-9"), "profile_io");
      expectStoreError(() => store.prepare("prof-9", bad), "profile_io");
      expectStoreError(() => store.discardStaging(bad), "profile_io");
      expectStoreError(() => store.deleteProfile(bad), "profile_io");
      expectStoreError(() => store.gc([bad]), "profile_io");
      await expectStoreErrorAsync(
        () => store.commit(bad, "sess-9", { browserVersion: "b1", fingerprint: {} }),
        "profile_io",
      );
    }
    // The whole store — including .staging itself — is unharmed.
    expect(store.listProfileIds()).toEqual(["prof-1"]);
    expect(fs.statSync(path.join(rootDir, ".staging")).isDirectory()).toBe(true);
    expect(fs.existsSync(path.join(rootDir, "prof-1", "profile", "a.txt"))).toBe(true);
    expect(fs.existsSync(path.join(rootDir, "prof-1", "meta.json"))).toBe(true);
  });
});

describe("ProfileStore gc", () => {
  test("gc keeps listed ids, removes unlisted and symlinked entries, wipes .staging", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    for (const id of ["keep-1", "keep-2", "drop-1"]) {
      await commitProfile(store, rootDir, id, `sess-${id}`, { "a.txt": id }, "b1", { seed: id });
    }
    // A symlinked root entry: not a valid profile, must be unlinked (target kept).
    const outside = makeRootDir();
    fs.writeFileSync(path.join(outside, "target.txt"), "target");
    fs.symlinkSync(outside, path.join(rootDir, "link-1"));
    // A plain file with a valid-looking name is not a profile: left alone.
    fs.writeFileSync(path.join(rootDir, "note.txt"), "not a profile");
    // A crash leftover in .staging.
    store.prepare("prof-x", "sess-stale");

    const result = store.gc(["keep-1", "keep-2"]);
    expect(result.removedProfiles.sort()).toEqual(["drop-1", "link-1"]);
    expect(store.listProfileIds()).toEqual(["keep-1", "keep-2"]);
    expect(fs.existsSync(path.join(rootDir, "drop-1"))).toBe(false);
    expect(fs.existsSync(path.join(rootDir, "link-1"))).toBe(false);
    // The symlink target is untouched.
    expect(fs.existsSync(path.join(outside, "target.txt"))).toBe(true);
    expect(fs.existsSync(path.join(rootDir, "note.txt"))).toBe(true);
    expect(fs.readdirSync(path.join(rootDir, ".staging"))).toEqual([]);
    // Kept profiles still restore.
    expect(store.prepare("keep-1", "sess-new").status).toBe("restored");
  });

  test("gc with an empty keep list removes every saved profile", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    await commitProfile(store, rootDir, "prof-2", "sess-2", { "a.txt": "a" });
    const result = store.gc([]);
    expect(result.removedProfiles.sort()).toEqual(["prof-1", "prof-2"]);
    expect(store.listProfileIds()).toEqual([]);
  });

  test("gc never touches a live session's staging dir or its profile", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    await commitProfile(store, rootDir, "prof-2", "sess-2", { "a.txt": "b" });
    // A live session of prof-1: its staging dir holds the running browser's
    // user-data dir; prof-1's saved dir must survive even though the Hub
    // keep-list (here: empty) does not name it.
    const live = store.prepare("prof-1", "sess-live");
    fs.writeFileSync(path.join(live.stagingDir, "live.txt"), "live");
    // A crash leftover from a dead session: still collected.
    store.prepare("prof-2", "sess-stale");

    const result = store.gc([], ["sess-live"], ["prof-1"]);
    expect(result.removedProfiles).toEqual(["prof-2"]);
    // The live staging dir and its content survive.
    expect(fs.existsSync(path.join(live.stagingDir, "live.txt"))).toBe(true);
    // The stale staging dir was wiped.
    expect(fs.existsSync(path.join(rootDir, ".staging", "sess-stale"))).toBe(false);
    // The active profile survived despite the empty keep-list.
    expect(fs.existsSync(path.join(rootDir, "prof-1", "meta.json"))).toBe(true);
    expect(store.listProfileIds()).toEqual(["prof-1"]);
  });

  test("wipeStaging skips the excepted session ids", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    store.prepare("prof-1", "sess-keep");
    store.prepare("prof-1", "sess-drop");
    store.wipeStaging(["sess-keep"]);
    expect(fs.readdirSync(path.join(rootDir, ".staging")).sort()).toEqual(["sess-keep"]);
  });
});

describe("ProfileStore listProfileIds", () => {
  test("lists only real saved profile dirs", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    expect(store.listProfileIds()).toEqual([]);
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    await commitProfile(store, rootDir, "prof-2", "sess-2", { "a.txt": "a" });
    // An uncommitted staging dir is not a saved profile.
    store.prepare("prof-3", "sess-3");
    // A symlinked root entry is not listed.
    fs.symlinkSync(path.join(rootDir, "prof-1"), path.join(rootDir, "prof-link"));
    // A directory whose name does not match the id shape is not listed.
    fs.mkdirSync(path.join(rootDir, "not a profile"));
    expect(store.listProfileIds()).toEqual(["prof-1", "prof-2"]);
  });
});

describe("ProfileStore logging", () => {
  test("logs metadata only (events, ids, statuses) — never file contents", async () => {
    const rootDir = makeRootDir();
    const logs: Record<string, unknown>[] = [];
    const store = new ProfileStore({
      rootDir,
      browserVersion: "b1",
      log: (fields) => logs.push(fields),
      generateFingerprint: () => FAKE_FINGERPRINT,
    });
    const prepared = store.prepare("prof-1", "sess-1");
    fs.writeFileSync(path.join(prepared.stagingDir, "secret.txt"), "top-secret-content");
    await store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: { seed: "s" } });
    store.prepare("prof-1", "sess-2");
    store.deleteProfile("prof-1");
    store.gc([]);
    expect(logs.length).toBeGreaterThan(0);
    for (const fields of logs) {
      expect(typeof fields.event).toBe("string");
      expect((fields.event as string).startsWith("profile.")).toBe(true);
      // No log field may carry file contents.
      expect(JSON.stringify(fields)).not.toContain("top-secret-content");
    }
    const events = logs.map((f) => f.event);
    expect(events).toContain("profile.prepared");
    expect(events).toContain("profile.committed");
    expect(events).toContain("profile.deleted");
  });
});

// ---------------------------------------------------------------------------
// Crash recovery for interrupted commits
// ---------------------------------------------------------------------------

/**
 * Builds a commit temp entry (.new-<id>-<hex> / .old-<id>-<hex>) under
 * .staging — the state a crash between the commit renames leaves behind.
 * The meta defaults to a valid b1 meta; rawMeta overrides it with raw bytes
 * (corrupt candidate); noProfileDir omits the profile/ dir.
 */
function makeTempEntry(
  rootDir: string,
  kind: "new" | "old",
  profileId: string,
  hex: string,
  opts: {
    files?: Record<string, string>;
    fingerprint?: Record<string, unknown>;
    rawMeta?: string;
    noProfileDir?: boolean;
  } = {},
): string {
  const dir = path.join(rootDir, ".staging", `.${kind}-${profileId}-${hex}`);
  fs.mkdirSync(dir, { recursive: true });
  if (opts.noProfileDir !== true) {
    const profileDir = path.join(dir, "profile");
    fs.mkdirSync(profileDir, { recursive: true });
    for (const [name, content] of Object.entries(opts.files ?? { "a.txt": "data" })) {
      fs.writeFileSync(path.join(profileDir, name), content);
    }
  }
  const meta =
    opts.rawMeta ??
    JSON.stringify({
      schemaVersion: PROFILE_SCHEMA_VERSION,
      browserVersion: "b1",
      fingerprint: opts.fingerprint ?? { seed: "s" },
    });
  fs.writeFileSync(path.join(dir, "meta.json"), meta);
  return dir;
}

describe("ProfileStore crash recovery for interrupted commits (round-4 finding 2)", () => {
  test("old+new with the root absent recovers the completed .new candidate", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    // Crash state: the old profile was moved aside (.old-*) and the fully
    // built .new-* never got renamed into place; <root>/prof-1 is absent.
    makeTempEntry(rootDir, "old", "prof-1", "aaaaaaaa", {
      files: { "old.txt": "old" },
      fingerprint: { seed: "old" },
    });
    makeTempEntry(rootDir, "new", "prof-1", "bbbbbbbb", {
      files: { "new.txt": "new" },
      fingerprint: { seed: "new" },
    });
    store.wipeStaging();
    // The .new candidate (fully built before the swap) wins.
    expect(fs.readFileSync(path.join(rootDir, "prof-1", "profile", "new.txt"), "utf8")).toBe("new");
    expect(fs.existsSync(path.join(rootDir, "prof-1", "profile", "old.txt"))).toBe(false);
    // The other temp entries were cleaned up.
    expect(fs.readdirSync(path.join(rootDir, ".staging"))).toEqual([]);
    // No silent fresh-create: prepare restores the recovered fingerprint.
    const restored = store.prepare("prof-1", "sess-9");
    expect(restored.status).toBe("restored");
    expect(restored.fingerprint).toEqual({ seed: "new" });
  });

  test("only an .old leftover (root absent) is recovered", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    makeTempEntry(rootDir, "old", "prof-1", "cccccccc", {
      files: { "a.txt": "old-data" },
      fingerprint: { seed: "old" },
    });
    store.wipeStaging();
    const restored = store.prepare("prof-1", "sess-9");
    expect(restored.status).toBe("restored");
    expect(restored.fingerprint).toEqual({ seed: "old" });
    expect(fs.readFileSync(path.join(restored.stagingDir, "a.txt"), "utf8")).toBe("old-data");
  });

  test("only a .new leftover (root absent) is recovered", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    makeTempEntry(rootDir, "new", "prof-1", "dddddddd", {
      files: { "a.txt": "new-data" },
      fingerprint: { seed: "new" },
    });
    store.wipeStaging();
    const restored = store.prepare("prof-1", "sess-9");
    expect(restored.status).toBe("restored");
    expect(restored.fingerprint).toEqual({ seed: "new" });
  });

  test("stale temp leftovers are removed when the root profile exists", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "saved" });
    // Leftovers of a completed swap (crash after the new rename, before the
    // old temp was dropped).
    makeTempEntry(rootDir, "new", "prof-1", "eeeeeeee", { files: { "x.txt": "x" } });
    makeTempEntry(rootDir, "old", "prof-1", "ffffffff", { files: { "y.txt": "y" } });
    store.wipeStaging();
    // The saved profile is untouched and the temps are gone.
    expect(fs.readFileSync(path.join(rootDir, "prof-1", "profile", "a.txt"), "utf8")).toBe("saved");
    expect(fs.readdirSync(path.join(rootDir, ".staging"))).toEqual([]);
    expect(store.prepare("prof-1", "sess-9").status).toBe("restored");
  });

  test("a corrupt .new candidate falls back to a valid .old candidate", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    makeTempEntry(rootDir, "new", "prof-1", "aaaaaaaa", { rawMeta: "not json{" });
    makeTempEntry(rootDir, "old", "prof-1", "bbbbbbbb", {
      files: { "a.txt": "old-data" },
      fingerprint: { seed: "old" },
    });
    store.wipeStaging();
    // The corrupt .new temp was cleaned up with the recovery.
    expect(fs.readdirSync(path.join(rootDir, ".staging"))).toEqual([]);
    const restored = store.prepare("prof-1", "sess-9");
    expect(restored.status).toBe("restored");
    expect(restored.fingerprint).toEqual({ seed: "old" });
  });

  test("no valid candidate fails explicitly: the invalid candidate is restored so prepare refuses (no silent created)", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    makeTempEntry(rootDir, "new", "prof-1", "cccccccc", { rawMeta: "not json{" });
    store.wipeStaging();
    // The only saved bytes were NOT deleted — the invalid candidate was
    // renamed into place.
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(true);
    // prepare refuses loudly (profile_unrestorable) instead of silently
    // fresh-creating an empty profile under the id.
    expectStoreError(() => store.prepare("prof-1", "sess-9"), "profile_unrestorable");
  });

  test("a candidate without a profile/ dir does not validate", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    makeTempEntry(rootDir, "new", "prof-1", "dddddddd", { noProfileDir: true });
    makeTempEntry(rootDir, "old", "prof-1", "eeeeeeee", {
      files: { "a.txt": "old-data" },
      fingerprint: { seed: "old" },
    });
    store.wipeStaging();
    const restored = store.prepare("prof-1", "sess-9");
    expect(restored.status).toBe("restored");
    expect(restored.fingerprint).toEqual({ seed: "old" });
  });

  test("a revoked profile id is never recovered from temp leftovers", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    store.revokeProfile("prof-1"); // tombstone (no saved bytes yet)
    makeTempEntry(rootDir, "new", "prof-1", "ffffffff", { files: { "a.txt": "data" } });
    store.wipeStaging();
    // The revoke intent wins: temps wiped, nothing resurrected.
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
    expect(fs.readdirSync(path.join(rootDir, ".staging"))).toEqual([]);
    expectStoreError(() => store.prepare("prof-1", "sess-9"), "profile_unrestorable");
  });
});

// ---------------------------------------------------------------------------
// Revocation tombstones
// ---------------------------------------------------------------------------

describe("ProfileStore revocation tombstones (round-4 finding 3)", () => {
  test("revokeProfile tombstones the id, deletes the bytes, and prepare/commit refuse it", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    expect(store.isProfileRevoked("prof-1")).toBe(false);
    expect(store.revokeProfile("prof-1")).toBe(true);
    expect(store.isProfileRevoked("prof-1")).toBe(true);
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-2", { browserVersion: "b1", fingerprint: {} }),
      "profile_unrestorable",
    );
  });

  test("commit refuses a revoked id even with a live staging dir (caller discards it)", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    const prepared = store.prepare("prof-1", "sess-1");
    fs.writeFileSync(path.join(prepared.stagingDir, "a.txt"), "a");
    store.revokeProfile("prof-1");
    await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: {} }),
      "profile_unrestorable",
    );
    // The refused commit never touched the staging dir — the caller
    // (teardownSession) discards it.
    expect(fs.existsSync(prepared.stagingDir)).toBe(true);
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
  });

  test("revoking an absent profile still tombstones the id", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    expect(store.revokeProfile("prof-1")).toBe(false);
    expect(store.isProfileRevoked("prof-1")).toBe(true);
    expectStoreError(() => store.prepare("prof-1", "sess-1"), "profile_unrestorable");
  });
});

// --- Egress identity: additive locale/timezone in meta.json -------------------

describe("profile-store egress identity (0.9.18)", () => {
  test("commit freezes the resolved locale/timezone additively into meta.json", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir);
    const prepared = store.prepare("bp_1", "bs_1");
    expect(prepared.status).toBe("created");
    expect(prepared.locale).toBeUndefined();
    expect(prepared.timezone).toBeUndefined();
    fs.writeFileSync(path.join(prepared.stagingDir, "prefs.js"), "// fake");
    await store.commit("bp_1", "bs_1", {
      browserVersion: "b1",
      fingerprint: FAKE_FINGERPRINT,
      locale: "pl-PL",
      timezone: "Europe/Warsaw",
    });
    const meta = readMeta(rootDir, "bp_1") as SavedMeta & { locale?: string; timezone?: string };
    expect(meta.locale).toBe("pl-PL");
    expect(meta.timezone).toBe("Europe/Warsaw");
    expect(meta.schemaVersion).toBe(PROFILE_SCHEMA_VERSION);
  });

  test("a restore returns the frozen values and they win over nothing else (prepare only reads)", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir);
    await commitProfile(store, rootDir, "bp_1", "bs_1", { "prefs.js": "// fake" });
    // Re-commit WITH the identity (the creating session had resolved values).
    const preparedAgain = store.prepare("bp_1", "bs_2");
    fs.writeFileSync(path.join(preparedAgain.stagingDir, "prefs.js"), "// fake2");
    await store.commit("bp_1", "bs_2", {
      browserVersion: "b1",
      fingerprint: FAKE_FINGERPRINT,
      locale: "pl-PL",
      timezone: "Europe/Warsaw",
    });
    const restored = store.prepare("bp_1", "bs_3");
    expect(restored.status).toBe("restored");
    expect(restored.locale).toBe("pl-PL");
    expect(restored.timezone).toBe("Europe/Warsaw");
  });

  test("a re-commit preserves the frozen values (a repeat close never erases them)", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir);
    const prepared = store.prepare("bp_1", "bs_1");
    fs.writeFileSync(path.join(prepared.stagingDir, "prefs.js"), "// fake");
    await store.commit("bp_1", "bs_1", {
      browserVersion: "b1",
      fingerprint: FAKE_FINGERPRINT,
      locale: "pl-PL",
      timezone: "Europe/Warsaw",
    });
    // Second session: restore, then commit again carrying the effective
    // (stored) values — exactly what teardownSession does.
    const restored = store.prepare("bp_1", "bs_2");
    expect(restored.locale).toBe("pl-PL");
    fs.writeFileSync(path.join(restored.stagingDir, "prefs.js"), "// fake2");
    await store.commit("bp_1", "bs_2", {
      browserVersion: "b1",
      fingerprint: restored.fingerprint,
      ...(restored.locale !== undefined ? { locale: restored.locale } : {}),
      ...(restored.timezone !== undefined ? { timezone: restored.timezone } : {}),
    });
    const meta = readMeta(rootDir, "bp_1") as SavedMeta & { locale?: string; timezone?: string };
    expect(meta.locale).toBe("pl-PL");
    expect(meta.timezone).toBe("Europe/Warsaw");
    const restoredAgain = store.prepare("bp_1", "bs_3");
    expect(restoredAgain.locale).toBe("pl-PL");
    expect(restoredAgain.timezone).toBe("Europe/Warsaw");
  });

  test("a commit WITHOUT the fields (fallback create) writes no locale/timezone — nothing is poisoned", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir);
    await commitProfile(store, rootDir, "bp_1", "bs_1", { "prefs.js": "// fake" });
    const meta = readMeta(rootDir, "bp_1");
    expect("locale" in meta).toBe(false);
    expect("timezone" in meta).toBe(false);
    // The profile still restores cleanly and carries no frozen identity, so
    // the next open adopts the live values.
    const restored = store.prepare("bp_1", "bs_2");
    expect(restored.status).toBe("restored");
    expect(restored.locale).toBeUndefined();
    expect(restored.timezone).toBeUndefined();
  });

  test("an OLD meta.json without the fields (pre-0.9.18) still restores", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir);
    await commitProfile(store, rootDir, "bp_1", "bs_1", { "prefs.js": "// fake" });
    // Rewrite meta.json in the old shape (no locale/timezone keys at all).
    const metaPath = path.join(rootDir, "bp_1", "meta.json");
    const old = JSON.parse(fs.readFileSync(metaPath, "utf8")) as Record<string, unknown>;
    delete old.locale;
    delete old.timezone;
    fs.writeFileSync(metaPath, JSON.stringify(old, null, 2));
    const restored = store.prepare("bp_1", "bs_2");
    expect(restored.status).toBe("restored");
    expect(restored.locale).toBeUndefined();
    expect(restored.timezone).toBeUndefined();
    // commitProfile's default fingerprint rode through unchanged.
    expect(restored.fingerprint).toEqual({ seed: "s" });
  });

  test("a malformed stored locale/timezone fails the restore closed (profile_unrestorable)", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir);
    await commitProfile(store, rootDir, "bp_1", "bs_1", { "prefs.js": "// fake" });
    const metaPath = path.join(rootDir, "bp_1", "meta.json");
    const meta = JSON.parse(fs.readFileSync(metaPath, "utf8")) as Record<string, unknown>;
    meta.locale = "../etc";
    fs.writeFileSync(metaPath, JSON.stringify(meta, null, 2));
    expectStoreError(() => store.prepare("bp_1", "bs_2"), "profile_unrestorable");

    const meta2 = JSON.parse(fs.readFileSync(metaPath, "utf8")) as Record<string, unknown>;
    meta2.locale = "pl-PL";
    meta2.timezone = "Mars/Olympus";
    fs.writeFileSync(metaPath, JSON.stringify(meta2, null, 2));
    expectStoreError(() => store.prepare("bp_1", "bs_3"), "profile_unrestorable");
  });
});

// ---------------------------------------------------------------------------
// profile.prepare_rejected structured logging for every
// silent profile_unrestorable refusal branch, and commit-time meta validation.
// ---------------------------------------------------------------------------

/** Build a store that captures its structured log lines for assertions. */
function makeLoggingStore(rootDir: string, browserVersion = "b1") {
  const logs: Record<string, unknown>[] = [];
  const store = new ProfileStore({
    rootDir,
    browserVersion,
    log: (fields) => logs.push(fields),
    generateFingerprint: () => FAKE_FINGERPRINT,
  });
  return { store, logs };
}

/** Find the single profile.prepare_rejected log line, or fail the test. */
function expectPrepareRejected(
  logs: Record<string, unknown>[],
  reason: string,
  field?: string,
): Record<string, unknown> {
  const rejected = logs.filter((f) => f.event === "profile.prepare_rejected");
  expect(rejected.length).toBe(1);
  const entry = rejected[0] as Record<string, unknown>;
  expect(entry.reason).toBe(reason);
  if (field !== undefined) {
    expect(entry.field).toBe(field);
  }
  return entry;
}

describe("R09 diagnostics: profile.prepare_rejected logging", () => {
  test("corrupt meta.json (invalid JSON) emits prepare_rejected with reason meta_corrupt_json", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    fs.writeFileSync(path.join(rootDir, "prof-1", "meta.json"), "not json{");
    logs.length = 0; // clear commit/prepare logs from setup
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    const entry = expectPrepareRejected(logs, "meta_corrupt_json");
    expect(entry.profileId).toBe("prof-1");
    expect(entry.sessionId).toBe("sess-2");
    // No secret/fingerprint values in the log line.
    expect(JSON.stringify(entry)).not.toContain("seed");
    expect(JSON.stringify(entry)).not.toContain(FAKE_FINGERPRINT.navigator.userAgent);
  });

  test("schemaVersion mismatch emits prepare_rejected with reason meta_invalid_shape and field schemaVersion", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    const metaPath = path.join(rootDir, "prof-1", "meta.json");
    const meta = readMeta(rootDir, "prof-1");
    fs.writeFileSync(metaPath, JSON.stringify({ ...meta, schemaVersion: 2 }));
    logs.length = 0;
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expectPrepareRejected(logs, "meta_invalid_shape", "schemaVersion");
  });

  test("fingerprint not an object emits prepare_rejected with reason meta_invalid_shape and field fingerprint", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    const metaPath = path.join(rootDir, "prof-1", "meta.json");
    const meta = readMeta(rootDir, "prof-1");
    fs.writeFileSync(metaPath, JSON.stringify({ ...meta, fingerprint: ["not", "an", "object"] }));
    logs.length = 0;
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expectPrepareRejected(logs, "meta_invalid_shape", "fingerprint");
  });

  test("empty fingerprint object emits prepare_rejected with reason meta_invalid_shape and field fingerprint", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    const metaPath = path.join(rootDir, "prof-1", "meta.json");
    const meta = readMeta(rootDir, "prof-1");
    fs.writeFileSync(metaPath, JSON.stringify({ ...meta, fingerprint: {} }));
    logs.length = 0;
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expectPrepareRejected(logs, "meta_invalid_shape", "fingerprint");
  });

  test("malformed locale emits prepare_rejected with reason meta_invalid_shape and field locale", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    const metaPath = path.join(rootDir, "prof-1", "meta.json");
    const meta = JSON.parse(fs.readFileSync(metaPath, "utf8")) as Record<string, unknown>;
    meta.locale = "../etc";
    fs.writeFileSync(metaPath, JSON.stringify(meta));
    logs.length = 0;
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expectPrepareRejected(logs, "meta_invalid_shape", "locale");
  });

  test("browserVersion mismatch emits prepare_rejected with reason browser_version_mismatch", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir, "b2");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" }, "b1");
    logs.length = 0;
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expectPrepareRejected(logs, "browser_version_mismatch");
  });

  test("a symlinked meta.json emits prepare_rejected with reason meta_unreadable_open", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    const outside = path.join(makeRootDir(), "meta.json");
    fs.writeFileSync(outside, fs.readFileSync(path.join(rootDir, "prof-1", "meta.json")));
    fs.rmSync(path.join(rootDir, "prof-1", "meta.json"));
    fs.symlinkSync(outside, path.join(rootDir, "prof-1", "meta.json"));
    logs.length = 0;
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expectPrepareRejected(logs, "meta_unreadable_open");
  });

  test("a missing meta.json emits prepare_rejected with reason meta_unreadable_open", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    fs.rmSync(path.join(rootDir, "prof-1", "meta.json"));
    logs.length = 0;
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expectPrepareRejected(logs, "meta_unreadable_open");
  });

  test("an oversized meta.json (> MAX_META_BYTES) emits prepare_rejected with reason meta_unreadable_stat", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    // MAX_META_BYTES is 1 MiB (1024 * 1024) in profile-store.ts; a saved
    // profile meta is tiny, so anything larger means corrupt. Pad past the
    // cap with a JSON string field full of secret-looking bytes — the log
    // must never echo them.
    const secretPadding = "top-secret-padding-".repeat(60000);
    const oversized = JSON.stringify({
      schemaVersion: 1,
      browserVersion: "b1",
      fingerprint: { seed: "s", padding: secretPadding },
    });
    expect(oversized.length).toBeGreaterThan(1024 * 1024);
    fs.writeFileSync(path.join(rootDir, "prof-1", "meta.json"), oversized);
    logs.length = 0;
    const err = expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expect(err.reason).toBe("meta_unreadable_stat");
    const entry = expectPrepareRejected(logs, "meta_unreadable_stat");
    expect(entry.profileId).toBe("prof-1");
    expect(entry.sessionId).toBe("sess-2");
    // No secret/fingerprint values in the log line.
    const serialized = JSON.stringify(entry);
    expect(serialized).not.toContain("top-secret-padding");
    expect(serialized).not.toContain("seed");
  });

  test("a missing profile/ data dir emits prepare_rejected with reason data_dir_missing", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    fs.rmSync(path.join(rootDir, "prof-1", "profile"), { recursive: true, force: true });
    logs.length = 0;
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expectPrepareRejected(logs, "data_dir_missing");
  });

  test("branches that already log their own event do NOT double-log prepare_rejected", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);

    // Symlinked profile dir — already logs profile.unsafe_entry_rejected.
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "a.txt": "a" });
    const away = path.join(makeRootDir(), "away");
    fs.renameSync(path.join(rootDir, "prof-1"), away);
    fs.symlinkSync(away, path.join(rootDir, "prof-1"));
    logs.length = 0;
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expect(logs.filter((f) => f.event === "profile.prepare_rejected").length).toBe(0);
    expect(logs.filter((f) => f.event === "profile.unsafe_entry_rejected").length).toBe(1);

    // Empty data dir — already logs profile.empty_data_dir_rejected.
    const rootDir2 = makeRootDir();
    const { store: store2, logs: logs2 } = makeLoggingStore(rootDir2);
    await commitProfile(store2, rootDir2, "prof-1", "sess-1", { "a.txt": "a" });
    const dataDir = path.join(rootDir2, "prof-1", "profile");
    for (const entry of fs.readdirSync(dataDir)) {
      fs.rmSync(path.join(dataDir, entry), { recursive: true, force: true });
    }
    logs2.length = 0;
    expectStoreError(() => store2.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expect(logs2.filter((f) => f.event === "profile.prepare_rejected").length).toBe(0);
    expect(logs2.filter((f) => f.event === "profile.empty_data_dir_rejected").length).toBe(1);

    // Revoked profile — already logs profile.revoked_refused.
    const rootDir3 = makeRootDir();
    const { store: store3, logs: logs3 } = makeLoggingStore(rootDir3);
    store3.revokeProfile("prof-1");
    logs3.length = 0;
    expectStoreError(() => store3.prepare("prof-1", "sess-2"), "profile_unrestorable");
    expect(logs3.filter((f) => f.event === "profile.prepare_rejected").length).toBe(0);
    expect(logs3.filter((f) => f.event === "profile.revoked_refused").length).toBe(1);
  });

  test("prepare_rejected logs carry metadata only — no fingerprint values, no file contents", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);
    const secretFingerprint = {
      seed: "top-secret-seed-value",
      navigator: { userAgent: "SecretAgent/1.0" },
    };
    await commitProfile(
      store,
      rootDir,
      "prof-1",
      "sess-1",
      { "a.txt": "secret-content" },
      "b1",
      secretFingerprint,
    );
    // Corrupt the meta to trigger a prepare_rejected.
    fs.writeFileSync(path.join(rootDir, "prof-1", "meta.json"), "not json{");
    logs.length = 0;
    expectStoreError(() => store.prepare("prof-1", "sess-2"), "profile_unrestorable");
    for (const fields of logs) {
      const serialized = JSON.stringify(fields);
      expect(serialized).not.toContain("top-secret-seed-value");
      expect(serialized).not.toContain("SecretAgent");
      expect(serialized).not.toContain("secret-content");
    }
  });
});

describe("R09 fix: commit-time meta validation", () => {
  test("commit rejects an invalid meta payload (empty fingerprint) before any swap", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);
    const prepared = store.prepare("prof-1", "sess-1");
    fs.writeFileSync(path.join(prepared.stagingDir, "prefs.js"), "// data");
    logs.length = 0;
    // Empty fingerprint {} fails ProfileMetaDto validation.
    const err = await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: {} }),
      "profile_unrestorable",
    );
    expect(err.reason).toBe("meta_invalid_shape");
    // The commit was rejected BEFORE any swap: no saved profile, no temp dirs.
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
    const stagingEntries = fs.readdirSync(path.join(rootDir, ".staging"));
    expect(stagingEntries.filter((n) => n.startsWith(".new-") || n.startsWith(".old-"))).toEqual(
      [],
    );
    // The commit_rejected event was logged.
    const rejected = logs.find((f) => f.event === "profile.commit_rejected");
    expect(rejected).toBeDefined();
    expect(rejected?.reason).toBe("meta_invalid_shape");
    expect(rejected?.field).toBe("fingerprint");
  });

  test("commit rejects an invalid locale before any swap", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);
    const prepared = store.prepare("prof-1", "sess-1");
    fs.writeFileSync(path.join(prepared.stagingDir, "prefs.js"), "// data");
    logs.length = 0;
    const err = await expectStoreErrorAsync(
      () =>
        store.commit("prof-1", "sess-1", {
          browserVersion: "b1",
          fingerprint: { seed: "s" },
          locale: "../etc",
        }),
      "profile_unrestorable",
    );
    expect(err.reason).toBe("meta_invalid_shape");
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
    const rejected = logs.find((f) => f.event === "profile.commit_rejected");
    expect(rejected?.field).toBe("locale");
  });

  test("commit rejects an invalid timezone before any swap", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);
    const prepared = store.prepare("prof-1", "sess-1");
    fs.writeFileSync(path.join(prepared.stagingDir, "prefs.js"), "// data");
    logs.length = 0;
    const err = await expectStoreErrorAsync(
      () =>
        store.commit("prof-1", "sess-1", {
          browserVersion: "b1",
          fingerprint: { seed: "s" },
          timezone: "Mars/Olympus",
        }),
      "profile_unrestorable",
    );
    expect(err.reason).toBe("meta_invalid_shape");
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
    const rejected = logs.find((f) => f.event === "profile.commit_rejected");
    expect(rejected?.field).toBe("timezone");
  });

  test("a rejected commit leaves the previous good profile intact", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);
    // First, commit a good profile.
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "good.txt": "good-data" }, "b1", {
      seed: "good",
    });
    // Now try to commit an invalid meta over it.
    const prepared = store.prepare("prof-1", "sess-2");
    expect(prepared.status).toBe("restored");
    fs.writeFileSync(path.join(prepared.stagingDir, "bad.txt"), "bad-data");
    logs.length = 0;
    await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-2", { browserVersion: "b1", fingerprint: {} }),
      "profile_unrestorable",
    );
    // The previous good profile is untouched.
    expect(fs.readFileSync(path.join(rootDir, "prof-1", "profile", "good.txt"), "utf8")).toBe(
      "good-data",
    );
    expect(fs.existsSync(path.join(rootDir, "prof-1", "profile", "bad.txt"))).toBe(false);
    expect(readMeta(rootDir, "prof-1").fingerprint).toEqual({ seed: "good" });
    // No temp dir garbage left behind.
    const stagingEntries = fs.readdirSync(path.join(rootDir, ".staging"));
    expect(stagingEntries.filter((n) => n.startsWith(".new-") || n.startsWith(".old-"))).toEqual(
      [],
    );
    // The good profile still restores.
    expect(store.prepare("prof-1", "sess-3").status).toBe("restored");
  });

  test("a valid commit still succeeds after the validation gate", async () => {
    const rootDir = makeRootDir();
    const { store, logs } = makeLoggingStore(rootDir);
    const prepared = store.prepare("prof-1", "sess-1");
    fs.writeFileSync(path.join(prepared.stagingDir, "prefs.js"), "// data");
    await store.commit("prof-1", "sess-1", {
      browserVersion: "b1",
      fingerprint: { seed: "s" },
      locale: "pl-PL",
      timezone: "Europe/Warsaw",
    });
    expect(fs.existsSync(path.join(rootDir, "prof-1", "profile", "prefs.js"))).toBe(true);
    const meta = readMeta(rootDir, "prof-1") as SavedMeta & { locale?: string; timezone?: string };
    expect(meta.locale).toBe("pl-PL");
    expect(meta.timezone).toBe("Europe/Warsaw");
    // No commit_rejected was logged.
    expect(logs.filter((f) => f.event === "profile.commit_rejected").length).toBe(0);
    // The profile restores cleanly.
    expect(store.prepare("prof-1", "sess-2").status).toBe("restored");
  });
});

describe("T31 profile quotas (0.10.9)", () => {
  /** Write a file of exactly `bytes` zero-bytes into the staging dir. */
  function writeSized(stagingDir: string, name: string, bytes: number): void {
    fs.writeFileSync(path.join(stagingDir, name), Buffer.alloc(bytes));
  }

  test("per-profile byte quota: an over-cap staging tree fails closed with profile_storage_quota_exceeded", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1", { profileBytes: 100 });
    const prepared = store.prepare("prof-1", "sess-1");
    writeSized(prepared.stagingDir, "big.bin", 200);
    const err = await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: { seed: "s" } }),
      "profile_storage_quota_exceeded",
    );
    expect(err.reason).toBe("profile_bytes");
    // Fail closed: nothing was saved, no swap temp entries were left behind.
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
    expect(fs.readdirSync(path.join(rootDir, ".staging"))).toEqual(["sess-1"]);
    // The staging dir is left for the caller to discard (never truncated).
    expect(fs.statSync(path.join(prepared.stagingDir, "big.bin")).size).toBe(200);
  });

  test("per-profile inode quota: too many entries fails closed with reason profile_inodes", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1", { profileInodes: 3 });
    const prepared = store.prepare("prof-1", "sess-1");
    for (let i = 0; i < 5; i += 1) {
      fs.writeFileSync(path.join(prepared.stagingDir, `f${i}.txt`), "x");
    }
    const err = await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: { seed: "s" } }),
      "profile_storage_quota_exceeded",
    );
    expect(err.reason).toBe("profile_inodes");
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
  });

  test("store-wide byte quota: the second profile that would push the store over the cap is refused", async () => {
    const rootDir = makeRootDir();
    // Cap fits one commit (100-byte tree + 90-byte meta = 190) but not two (380).
    const store = makeStore(rootDir, "b1", { storeBytes: 250 });
    const first = store.prepare("prof-1", "sess-1");
    writeSized(first.stagingDir, "a.bin", 100);
    await store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: { seed: "s" } });
    const second = store.prepare("prof-2", "sess-2");
    writeSized(second.stagingDir, "b.bin", 100);
    const err = await expectStoreErrorAsync(
      () => store.commit("prof-2", "sess-2", { browserVersion: "b1", fingerprint: { seed: "s" } }),
      "profile_storage_quota_exceeded",
    );
    expect(err.reason).toBe("store_bytes");
    // The first profile is untouched; the second was never saved.
    expect(fs.existsSync(path.join(rootDir, "prof-1", "profile", "a.bin"))).toBe(true);
    expect(fs.existsSync(path.join(rootDir, "prof-2"))).toBe(false);
  });

  test("store-wide inode quota: reason store_inodes", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1", { storeInodes: 4 });
    const first = store.prepare("prof-1", "sess-1");
    fs.writeFileSync(path.join(first.stagingDir, "a.txt"), "a");
    await store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: { seed: "s" } });
    const second = store.prepare("prof-2", "sess-2");
    fs.writeFileSync(path.join(second.stagingDir, "b.txt"), "b");
    const err = await expectStoreErrorAsync(
      () => store.commit("prof-2", "sess-2", { browserVersion: "b1", fingerprint: { seed: "s" } }),
      "profile_storage_quota_exceeded",
    );
    expect(err.reason).toBe("store_inodes");
  });

  test("a replaced profile's old tree is excluded from the store-wide accounting", async () => {
    const rootDir = makeRootDir();
    // Cap fits exactly one commit (100-byte tree + 90-byte meta = 190):
    // re-committing the SAME profile must not count its old tree against
    // the new one.
    const store = makeStore(rootDir, "b1", { storeBytes: 250 });
    const first = store.prepare("prof-1", "sess-1");
    writeSized(first.stagingDir, "a.bin", 100);
    await store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: { seed: "s" } });
    const second = store.prepare("prof-1", "sess-2");
    writeSized(second.stagingDir, "a.bin", 100);
    await store.commit("prof-1", "sess-2", { browserVersion: "b1", fingerprint: { seed: "s" } });
    expect(fs.existsSync(path.join(rootDir, "prof-1", "profile", "a.bin"))).toBe(true);
  });

  test("the .staging area is excluded from store-wide accounting (live/in-flight trees are bounded by concurrency x per-profile quota)", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1", { storeBytes: 250 });
    // A fresh orphan staging dir holding far more than the store cap.
    const orphan = path.join(rootDir, ".staging", "sess-orphan");
    fs.mkdirSync(orphan, { recursive: true });
    writeSized(orphan, "huge.bin", 10_000);
    const prepared = store.prepare("prof-1", "sess-1");
    writeSized(prepared.stagingDir, "a.bin", 100);
    await store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: { seed: "s" } });
    expect(fs.existsSync(path.join(rootDir, "prof-1", "profile", "a.bin"))).toBe(true);
  });

  test("quota 0 disables the respective cap", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1", {
      profileBytes: 0,
      profileInodes: 0,
      storeBytes: 0,
      storeInodes: 0,
    });
    const prepared = store.prepare("prof-1", "sess-1");
    writeSized(prepared.stagingDir, "big.bin", 100_000);
    await store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: { seed: "s" } });
    expect(fs.existsSync(path.join(rootDir, "prof-1", "profile", "big.bin"))).toBe(true);
  });

  test("an over-quota re-commit leaves the previous committed profile byte-identical (check runs before any rename)", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1", { profileBytes: 1000 });
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "good.txt": "good-data" });
    const metaBefore = fs.readFileSync(path.join(rootDir, "prof-1", "meta.json"), "utf8");
    const prepared = store.prepare("prof-1", "sess-2");
    writeSized(prepared.stagingDir, "too-big.bin", 5000);
    await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-2", { browserVersion: "b1", fingerprint: { seed: "s" } }),
      "profile_storage_quota_exceeded",
    );
    expect(fs.readFileSync(path.join(rootDir, "prof-1", "meta.json"), "utf8")).toBe(metaBefore);
    expect(fs.readFileSync(path.join(rootDir, "prof-1", "profile", "good.txt"), "utf8")).toBe(
      "good-data",
    );
    expect(fs.existsSync(path.join(rootDir, "prof-1", "profile", "too-big.bin"))).toBe(false);
    // No .new-* / .old-* swap leftovers.
    expect(
      fs
        .readdirSync(path.join(rootDir, ".staging"))
        .filter((n) => n.startsWith(".new-") || n.startsWith(".old-")),
    ).toEqual([]);
  });

  test("a tree too deep to account fails closed with reason usage_walk_capped", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1", { profileBytes: 1024 * 1024 });
    const prepared = store.prepare("prof-1", "sess-1");
    let deep = prepared.stagingDir;
    for (let i = 0; i < 70; i += 1) {
      deep = path.join(deep, "d");
      fs.mkdirSync(deep);
    }
    fs.writeFileSync(path.join(deep, "leaf.txt"), "x");
    const err = await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: { seed: "s" } }),
      "profile_storage_quota_exceeded",
    );
    expect(err.reason).toBe("usage_walk_capped");
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
  });

  test("concurrent commits are serialized by the mutex: exactly one of two over-cap commits succeeds", async () => {
    const rootDir = makeRootDir();
    // Cap fits one commit (100-byte tree + 90-byte meta = 190) but not two;
    // both commits start together.
    const store = makeStore(rootDir, "b1", { storeBytes: 250 });
    const a = store.prepare("prof-a", "sess-a");
    writeSized(a.stagingDir, "a.bin", 100);
    const b = store.prepare("prof-b", "sess-b");
    writeSized(b.stagingDir, "b.bin", 100);
    const results = await Promise.allSettled([
      store.commit("prof-a", "sess-a", { browserVersion: "b1", fingerprint: { seed: "a" } }),
      store.commit("prof-b", "sess-b", { browserVersion: "b1", fingerprint: { seed: "b" } }),
    ]);
    const fulfilled = results.filter((r) => r.status === "fulfilled");
    const rejected = results.filter((r) => r.status === "rejected");
    expect(fulfilled.length).toBe(1);
    expect(rejected.length).toBe(1);
    const err = (rejected[0] as PromiseRejectedResult).reason;
    expect(err).toBeInstanceOf(ProfileStoreError);
    expect((err as ProfileStoreError).code).toBe("profile_storage_quota_exceeded");
    expect((err as ProfileStoreError).reason).toBe("store_bytes");
    // Exactly one profile was saved — the store never exceeded the cap.
    expect(store.listProfileIds().length).toBe(1);
  });

  test("ENOSPC at the commit meta write rolls back: clean profile_io (disk_exhausted), previous profile intact, staging tree returned", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    await commitProfile(store, rootDir, "prof-1", "sess-1", { "good.txt": "good-data" });
    const metaBefore = fs.readFileSync(path.join(rootDir, "prof-1", "meta.json"), "utf8");

    // Re-open the same profile, then exhaust the "disk" at the meta write.
    const prepared = store.prepare("prof-1", "sess-2");
    fs.writeFileSync(path.join(prepared.stagingDir, "new.txt"), "new-data");
    const enospc = Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
    (store as unknown as { failNextCommitSwapWith: Error | null }).failNextCommitSwapWith = enospc;
    const err = await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-2", { browserVersion: "b1", fingerprint: { seed: "s" } }),
      "profile_io",
    );
    expect(err.reason).toBe("disk_exhausted");
    // The previous committed profile is byte-identical.
    expect(fs.readFileSync(path.join(rootDir, "prof-1", "meta.json"), "utf8")).toBe(metaBefore);
    expect(fs.readFileSync(path.join(rootDir, "prof-1", "profile", "good.txt"), "utf8")).toBe(
      "good-data",
    );
    expect(fs.existsSync(path.join(rootDir, "prof-1", "profile", "new.txt"))).toBe(false);
    // The rollback returned the session's tree to its staging dir.
    expect(fs.readFileSync(path.join(prepared.stagingDir, "new.txt"), "utf8")).toBe("new-data");
    // No swap temp entries were left behind.
    expect(
      fs
        .readdirSync(path.join(rootDir, ".staging"))
        .filter((n) => n.startsWith(".new-") || n.startsWith(".old-")),
    ).toEqual([]);
  });

  test("EDQUOT at the commit meta write maps the same way (disk_exhausted)", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1");
    const prepared = store.prepare("prof-1", "sess-1");
    fs.writeFileSync(path.join(prepared.stagingDir, "a.txt"), "a");
    const edquot = Object.assign(new Error("EDQUOT: disk quota exceeded"), { code: "EDQUOT" });
    (store as unknown as { failNextCommitSwapWith: Error | null }).failNextCommitSwapWith = edquot;
    const err = await expectStoreErrorAsync(
      () => store.commit("prof-1", "sess-1", { browserVersion: "b1", fingerprint: { seed: "s" } }),
      "profile_io",
    );
    expect(err.reason).toBe("disk_exhausted");
    expect(fs.existsSync(path.join(rootDir, "prof-1"))).toBe(false);
  });
});

describe("T31 staging TTL reclamation (0.10.9)", () => {
  /** Backdate an entry's mtime by `ms` milliseconds. */
  function backdate(target: string, ms: number): void {
    const old = new Date(Date.now() - ms);
    fs.utimesSync(target, old, old);
  }

  test("an orphaned staging dir older than the TTL is reclaimed; a fresh one is kept", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1", { stagingTtlMs: 1000 });
    const stale = path.join(rootDir, ".staging", "sess-stale");
    const fresh = path.join(rootDir, ".staging", "sess-fresh");
    fs.mkdirSync(stale, { recursive: true });
    fs.mkdirSync(fresh, { recursive: true });
    fs.writeFileSync(path.join(stale, "old.txt"), "old");
    backdate(stale, 10_000);
    store.reclaimStaleStaging();
    expect(fs.existsSync(stale)).toBe(false);
    expect(fs.existsSync(fresh)).toBe(true);
  });

  test("a LIVE session's staging dir is never reclaimed, even when backdated past the TTL", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1", { stagingTtlMs: 1000 });
    const live = store.prepare("prof-1", "sess-live");
    fs.writeFileSync(path.join(live.stagingDir, "live.txt"), "live");
    backdate(live.stagingDir, 10_000);
    store.reclaimStaleStaging();
    expect(fs.existsSync(path.join(live.stagingDir, "live.txt"))).toBe(true);
    // Once the session is discarded, the same dir is reclaimable.
    store.discardStaging("sess-live");
    expect(fs.existsSync(live.stagingDir)).toBe(false);
  });

  test("a commit temp entry older than the TTL whose profile root exists is reclaimed", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1", { stagingTtlMs: 1000 });
    // A completed swap's stale .old-* leftover (root dir exists again).
    const leftover = path.join(rootDir, ".staging", ".old-prof-1-deadbeef");
    fs.mkdirSync(leftover, { recursive: true });
    backdate(leftover, 10_000);
    fs.mkdirSync(path.join(rootDir, "prof-1"), { recursive: true });
    store.reclaimStaleStaging();
    expect(fs.existsSync(leftover)).toBe(false);
  });

  test("TTL 0 disables the opportunistic sweep", () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1", { stagingTtlMs: 0 });
    const stale = path.join(rootDir, ".staging", "sess-stale");
    fs.mkdirSync(stale, { recursive: true });
    backdate(stale, 10_000);
    store.reclaimStaleStaging();
    expect(fs.existsSync(stale)).toBe(true);
  });

  test("the sweep runs opportunistically at prepare and commit time", async () => {
    const rootDir = makeRootDir();
    const store = makeStore(rootDir, "b1", { stagingTtlMs: 1000 });
    const stale = path.join(rootDir, ".staging", "sess-stale");
    fs.mkdirSync(stale, { recursive: true });
    backdate(stale, 10_000);
    // No explicit reclaimStaleStaging call — prepare() sweeps on its own.
    store.prepare("prof-1", "sess-1");
    expect(fs.existsSync(stale)).toBe(false);
  });
});
