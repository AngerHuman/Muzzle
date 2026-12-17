import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deriveExclaveKey, getMultiplexMode, resolveSocketPath } from "./path";

const CERT = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
const KEY = deriveExclaveKey(CERT);
const SOCKET_NAME = `muzzle-${KEY}.sock`;

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-path-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** Mirrors the base-dir candidate check: exists, is a directory, owned by `uid`. */
function isOwnedDirectory(dir: string, uid: number): boolean {
  try {
    const st = statSync(dir);
    return st.isDirectory() && st.uid === uid;
  } catch {
    return false;
  }
}

describe("getMultiplexMode", () => {
  test("reads auto/off/strict from MUZZLE_MULTIPLEX", () => {
    expect(getMultiplexMode({ MUZZLE_MULTIPLEX: "auto" })).toBe("auto");
    expect(getMultiplexMode({ MUZZLE_MULTIPLEX: "off" })).toBe("off");
    expect(getMultiplexMode({ MUZZLE_MULTIPLEX: "strict" })).toBe("strict");
  });

  test("missing, empty or garbage values are auto", () => {
    expect(getMultiplexMode({})).toBe("auto");
    expect(getMultiplexMode({ MUZZLE_MULTIPLEX: "" })).toBe("auto");
    expect(getMultiplexMode({ MUZZLE_MULTIPLEX: "nope" })).toBe("auto");
    expect(getMultiplexMode({ MUZZLE_MULTIPLEX: "AUTO" })).toBe("auto");
  });
});

describe("deriveExclaveKey", () => {
  test("is deterministic, 16 hex chars, and matches the sha256 golden", () => {
    const key = deriveExclaveKey(CERT);
    expect(key).toMatch(/^[0-9a-f]{16}$/);
    expect(deriveExclaveKey(CERT)).toBe(key);
    // Golden: sha256("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").
    expect(key).toBe("7cc358aa45100f42");
  });

  test("different certificates derive different keys", () => {
    const other = "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n";
    expect(deriveExclaveKey(other)).not.toBe(deriveExclaveKey(CERT));
  });
});

describe("resolveSocketPath", () => {
  const uid = process.getuid?.() ?? 0;

  test("win32 is unsupported", () => {
    expect(resolveSocketPath(CERT, { platform: "win32" })).toEqual({
      ok: false,
      reason: "unsupported platform",
    });
  });

  test("MUZZLE_SOCKET_PATH wins over every base dir", () => {
    const dir = makeTempDir();
    const explicit = join(dir, "explicit.sock");
    const res = resolveSocketPath(CERT, {
      env: { MUZZLE_SOCKET_PATH: explicit, XDG_RUNTIME_DIR: makeTempDir() },
      platform: "linux",
    });
    expect(res).toEqual({ ok: true, path: explicit, dir });
  });

  test("an empty MUZZLE_SOCKET_PATH is ignored and XDG_RUNTIME_DIR is used", () => {
    const xdg = makeTempDir();
    const res = resolveSocketPath(CERT, {
      env: { MUZZLE_SOCKET_PATH: "", XDG_RUNTIME_DIR: xdg },
      platform: "linux",
      uid,
    });
    expect(res).toEqual({ ok: true, path: join(xdg, SOCKET_NAME), dir: xdg });
  });

  test("XDG_RUNTIME_DIR takes precedence over /run/user/<uid>", () => {
    const xdg = makeTempDir();
    // /run/user/<uid> also exists on Linux desktops; XDG still must win.
    const res = resolveSocketPath(CERT, { env: { XDG_RUNTIME_DIR: xdg }, platform: "linux", uid });
    expect(res).toEqual({ ok: true, path: join(xdg, SOCKET_NAME), dir: xdg });
  });

  test("an unusable XDG_RUNTIME_DIR falls through to the next candidate", () => {
    const tmp = makeTempDir();
    const xdgFile = join(tmp, "xdg-is-a-file");
    writeFileSync(xdgFile, "not a directory");
    const res = resolveSocketPath(CERT, {
      env: { XDG_RUNTIME_DIR: xdgFile, TMPDIR: tmp },
      platform: "linux",
      uid,
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const runUser = `/run/user/${uid}`;
    // /run/user/<uid> when it exists and is owned (Linux), else the TMPDIR fallback.
    const expected = isOwnedDirectory(runUser, uid) ? runUser : join(tmp, `muzzle-${uid}`);
    expect(res.dir).toBe(expected);
  });

  test("the TMPDIR fallback dir is created with mode 0700", () => {
    const tmp = makeTempDir();
    const xdgFile = join(tmp, "xdg-is-a-file");
    writeFileSync(xdgFile, "not a directory");
    const res = resolveSocketPath(CERT, {
      env: { XDG_RUNTIME_DIR: xdgFile, TMPDIR: tmp },
      platform: "linux",
      uid,
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const runUser = `/run/user/${uid}`;
    if (isOwnedDirectory(runUser, uid)) {
      // /run/user wins on this machine, so the fallback dir is never created.
      expect(res.dir).toBe(runUser);
      return;
    }
    const dir = join(tmp, `muzzle-${uid}`);
    expect(res.dir).toBe(dir);
    expect(res.path).toBe(join(dir, SOCKET_NAME));
    expect(statSync(dir).mode & 0o777).toBe(0o700);
  });

  test("a path over 104 bytes falls back to /tmp/mz-<uid>/<fp12>.sock (0700)", () => {
    const tmp = makeTempDir();
    // A deeply nested XDG dir pushes `muzzle-<key>.sock` past the 104-byte cap.
    const xdg = join(tmp, "d".repeat(80));
    mkdirSync(xdg, { recursive: true });
    const shortDir = join("/tmp", `mz-${uid}`);
    rmSync(shortDir, { recursive: true, force: true }); // force a fresh 0700 creation
    const res = resolveSocketPath(CERT, { env: { XDG_RUNTIME_DIR: xdg }, platform: "linux", uid });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.dir).toBe(shortDir);
    expect(res.path).toBe(join(shortDir, `${KEY.slice(0, 12)}.sock`));
    expect(statSync(shortDir).mode & 0o777).toBe(0o700);
  });

  test("the 104-byte cap is inclusive for MUZZLE_SOCKET_PATH", () => {
    const exact = "a".repeat(104);
    const atCap = resolveSocketPath(CERT, {
      env: { MUZZLE_SOCKET_PATH: exact },
      platform: "linux",
    });
    expect(atCap).toEqual({ ok: true, path: exact, dir: "." });
    const overCap = resolveSocketPath(CERT, {
      env: { MUZZLE_SOCKET_PATH: `${exact}a` },
      platform: "linux",
    });
    expect(overCap).toEqual({ ok: false, reason: "socket path too long" });
  });

  test("the cap counts bytes, not characters", () => {
    // 60 2-byte UTF-8 chars are 120 UTF-8 bytes: over the cap despite < 104 chars.
    const res = resolveSocketPath(CERT, {
      env: { MUZZLE_SOCKET_PATH: "é".repeat(60) },
      platform: "linux",
    });
    expect(res).toEqual({ ok: false, reason: "socket path too long" });
  });

  test("a fallback dir not owned by uid is rejected", () => {
    const tmp = makeTempDir();
    // No /run/user/424242 exists anywhere, and mkdir creates the dir for the
    // real uid, so the ownership check must fail.
    const res = resolveSocketPath(CERT, { env: { TMPDIR: tmp }, platform: "linux", uid: 424242 });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.reason).toContain("424242");
  });

  test("a symlinked fallback dir is rejected", () => {
    const tmp = makeTempDir();
    const real = join(tmp, "real");
    mkdirSync(real);
    symlinkSync(real, join(tmp, "muzzle-424242"));
    const res = resolveSocketPath(CERT, { env: { TMPDIR: tmp }, platform: "linux", uid: 424242 });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.reason).toContain("symlink");
  });

  test("works with default opts (process.env, process.platform, process uid)", () => {
    const res = resolveSocketPath(CERT);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.path).toMatch(new RegExp(`muzzle-${KEY}\\.sock$`));
    }
  });
});
