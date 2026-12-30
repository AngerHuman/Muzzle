import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { assertPrivateArtifactDir, openDatabase, safeWriteFile } from "./db";

/**
 * 0.10.5 security batch (T11): DB/artifact permission hardening. The database
 * holds every secret value, so its directory must be 0700 and the DB, -wal and
 * -shm files 0600; the startup check fails closed on a group/world-accessible
 * database directory.
 */

const dirs: string[] = [];

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-db-permissions-test-"));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function modeOf(path: string): number {
  return statSync(path).mode & 0o777;
}

describe("openDatabase permission hardening", () => {
  test("creates the DB directory 0700 and the DB, -wal and -shm files 0600", () => {
    const dir = tempDir();
    // `nested` does not exist yet: openDatabase must create it with mode 0700.
    const dbPath = join(dir, "nested", "muzzle.db");
    const db = openDatabase(dbPath);
    try {
      expect(modeOf(join(dir, "nested"))).toBe(0o700);
      expect(modeOf(dbPath)).toBe(0o600);
      expect(modeOf(`${dbPath}-wal`)).toBe(0o600);
      expect(modeOf(`${dbPath}-shm`)).toBe(0o600);
    } finally {
      db.close();
    }
  });

  test("tightens a group/world-readable DB file inside a private (0700) directory", () => {
    // The mkdtemp dir is already 0700; a file created under the default umask
    // is 0644. That file is unreachable by other users (the directory blocks
    // traversal), so it is tightened on open rather than refused — this is
    // what keeps test-temp databases working.
    const dir = tempDir();
    const dbPath = join(dir, "muzzle.db");
    writeFileSync(dbPath, "");
    chmodSync(dbPath, 0o644);
    const db = openDatabase(dbPath);
    try {
      expect(modeOf(dbPath)).toBe(0o600);
      expect(modeOf(dir)).toBe(0o700);
    } finally {
      db.close();
    }
  });

  test("refuses a group/world-accessible DB directory at startup and leaves everything untouched", () => {
    const dir = tempDir();
    chmodSync(dir, 0o755);
    const dbPath = join(dir, "muzzle.db");
    writeFileSync(dbPath, "");
    chmodSync(dbPath, 0o644);

    expect(() => openDatabase(dbPath)).toThrow(/group\/world-accessible/);
    expect(() => openDatabase(dbPath)).toThrow(/chmod 700/);
    // Fail-closed: the refusal must not silently chmod behind the operator.
    expect(modeOf(dir)).toBe(0o755);
    expect(modeOf(dbPath)).toBe(0o644);
  });

  test("refuses an accessible directory even when the DB file itself is 0600", () => {
    // The directory mode is the exposure: files inside a group/world-accessible
    // directory are reachable by other users whatever their own mode.
    const dir = tempDir();
    chmodSync(dir, 0o755);
    const dbPath = join(dir, "muzzle.db");
    writeFileSync(dbPath, "");
    chmodSync(dbPath, 0o600);

    expect(() => openDatabase(dbPath)).toThrow(/group\/world-accessible/);
  });

  test(":memory: opens without touching the filesystem", () => {
    const db = openDatabase(":memory:");
    try {
      expect(db.query("SELECT 1 AS one").get()).toEqual({ one: 1 });
    } finally {
      db.close();
    }
  });
});

describe("assertPrivateArtifactDir (0.10.9 T25)", () => {
  test("accepts a private (0700) artifact directory", () => {
    const dir = tempDir();
    // mkdtemp creates 0700 — the mode ensurePrivateDir uses for the artifact
    // directory on first build.
    expect(() => assertPrivateArtifactDir(dir)).not.toThrow();
  });

  test("skips a directory that does not exist yet (first build creates it 0700)", () => {
    const dir = join(tempDir(), "not-created-yet");
    expect(() => assertPrivateArtifactDir(dir)).not.toThrow();
  });

  test("refuses a group/world-accessible artifact directory and leaves it untouched", () => {
    // Built artifacts embed the exclave's client private key, so the
    // directory must be as private as the database directory.
    const dir = tempDir();
    chmodSync(dir, 0o755);

    expect(() => assertPrivateArtifactDir(dir)).toThrow(/group\/world-accessible/);
    expect(() => assertPrivateArtifactDir(dir)).toThrow(/chmod 700/);
    // Fail-closed: the refusal must not silently chmod behind the operator.
    expect(modeOf(dir)).toBe(0o755);
  });
});

describe("safeWriteFile (unified safe-write)", () => {
  test("creates missing parent directories 0700 and the file 0600", () => {
    const dir = tempDir();
    const path = join(dir, "a", "b", "secret.txt");
    safeWriteFile(path, "s3cr3t");
    expect(modeOf(join(dir, "a"))).toBe(0o700);
    expect(modeOf(join(dir, "a", "b"))).toBe(0o700);
    expect(modeOf(path)).toBe(0o600);
  });

  test("the trailing chmod makes the mode exact on a pre-existing loose file", () => {
    // writeFileSync ignores its mode option for an existing file; without the
    // chmod a 0644 file would stay 0644.
    const dir = tempDir();
    const path = join(dir, "secret.txt");
    writeFileSync(path, "old");
    chmodSync(path, 0o644);
    safeWriteFile(path, "new");
    expect(modeOf(path)).toBe(0o600);
  });

  test("honors an explicit mode for non-secret files", () => {
    const dir = tempDir();
    const path = join(dir, "public.txt");
    safeWriteFile(path, "public", 0o644);
    expect(modeOf(path)).toBe(0o644);
  });
});
