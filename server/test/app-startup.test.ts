import { Database } from "bun:sqlite";
import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startMuzzleServer } from "../src/index";

/**
 * Review follow-up (0.10.9 batch): startMuzzleServer must close the freshly
 * opened database handle when the artifact-directory permission check
 * refuses the start — a failed start must not leave a live connection
 * behind.
 *
 * The assertion spies on `Database.prototype.close` rather than counting
 * /proc/self/fd entries, for a measured reason: bun:sqlite releases the OS
 * fds of a handle only when its native refcount drops, and both
 * `db.transaction()` (used throughout openDatabase's migrations) and the
 * GC finalizer defer that release — a never-closed but unreachable handle
 * is collected and its fds freed at the next GC anyway. An fd-count test
 * therefore cannot distinguish "closed on the throw path" from "left open
 * until GC", while the close() spy pins the exact contract: the refusal
 * path calls close() exactly once, before the error propagates.
 */

const dirs: string[] = [];

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-app-startup-test-"));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("startMuzzleServer artifact-dir refusal", () => {
  test("refuses a group/world-accessible artifact directory", async () => {
    const dir = tempDir();
    const artifactDir = join(dir, "artifacts");
    mkdirSync(artifactDir, { recursive: true });
    chmodSync(artifactDir, 0o755);
    await expect(
      startMuzzleServer({
        port: 0,
        exclaveTcpPort: 0,
        password: "startup-test-password",
        dbPath: join(dir, "muzzle.db"),
        artifactDir,
        staticDir: join(dir, "missing-static"),
        buildMock: true,
        seedDemo: false,
      }),
    ).rejects.toThrow(/group\/world-accessible/);
  });

  test("closes the database handle before the refusal propagates", async () => {
    const dir = tempDir();
    const artifactDir = join(dir, "artifacts");
    mkdirSync(artifactDir, { recursive: true });
    chmodSync(artifactDir, 0o755);

    const originalClose = Database.prototype.close;
    let closeCalls = 0;
    Database.prototype.close = function (this: Database): void {
      closeCalls += 1;
      originalClose.call(this);
    };
    try {
      await expect(
        startMuzzleServer({
          port: 0,
          exclaveTcpPort: 0,
          password: "startup-test-password",
          dbPath: join(dir, "muzzle.db"),
          artifactDir,
          staticDir: join(dir, "missing-static"),
          buildMock: true,
          seedDemo: false,
        }),
      ).rejects.toThrow(/group\/world-accessible/);
    } finally {
      Database.prototype.close = originalClose;
    }
    // Exactly one close: openDatabase's own version-refusal path is not
    // taken on a fresh database, so the single call must come from the
    // artifact-dir refusal path in startMuzzleServer.
    expect(closeCalls).toBe(1);
  });
});
