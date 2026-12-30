import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sha256File, writeAtomicRootOwned } from "./fs";

/**
 * The shared node filesystem primitives (DRY-11 / DRY-12): the streamed
 * sha256 every consumer used to copy, and the root-owned atomic write the two
 * client packages each carried.
 */

const dirs: string[] = [];

function makeDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-node-kit-fs-"));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("sha256File", () => {
  test("matches node:crypto over the same bytes", async () => {
    const dir = makeDir();
    const bytes = new Uint8Array(256 * 1024).map((_, index) => index % 251);
    const path = join(dir, "artifact.bin");
    writeFileSync(path, bytes);
    const expected = createHash("sha256").update(bytes).digest("hex");
    expect(await sha256File(path)).toBe(expected);
  });

  test("streams a multi-chunk file without holding it in memory", async () => {
    const dir = makeDir();
    const path = join(dir, "big.bin");
    // 8 MiB — several stream chunks at the default highWaterMark.
    writeFileSync(path, Buffer.alloc(8 * 1024 * 1024, 0xab));
    const expected = createHash("sha256")
      .update(Buffer.alloc(8 * 1024 * 1024, 0xab))
      .digest("hex");
    expect(await sha256File(path)).toBe(expected);
  });

  test("rejects with the underlying error for a missing file", async () => {
    const dir = makeDir();
    await expect(sha256File(join(dir, "nope.bin"))).rejects.toThrow();
  });
});

describe("writeAtomicRootOwned", () => {
  test("writes the bytes with the requested mode and leaves no temp file", () => {
    const dir = makeDir();
    const path = join(dir, "state", "host.json");
    writeAtomicRootOwned(path, '{"v":1}\n', { mode: 0o600 });
    expect(readFileSync(path, "utf8")).toBe('{"v":1}\n');
    expect(statSync(path).mode & 0o777).toBe(0o600);
    // The temp file is renamed away; the directory holds only the target.
    expect(readdirSync(join(dir, "state"))).toEqual(["host.json"]);
  });

  test("accepts a Uint8Array payload", () => {
    const dir = makeDir();
    const path = join(dir, "blob.bin");
    const bytes = new Uint8Array([1, 2, 3, 255]);
    writeAtomicRootOwned(path, bytes);
    expect(new Uint8Array(readFileSync(path))).toEqual(bytes);
    // The default mode is 0644.
    expect(statSync(path).mode & 0o777).toBe(0o644);
  });

  test("creates the parent directory by default", () => {
    const dir = makeDir();
    const path = join(dir, "a", "b", "c.txt");
    writeAtomicRootOwned(path, "x");
    expect(readFileSync(path, "utf8")).toBe("x");
  });

  test("mkdir: false refuses a missing parent directory", () => {
    const dir = makeDir();
    const path = join(dir, "absent", "c.txt");
    expect(() => writeAtomicRootOwned(path, "x", { mkdir: false })).toThrow();
    expect(readdirSync(dir)).toEqual([]);
  });

  test("an overwrite replaces the old content atomically", () => {
    const dir = makeDir();
    const path = join(dir, "config.json");
    writeAtomicRootOwned(path, "old");
    writeAtomicRootOwned(path, "new-content");
    expect(readFileSync(path, "utf8")).toBe("new-content");
    expect(readdirSync(dir)).toEqual(["config.json"]);
  });
});
