import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { type SelfCheckResult, stageUpdate, type UpdateFs, UpdateStageError } from "./install";

/**
 * Staging one release (`docs/design/self-update.md` §5). These are the checks
 * the updater-level tests cannot make on their own: the exact file-system order
 * (mkdir → chmod dir → write → chmod 0700 → self-check → rename), the 0700 on a
 * directory that already existed, and the chunk sequence the digest depends on.
 */

const PATHS = { dir: "/rt", binary: "/rt/muzzle-mcp", previous: "/rt/muzzle-mcp.prev" };
const TEMP = `${PATHS.binary}.tmp-test`;

interface MemoryFs extends UpdateFs {
  files: Map<string, Uint8Array>;
  calls: string[];
  dirs: Set<string>;
  failChmod?: (path: string) => boolean;
}

function memoryFs(initial: Record<string, string> = {}, dirs: string[] = []): MemoryFs {
  const files = new Map<string, Uint8Array>();
  for (const [path, contents] of Object.entries(initial)) {
    files.set(path, new TextEncoder().encode(contents));
  }
  const calls: string[] = [];
  const dirSet = new Set(dirs);
  const fs: MemoryFs = {
    files,
    calls,
    dirs: dirSet,
    exists: (path) => files.has(path) || dirSet.has(path),
    size: (path) => files.get(path)?.byteLength ?? null,
    mkdir: (path) => {
      calls.push(`mkdir ${path}`);
      dirSet.add(path);
    },
    readFile: (path) => {
      const contents = files.get(path);
      if (!contents) throw new Error(`ENOENT: ${path}`);
      return contents;
    },
    writeChunk: (path, offset, data) => {
      calls.push(`write ${path} @${offset}`);
      const current = files.get(path) ?? new Uint8Array(offset + data.byteLength);
      const next = new Uint8Array(Math.max(current.byteLength, offset + data.byteLength));
      next.set(current);
      next.set(data, offset);
      files.set(path, next);
    },
    fsync: (path) => calls.push(`fsync ${path}`),
    chmod: (path, mode) => {
      calls.push(`chmod ${path} ${mode.toString(8)}`);
      if (fs.failChmod?.(path)) throw new Error(`EPERM: ${path}`);
    },
    rename: (from, to) => {
      calls.push(`rename ${from} -> ${to}`);
      const contents = files.get(from);
      if (contents === undefined) throw new Error(`ENOENT: ${from}`);
      files.delete(from);
      files.set(to, contents);
    },
    remove: (path) => {
      calls.push(`remove ${path}`);
      files.delete(path);
    },
  };
  return fs;
}

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

const BLOB = new TextEncoder().encode("a compiled binary, honestly");
const MANIFEST = {
  version: "0.3.0",
  sha256: sha256(BLOB),
  sizeBytes: BLOB.byteLength,
  allowDowngrade: false,
};

function selfCheckOk(): (path: string) => Promise<SelfCheckResult> {
  return async () => ({
    kind: "ok",
    report: { ok: true, version: MANIFEST.version, sha256: MANIFEST.sha256 },
  });
}

/** Hands the blob over in two halves, at the offsets the protocol promises. */
function downloadIn(parts: Array<{ offset: number; bytes: Uint8Array }>) {
  return async (write: (offset: number, bytes: Uint8Array) => void) => {
    for (const part of parts) write(part.offset, part.bytes);
  };
}

describe("stageUpdate", () => {
  test("stages in the documented order and keeps the replaced binary as .prev", async () => {
    const fs = memoryFs({ [PATHS.binary]: "old release" }, [PATHS.dir]);
    const half = Math.ceil(BLOB.byteLength / 2);

    const result = await stageUpdate({
      fs,
      manifest: MANIFEST,
      paths: PATHS,
      download: downloadIn([
        { offset: 0, bytes: BLOB.subarray(0, half) },
        { offset: half, bytes: BLOB.subarray(half) },
      ]),
      selfCheck: selfCheckOk(),
      tempSuffix: "test",
    });

    expect(result).toEqual({
      installedPath: PATHS.binary,
      previousPath: PATHS.previous,
      version: MANIFEST.version,
      sha256: MANIFEST.sha256,
    });
    expect(new TextDecoder().decode(fs.files.get(PATHS.binary))).toBe(
      "a compiled binary, honestly",
    );
    expect(new TextDecoder().decode(fs.files.get(PATHS.previous))).toBe("old release");
    expect(fs.files.has(TEMP)).toBe(false);
  });

  test("an existing runtime dir is re-chmod'ed to 0700, not trusted to mkdir's mode", async () => {
    // The directory exists already — which is what every update after the first
    // one sees, and where a stale 0755 would survive `mkdir`.
    const fs = memoryFs({}, [PATHS.dir]);

    await stageUpdate({
      fs,
      manifest: MANIFEST,
      paths: PATHS,
      download: downloadIn([{ offset: 0, bytes: BLOB }]),
      selfCheck: selfCheckOk(),
      tempSuffix: "test",
    });

    expect(fs.calls).toContain(`chmod ${PATHS.dir} 700`);
    expect(fs.calls[0]).toBe(`mkdir ${PATHS.dir}`);
    expect(fs.calls[1]).toBe(`chmod ${PATHS.dir} 700`);
  });

  test("a dir that cannot be restricted to 0700 fails before anything is written", async () => {
    const fs = memoryFs({}, [PATHS.dir]);
    fs.failChmod = (path) => path === PATHS.dir;

    const failure = stageUpdate({
      fs,
      manifest: MANIFEST,
      paths: PATHS,
      download: downloadIn([{ offset: 0, bytes: BLOB }]),
      selfCheck: selfCheckOk(),
      tempSuffix: "test",
    });

    await expect(failure).rejects.toBeInstanceOf(UpdateStageError);
    await expect(failure).rejects.toMatchObject({ code: "dir_insecure" });
    expect(fs.calls.some((call) => call.startsWith("write"))).toBe(false);
  });

  test("a chunk that skips ahead is refused: the digest would cover a hole", async () => {
    const fs = memoryFs({}, [PATHS.dir]);

    const failure = stageUpdate({
      fs,
      manifest: MANIFEST,
      paths: PATHS,
      // Second chunk starts past the end of the first: the temp file would have
      // a hole the size check cannot see.
      download: downloadIn([
        { offset: 0, bytes: BLOB.subarray(0, 4) },
        { offset: 8, bytes: BLOB.subarray(8) },
      ]),
      selfCheck: selfCheckOk(),
      tempSuffix: "test",
    });

    await expect(failure).rejects.toMatchObject({ code: "download_failed" });
    expect(fs.files.has(TEMP)).toBe(false);
  });

  test("an overlapping chunk is refused: its bytes would be hashed twice", async () => {
    const fs = memoryFs({}, [PATHS.dir]);

    const failure = stageUpdate({
      fs,
      manifest: MANIFEST,
      paths: PATHS,
      download: downloadIn([
        { offset: 0, bytes: BLOB.subarray(0, 8) },
        { offset: 4, bytes: BLOB.subarray(4) },
      ]),
      selfCheck: selfCheckOk(),
      tempSuffix: "test",
    });

    await expect(failure).rejects.toMatchObject({ code: "download_failed" });
    expect(fs.files.has(TEMP)).toBe(false);
  });
});
