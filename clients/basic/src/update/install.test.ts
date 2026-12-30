import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  cleanSelfCheckEnv,
  runSelfCheck,
  type SelfCheckResult,
  stageUpdate,
  swapStagedIntoPlace,
  type UpdateFs,
  UpdateStageError,
} from "./install";

/**
 * Staging one release (`docs/design/self-update.md` §5). These are the checks
 * the updater-level tests cannot make on their own: the exact file-system order
 * (mkdir → chmod dir → write → chmod 0700 → self-check → staged rename →
 * atomic marker), the 0700 on a directory that already existed, the chunk
 * sequence the digest depends on, and — since 0.10.5 T2 — that staging never
 * touches the live binary or `.prev`, plus the failure windows around the
 * staged rename and the marker write.
 */

const PATHS = {
  dir: "/rt",
  binary: "/rt/muzzle-mcp",
  previous: "/rt/muzzle-mcp.prev",
  staged: "/rt/muzzle-mcp.staged",
  stagedMarker: "/rt/staged.json",
};
const TEMP = `${PATHS.staged}.tmp-test`;
const MARKER_TEMP = `${PATHS.stagedMarker}.tmp-test`;

interface MemoryFs extends UpdateFs {
  files: Map<string, Uint8Array>;
  calls: string[];
  dirs: Set<string>;
  failChmod?: (path: string) => boolean;
  failRename?: (from: string, to: string) => boolean;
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
      if (fs.failRename?.(from, to)) throw new Error(`EPERM: ${from} -> ${to}`);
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
  test("stages onto the staged path with an atomic marker, never touching the live binary", async () => {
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
      stagedPath: PATHS.staged,
      version: MANIFEST.version,
      sha256: MANIFEST.sha256,
    });
    // 0.10.5 T2: the live binary and .prev are untouched until activation.
    expect(new TextDecoder().decode(fs.files.get(PATHS.binary))).toBe("old release");
    expect(fs.exists(PATHS.previous)).toBe(false);
    // The verified file sits on the staged path, pinned by the marker.
    expect(new TextDecoder().decode(fs.files.get(PATHS.staged))).toBe(
      "a compiled binary, honestly",
    );
    expect(JSON.parse(new TextDecoder().decode(fs.files.get(PATHS.stagedMarker)))).toEqual({
      version: MANIFEST.version,
      sha256: MANIFEST.sha256,
    });
    expect(fs.files.has(TEMP)).toBe(false);
    expect(fs.files.has(MARKER_TEMP)).toBe(false);
    // The marker is written atomically: temp write, fsync, then the rename.
    const markerWrite = fs.calls.indexOf(`write ${MARKER_TEMP} @0`);
    expect(markerWrite).toBeGreaterThan(-1);
    expect(fs.calls[markerWrite + 1]).toBe(`fsync ${MARKER_TEMP}`);
    expect(fs.calls[markerWrite + 2]).toBe(`rename ${MARKER_TEMP} -> ${PATHS.stagedMarker}`);
    // The staged rename happens before the marker write.
    expect(fs.calls.indexOf(`rename ${TEMP} -> ${PATHS.staged}`)).toBeLessThan(markerWrite);
  });

  test("a re-stage invalidates the old pin before the new file lands", async () => {
    // A crash between the two renames must never leave a marker vouching for
    // a different file: the old marker is removed first (0.10.5 T2).
    const fs = memoryFs(
      {
        [PATHS.binary]: "old release",
        [PATHS.staged]: "previous staged release",
        [PATHS.stagedMarker]: `${JSON.stringify({ version: "0.2.0", sha256: "a".repeat(64) })}\n`,
      },
      [PATHS.dir],
    );

    await stageUpdate({
      fs,
      manifest: MANIFEST,
      paths: PATHS,
      download: downloadIn([{ offset: 0, bytes: BLOB }]),
      selfCheck: selfCheckOk(),
      tempSuffix: "test",
    });

    const removeMarker = fs.calls.indexOf(`remove ${PATHS.stagedMarker}`);
    const stagedRename = fs.calls.indexOf(`rename ${TEMP} -> ${PATHS.staged}`);
    expect(removeMarker).toBeGreaterThan(-1);
    expect(removeMarker).toBeLessThan(stagedRename);
    expect(JSON.parse(new TextDecoder().decode(fs.files.get(PATHS.stagedMarker)))).toEqual({
      version: MANIFEST.version,
      sha256: MANIFEST.sha256,
    });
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

  test("a throwing self-check removes the temp file and leaves the live paths untouched", async () => {
    const fs = memoryFs({ [PATHS.binary]: "old release" }, [PATHS.dir]);

    const failure = stageUpdate({
      fs,
      manifest: MANIFEST,
      paths: PATHS,
      download: downloadIn([{ offset: 0, bytes: BLOB }]),
      selfCheck: async () => {
        throw new Error("spawn ENOENT");
      },
      tempSuffix: "test",
    });

    await expect(failure).rejects.toMatchObject({ code: "self_check_failed" });
    expect(fs.files.has(TEMP)).toBe(false);
    expect(new TextDecoder().decode(fs.files.get(PATHS.binary))).toBe("old release");
    expect(fs.exists(PATHS.staged)).toBe(false);
    expect(fs.exists(PATHS.stagedMarker)).toBe(false);
  });

  test("a failed staged rename leaves the live binary and .prev untouched", async () => {
    const fs = memoryFs({ [PATHS.binary]: "old release", [PATHS.previous]: "older release" }, [
      PATHS.dir,
    ]);
    fs.failRename = (from) => from === TEMP;

    const failure = stageUpdate({
      fs,
      manifest: MANIFEST,
      paths: PATHS,
      download: downloadIn([{ offset: 0, bytes: BLOB }]),
      selfCheck: selfCheckOk(),
      tempSuffix: "test",
    });

    await expect(failure).rejects.toMatchObject({ code: "install_failed" });
    expect(fs.files.has(TEMP)).toBe(false);
    expect(new TextDecoder().decode(fs.files.get(PATHS.binary))).toBe("old release");
    expect(new TextDecoder().decode(fs.files.get(PATHS.previous))).toBe("older release");
    expect(fs.exists(PATHS.staged)).toBe(false);
    expect(fs.exists(PATHS.stagedMarker)).toBe(false);
  });

  test("a failed marker write removes the staged file: no markerless binary is left behind", async () => {
    // Crash window between the staged rename and the marker rename (0.10.5
    // T2): a staged file without its pin can never be activated, so the stage
    // fails and cleans up instead of leaving garbage.
    const fs = memoryFs({ [PATHS.binary]: "old release" }, [PATHS.dir]);
    fs.failRename = (from) => from === MARKER_TEMP;

    const failure = stageUpdate({
      fs,
      manifest: MANIFEST,
      paths: PATHS,
      download: downloadIn([{ offset: 0, bytes: BLOB }]),
      selfCheck: selfCheckOk(),
      tempSuffix: "test",
    });

    await expect(failure).rejects.toMatchObject({ code: "install_failed" });
    expect(fs.exists(PATHS.staged)).toBe(false);
    expect(fs.exists(PATHS.stagedMarker)).toBe(false);
    expect(fs.files.has(MARKER_TEMP)).toBe(false);
    expect(new TextDecoder().decode(fs.files.get(PATHS.binary))).toBe("old release");
    expect(fs.exists(PATHS.previous)).toBe(false);
  });
});

describe("swapStagedIntoPlace", () => {
  const STAGED_SHA = sha256(BLOB);

  function markerContents(version = MANIFEST.version, sha = STAGED_SHA): string {
    return `${JSON.stringify({ version, sha256: sha })}\n`;
  }

  test("a first install (no live binary) moves the staged file into place", async () => {
    const fs = memoryFs(
      {
        [PATHS.staged]: "a compiled binary, honestly",
        [PATHS.stagedMarker]: markerContents(),
      },
      [PATHS.dir],
    );

    await swapStagedIntoPlace({
      fs,
      paths: PATHS,
      expected: { version: MANIFEST.version, sha256: STAGED_SHA },
    });

    expect(new TextDecoder().decode(fs.files.get(PATHS.binary))).toBe(
      "a compiled binary, honestly",
    );
    expect(fs.exists(PATHS.previous)).toBe(false);
    expect(fs.exists(PATHS.staged)).toBe(false);
    expect(fs.exists(PATHS.stagedMarker)).toBe(false);
  });

  test("the swap moves the running binary to .prev atomically (no remove-first window)", async () => {
    const fs = memoryFs(
      {
        [PATHS.binary]: "old release",
        [PATHS.previous]: "older release",
        [PATHS.staged]: "a compiled binary, honestly",
        [PATHS.stagedMarker]: markerContents(),
      },
      [PATHS.dir],
    );

    await swapStagedIntoPlace({
      fs,
      paths: PATHS,
      expected: { version: MANIFEST.version, sha256: STAGED_SHA },
    });

    expect(fs.calls).toEqual([
      `rename ${PATHS.binary} -> ${PATHS.previous}`,
      `rename ${PATHS.staged} -> ${PATHS.binary}`,
      `remove ${PATHS.stagedMarker}`,
    ]);
    expect(new TextDecoder().decode(fs.files.get(PATHS.binary))).toBe(
      "a compiled binary, honestly",
    );
    expect(new TextDecoder().decode(fs.files.get(PATHS.previous))).toBe("old release");
  });
});

describe("cleanSelfCheckEnv", () => {
  test("is an allowlist: only benign runtime variables survive", () => {
    const env = cleanSelfCheckEnv({
      PATH: "/usr/bin",
      HOME: "/home/agent",
      TMPDIR: "/tmp",
      LANG: "en_US.UTF-8",
      LC_ALL: "en_US.UTF-8",
      TZ: "UTC",
      // Everything else is dropped by default (0.10.5 T2).
      MUZZLE_EMBED_EXCLAVE_ID: "ex_1",
      MUZZLE_MCP_STATE: '{"era":"legacy"}',
      MUZZLE_ACTIVATION_MARKER: "/rt/activate.json",
      CLIENT_CERT: "cert",
      CLIENT_KEY: "key",
      SERVER_CERT: "cert",
      SERVER_CERTS: "certs",
      BASE_URL: "https://hub.example",
      EXCLAVE_ID: "ex_1",
      AWS_SECRET_ACCESS_KEY: "secret",
      RANDOM_UNRELATED_VAR: "value",
    });

    expect(env).toEqual({
      PATH: "/usr/bin",
      HOME: "/home/agent",
      TMPDIR: "/tmp",
      LANG: "en_US.UTF-8",
      LC_ALL: "en_US.UTF-8",
      TZ: "UTC",
    });
  });

  test("drops allowlisted variables that are undefined", () => {
    expect(cleanSelfCheckEnv({ PATH: undefined, HOME: "/home/agent" })).toEqual({
      HOME: "/home/agent",
    });
  });
});

describe("runSelfCheck", () => {
  let dir: string;

  function script(contents: string): string {
    const path = join(dir, "candidate.sh");
    writeFileSync(path, contents, { mode: 0o700 });
    return path;
  }

  function withTempDir(fn: () => Promise<void>): Promise<void> {
    dir = mkdtempSync(join(tmpdir(), "muzzle-self-check-run-"));
    return fn().finally(() => rmSync(dir, { recursive: true, force: true }));
  }

  test("parses the JSON line of a well-behaved candidate", async () => {
    await withTempDir(async () => {
      const sha = sha256(new TextEncoder().encode("x"));
      const path = script(`#!/bin/sh\necho '{"ok":true,"version":"0.3.0","sha256":"${sha}"}'\n`);

      const result = await runSelfCheck(path, 5_000, { PATH: "/usr/bin:/bin" });

      expect(result).toEqual({
        kind: "ok",
        report: { ok: true, version: "0.3.0", sha256: sha },
      });
    });
  });

  test("drains a flooded stderr instead of deadlocking on the full pipe", async () => {
    await withTempDir(async () => {
      // 256 KiB on stderr exceeds any pipe buffer: without a drain the child
      // would block until the deadline. The bounded drain keeps memory capped
      // and lets the check finish (0.10.5 T2).
      const sha = sha256(new TextEncoder().encode("x"));
      const path = script(
        `#!/bin/sh\nhead -c 262144 /dev/zero | tr '\\000' 'E' >&2\n` +
          `echo '{"ok":true,"version":"0.3.0","sha256":"${sha}"}'\n`,
      );

      const result = await runSelfCheck(path, 10_000, { PATH: "/usr/bin:/bin" });

      expect(result).toMatchObject({ kind: "ok" });
    });
  });

  test("a flooded stdout fails closed within the deadline, without unbounded buffering", async () => {
    await withTempDir(async () => {
      // The contract is ONE JSON line; a candidate that floods stdout is
      // broken. The bounded drain caps memory and the check fails on the
      // truncated output instead of hanging or buffering everything.
      const sha = sha256(new TextEncoder().encode("x"));
      const path = script(
        `#!/bin/sh\nhead -c 262144 /dev/zero | tr '\\000' 'A'\n` +
          `echo '{"ok":true,"version":"0.3.0","sha256":"${sha}"}'\n`,
      );

      const result = await runSelfCheck(path, 10_000, { PATH: "/usr/bin:/bin" });

      expect(result.kind).toBe("failed");
      expect(result.kind === "failed" && result.reason).not.toContain("timed out");
    });
  });

  test("a candidate that hangs is killed at the deadline and cleaned up", async () => {
    await withTempDir(async () => {
      const path = script("#!/bin/sh\nsleep 60\n");

      const result = await runSelfCheck(path, 500, { PATH: "/usr/bin:/bin" });

      expect(result).toEqual({ kind: "failed", reason: "timed out after 500ms" });
    });
  });

  test("a non-zero exit is a failed check", async () => {
    await withTempDir(async () => {
      const path = script("#!/bin/sh\nexit 1\n");

      const result = await runSelfCheck(path, 5_000, { PATH: "/usr/bin:/bin" });

      expect(result).toEqual({ kind: "failed", reason: "exited with code 1" });
    });
  });
});
