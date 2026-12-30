import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  type ActivationFs,
  type ActivationMarker,
  planRecovery,
  prepareActivation,
  readMarker,
  restorePrevious,
  runActivation,
} from "./activation";
import { type SelfCheckResult, stageUpdate, type UpdateFs, UpdateStageError } from "./install";
import type { RuntimePaths } from "./paths";
import { createSelfUpdater } from "./updater";

/**
 * Crash/failure injection at every staging, activation and recovery window
 * (0.10.5 T2). One in-memory file system backs BOTH seams (`ActivationFs` and
 * `UpdateFs`), like the real disk does, so a simulated process death can be
 * constructed as a disk state and then healed by the recovery paths.
 *
 * The windows, in the order a update moves through them:
 *
 * 1. mid-download        — temp file removed, live paths and any previous
 *                          staged update untouched;
 * 2. staged rename → marker write — no markerless staged file is left behind;
 * 3. between the two swap renames (`binary → .prev`, `staged → binary`) —
 *      `restorePrevious` heals the live path even with no binary present, and
 *      the staged update survives for re-adoption;
 * 4. after the swap, before the marker removal — the stale marker is cleaned
 *      at the next recovery, the live binary is not touched;
 * 5. the exec itself — a failure after the swap rolls the live path back.
 */

interface CrashFs extends ActivationFs, UpdateFs {
  files: Map<string, Uint8Array>;
  calls: string[];
  /** Fault injection: throw when the recorded op matches. */
  failWhen?: (op: string) => boolean;
}

function crashFs(initial: Record<string, string> = {}): CrashFs {
  const files = new Map<string, Uint8Array>();
  for (const [path, contents] of Object.entries(initial)) {
    files.set(path, new TextEncoder().encode(contents));
  }
  const calls: string[] = [];
  const fs: CrashFs = {
    files,
    calls,
    exists: (path) => files.has(path),
    size: (path) => files.get(path)?.byteLength ?? null,
    mkdir: (path) => {
      calls.push(`mkdir ${path}`);
    },
    read: (path) => {
      const contents = files.get(path);
      if (contents === undefined) throw new Error(`ENOENT: ${path}`);
      return new TextDecoder().decode(contents);
    },
    readFile: (path) => {
      const contents = files.get(path);
      if (contents === undefined) throw new Error(`ENOENT: ${path}`);
      return contents;
    },
    write: (path, contents) => {
      calls.push(`write ${path}`);
      if (fs.failWhen?.(`write ${path}`)) throw new Error(`EIO: ${path}`);
      files.set(path, new TextEncoder().encode(contents));
    },
    writeChunk: (path, offset, data) => {
      calls.push(`write ${path} @${offset}`);
      if (fs.failWhen?.(`write ${path} @${offset}`)) throw new Error(`EIO: ${path}`);
      const current = files.get(path) ?? new Uint8Array(offset + data.byteLength);
      const next = new Uint8Array(Math.max(current.byteLength, offset + data.byteLength));
      next.set(current);
      next.set(data, offset);
      files.set(path, next);
    },
    fsync: (path) => {
      calls.push(`fsync ${path}`);
      if (fs.failWhen?.(`fsync ${path}`)) throw new Error(`EIO: ${path}`);
    },
    chmod: (path, mode) => {
      calls.push(`chmod ${path} ${mode.toString(8)}`);
    },
    rename: (from, to) => {
      calls.push(`rename ${from} -> ${to}`);
      if (fs.failWhen?.(`rename ${from} -> ${to}`)) throw new Error(`EIO: ${from} -> ${to}`);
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

const PATHS: RuntimePaths = {
  dir: "/rt",
  binary: "/rt/muzzle-mcp",
  previous: "/rt/muzzle-mcp.prev",
  staged: "/rt/muzzle-mcp.staged",
  stagedMarker: "/rt/staged.json",
  marker: "/rt/activate.json",
};

const OLD_VERSION = "0.2.0";
const NEW_VERSION = "0.3.0";
const NEW_CONTENTS = "the new release";
const NEW_BYTES = new TextEncoder().encode(NEW_CONTENTS);
const NEW_SHA = createHash("sha256").update(NEW_BYTES).digest("hex");

function markerJson(version: string, sha256: string): string {
  return `${JSON.stringify({ version, sha256 })}\n`;
}

function selfCheckOk(): (path: string) => Promise<SelfCheckResult> {
  return async () => ({
    kind: "ok",
    report: { ok: true, version: NEW_VERSION, sha256: NEW_SHA },
  });
}

function text(fs: CrashFs, path: string): string | undefined {
  const contents = fs.files.get(path);
  return contents === undefined ? undefined : new TextDecoder().decode(contents);
}

describe("crash window 1: mid-download", () => {
  test("the temp file is removed and the live paths and previous staged update are untouched", async () => {
    const fs = crashFs({
      [PATHS.binary]: "old release",
      [PATHS.previous]: "older release",
      [PATHS.staged]: "previously staged release",
      [PATHS.stagedMarker]: markerJson("0.2.5", "a".repeat(64)),
    });

    const failure = stageUpdate({
      fs,
      manifest: {
        version: NEW_VERSION,
        sha256: NEW_SHA,
        sizeBytes: NEW_BYTES.byteLength,
        allowDowngrade: false,
      },
      paths: PATHS,
      download: async (write) => {
        write(0, NEW_BYTES.subarray(0, 4));
        throw new Error("session lost mid-download");
      },
      selfCheck: selfCheckOk(),
      tempSuffix: "pid",
    });

    await expect(failure).rejects.toMatchObject({ code: "download_failed" });
    expect(text(fs, PATHS.binary)).toBe("old release");
    expect(text(fs, PATHS.previous)).toBe("older release");
    // The previously staged update keeps its marker: it is still activatable.
    expect(text(fs, PATHS.staged)).toBe("previously staged release");
    expect(text(fs, PATHS.stagedMarker)).toBe(markerJson("0.2.5", "a".repeat(64)));
    expect(fs.exists(`${PATHS.staged}.tmp-pid`)).toBe(false);
  });
});

describe("crash window 2: between the staged rename and the marker write", () => {
  test("no markerless staged file is left behind, and the live paths are untouched", async () => {
    const fs = crashFs({ [PATHS.binary]: "old release" });
    fs.failWhen = (op) => op === `rename ${PATHS.stagedMarker}.tmp-pid -> ${PATHS.stagedMarker}`;

    const failure = stageUpdate({
      fs,
      manifest: {
        version: NEW_VERSION,
        sha256: NEW_SHA,
        sizeBytes: NEW_BYTES.byteLength,
        allowDowngrade: false,
      },
      paths: PATHS,
      download: async (write) => write(0, NEW_BYTES),
      selfCheck: selfCheckOk(),
      tempSuffix: "pid",
    });

    await expect(failure).rejects.toBeInstanceOf(UpdateStageError);
    await expect(failure).rejects.toMatchObject({ code: "install_failed" });
    // A staged file without its pin can never be activated: it is removed.
    expect(fs.exists(PATHS.staged)).toBe(false);
    expect(fs.exists(PATHS.stagedMarker)).toBe(false);
    expect(fs.exists(`${PATHS.stagedMarker}.tmp-pid`)).toBe(false);
    expect(text(fs, PATHS.binary)).toBe("old release");
    expect(fs.exists(PATHS.previous)).toBe(false);
  });
});

describe("crash window 3: between the two swap renames", () => {
  test("restorePrevious heals the live path with no binary present, and the staged update survives", async () => {
    // The disk state a hard kill between `binary -> .prev` and
    // `staged -> binary` leaves behind: no live binary, the old release in
    // .prev, the staged file and its pin marker still in place, and the
    // crash-loop marker already written for the new version.
    const fs = crashFs({
      [PATHS.previous]: "old release",
      [PATHS.staged]: NEW_CONTENTS,
      [PATHS.stagedMarker]: markerJson(NEW_VERSION, NEW_SHA),
      [PATHS.marker]: `${JSON.stringify({
        version: NEW_VERSION,
        attempts: 0,
        startedAt: new Date(1_000_000).toISOString(),
      })}\n`,
    });
    expect(fs.exists(PATHS.binary)).toBe(false);

    // (a) The live path is healed even though the binary is absent.
    expect(restorePrevious(PATHS, fs)).toBe(true);
    expect(text(fs, PATHS.binary)).toBe("old release");
    expect(fs.exists(PATHS.previous)).toBe(false);

    // (b) The staged update was not lost: recovery re-adopts it, so the
    // activation can be retried instead of re-downloading.
    const updater = createSelfUpdater({
      version: OLD_VERSION,
      paths: PATHS,
      transport: {
        checkUpdate: async () => null,
        fetchUpdateChunk: async () => {
          throw new Error("unused");
        },
      },
      isReady: () => true,
      fs,
    });
    await updater.checkNow();
    expect(updater.staged()).toEqual({
      path: PATHS.staged,
      version: NEW_VERSION,
      sha256: NEW_SHA,
    });

    // (c) The crash-loop marker names the version that never ran: at the next
    // startup it is foreign and cleared without counting (fail closed).
    const marker = readMarker(fs, PATHS.marker) as ActivationMarker;
    expect(planRecovery(marker, true, OLD_VERSION)).toBe("foreign");
    expect(planRecovery(marker, true, NEW_VERSION)).toBe("watch");
  });
});

describe("crash window 4: after the swap, before the marker removal", () => {
  test("the stale marker is cleaned at recovery and the live binary is not touched", async () => {
    // The new release is live; the process died before removing staged.json.
    const fs = crashFs({
      [PATHS.binary]: NEW_CONTENTS,
      [PATHS.previous]: "old release",
      [PATHS.stagedMarker]: markerJson(NEW_VERSION, NEW_SHA),
    });

    const updater = createSelfUpdater({
      version: NEW_VERSION,
      paths: PATHS,
      transport: {
        checkUpdate: async () => null,
        fetchUpdateChunk: async () => {
          throw new Error("unused");
        },
      },
      isReady: () => true,
      fs,
    });
    await updater.checkNow();

    expect(updater.staged()).toBeNull();
    expect(fs.exists(PATHS.stagedMarker)).toBe(false);
    expect(text(fs, PATHS.binary)).toBe(NEW_CONTENTS);
    expect(text(fs, PATHS.previous)).toBe("old release");
  });
});

describe("crash window 5: the activation sequence and the exec", () => {
  function activationHarness(fs: CrashFs, execError?: Error) {
    const calls: string[] = [];
    return {
      calls,
      deps: {
        staged: () => ({ path: PATHS.staged, version: NEW_VERSION, sha256: NEW_SHA }),
        pendingCalls: () => 0,
        prepare: () =>
          prepareActivation({
            paths: PATHS,
            version: NEW_VERSION,
            sha256: NEW_SHA,
            fs,
            updateFs: fs,
            now: () => 1_000_000,
          }),
        drainReports: () => {
          calls.push("drain");
          return [];
        },
        stopSession: async () => {
          calls.push("stop");
        },
        abortPending: (reason: string) => {
          calls.push(`abort ${reason}`);
        },
        settlePending: async (timeoutMs: number) => {
          calls.push(`settle ${timeoutMs}`);
        },
        exec: () => {
          calls.push("exec");
          if (execError) throw execError;
        },
      },
    };
  }

  test("prepare swaps first, then the tunnel closes, then the exec runs", async () => {
    const fs = crashFs({
      [PATHS.binary]: "old release",
      [PATHS.staged]: NEW_CONTENTS,
      [PATHS.stagedMarker]: markerJson(NEW_VERSION, NEW_SHA),
    });
    const harness = activationHarness(fs);

    const result = await runActivation(harness.deps);

    expect(result).toEqual({ kind: "activated" });
    expect(harness.calls).toEqual(["drain", "stop", "exec"]);
    // The swap happened inside prepare, before the stop.
    expect(text(fs, PATHS.binary)).toBe(NEW_CONTENTS);
    expect(text(fs, PATHS.previous)).toBe("old release");
    expect(fs.exists(PATHS.staged)).toBe(false);
    expect(fs.exists(PATHS.stagedMarker)).toBe(false);
    // The crash-loop marker names the now-live version.
    expect(readMarker(fs, PATHS.marker)).toMatchObject({ version: NEW_VERSION, attempts: 0 });
    // The marker was written before the first swap rename.
    const markerWrite = fs.calls.indexOf(`write ${PATHS.marker}`);
    const firstSwap = fs.calls.indexOf(`rename ${PATHS.binary} -> ${PATHS.previous}`);
    expect(markerWrite).toBeGreaterThan(-1);
    expect(markerWrite).toBeLessThan(firstSwap);
  });

  test("an exec failure after the swap is reported as stopped, and the exit path rolls back", async () => {
    const fs = crashFs({
      [PATHS.binary]: "old release",
      [PATHS.staged]: NEW_CONTENTS,
      [PATHS.stagedMarker]: markerJson(NEW_VERSION, NEW_SHA),
    });
    const harness = activationHarness(fs, new Error("ENOEXEC: bad image"));

    const result = await runActivation(harness.deps);

    // The tunnel was already closed: the caller must leave the host runnable.
    expect(result).toMatchObject({ kind: "failed", stopped: true });
    // The index.ts exit path: clear the marker, restore .prev, exit.
    fs.remove(PATHS.marker);
    expect(restorePrevious(PATHS, fs)).toBe(true);
    expect(text(fs, PATHS.binary)).toBe("old release");
    expect(text(fs, `${PATHS.binary}.failed`)).toBe(NEW_CONTENTS);
    expect(fs.exists(PATHS.previous)).toBe(false);
  });

  test("a prepare failure keeps the tunnel up and changes nothing on disk", async () => {
    const fs = crashFs({
      [PATHS.binary]: "old release",
      [PATHS.staged]: "tampered release",
      [PATHS.stagedMarker]: markerJson(NEW_VERSION, NEW_SHA),
    });
    const harness = activationHarness(fs);

    const result = await runActivation(harness.deps);

    // The pin check fails inside prepare, before the point of no return.
    expect(result).toMatchObject({ kind: "failed", stopped: false });
    expect(harness.calls).toEqual(["drain"]);
    expect(harness.calls).not.toContain("stop");
    // Disk untouched: live binary, staged file and marker all in place.
    expect(text(fs, PATHS.binary)).toBe("old release");
    expect(text(fs, PATHS.staged)).toBe("tampered release");
    expect(fs.exists(PATHS.stagedMarker)).toBe(true);
    expect(fs.exists(PATHS.previous)).toBe(false);
  });
});
