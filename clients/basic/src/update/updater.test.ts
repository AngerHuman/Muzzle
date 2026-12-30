import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  MAX_UPDATE_CHUNK_BYTES,
  type UpdateChunk,
  type UpdateManifest,
} from "@muzzle/protocol/update";
import { ApiRateLimitedError, ApiUnsupportedMethodError, type UpdateTransport } from "../api";
import { type SelfCheckResult, type UpdateFs, UpdateStageError } from "./install";
import { runtimePaths } from "./paths";
import { createSelfUpdater } from "./updater";

/**
 * The self-updater's contract (`docs/design/self-update.md`): what it installs,
 * what it refuses, and what it leaves behind when it fails. Everything runs
 * against an in-memory file system and a fake transport, so the assertions are
 * about the *order* and the *artifacts* — the parts a real disk would hide.
 */

/** The version this binary runs. */
const VERSION = "0.2.0";
/** The version the Hub offers: always strictly newer in the happy paths. */
const NEW_VERSION = "0.3.0";
const PATHS = {
  dir: "/rt",
  binary: "/rt/muzzle-mcp",
  previous: "/rt/muzzle-mcp.prev",
  staged: "/rt/muzzle-mcp.staged",
  stagedMarker: "/rt/staged.json",
  marker: "/rt/activate.json",
};

interface MemoryFs extends UpdateFs {
  files: Map<string, Uint8Array>;
  calls: string[];
  modes: Map<string, number>;
}

function memoryFs(initial: Record<string, string> = {}): MemoryFs {
  const files = new Map<string, Uint8Array>();
  for (const [path, contents] of Object.entries(initial)) {
    files.set(path, new TextEncoder().encode(contents));
  }
  const calls: string[] = [];
  const modes = new Map<string, number>();
  const fs: MemoryFs = {
    files,
    calls,
    modes,
    exists: (path) => files.has(path),
    size: (path) => files.get(path)?.byteLength ?? null,
    mkdir: (path) => calls.push(`mkdir ${path}`),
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
    fsync: () => {},
    chmod: (path, mode) => {
      calls.push(`chmod ${path} ${mode.toString(8)}`);
      modes.set(path, mode);
    },
    rename: (from, to) => {
      calls.push(`rename ${from} -> ${to}`);
      const contents = files.get(from);
      if (!contents) throw new Error(`ENOENT: ${from}`);
      files.delete(from);
      files.set(to, contents);
    },
    remove: (path) => {
      calls.push(`remove ${path}`);
      files.delete(path);
      modes.delete(path);
    },
  };
  return fs;
}

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function artifact(size = 1024): Uint8Array {
  const bytes = new Uint8Array(size);
  for (let index = 0; index < size; index += 1) bytes[index] = (index * 7) % 251;
  return bytes;
}

function manifestFor(bytes: Uint8Array, overrides: Partial<UpdateManifest> = {}): UpdateManifest {
  return {
    version: NEW_VERSION,
    sha256: sha256(bytes),
    sizeBytes: bytes.byteLength,
    allowDowngrade: false,
    ...overrides,
  };
}

interface FakeTransport extends UpdateTransport {
  checks: number;
  fetches: number;
  /** Replaces the bytes the transport answers with (to break a digest). */
  corrupt?: Uint8Array;
}

function transportFor(manifest: UpdateManifest | null, bytes: Uint8Array): FakeTransport {
  const transport: FakeTransport = {
    checks: 0,
    fetches: 0,
    async checkUpdate() {
      transport.checks += 1;
      return manifest;
    },
    async fetchUpdateChunk(offset, length): Promise<UpdateChunk> {
      transport.fetches += 1;
      const source = transport.corrupt ?? bytes;
      const end = Math.min(offset + length, source.byteLength);
      return {
        offset,
        dataBase64: Buffer.from(source.slice(offset, end)).toString("base64"),
        eof: end >= source.byteLength,
        sizeBytes: source.byteLength,
      };
    },
  };
  return transport;
}

function selfCheckOk(version = NEW_VERSION): (path: string) => Promise<SelfCheckResult> {
  return async () => ({
    kind: "ok",
    report: { ok: true, version, sha256: "" },
  });
}

function updater(
  options: {
    manifest?: UpdateManifest | null;
    bytes?: Uint8Array;
    initial?: Record<string, string>;
    version?: string;
    ready?: boolean;
    selfCheck?: (path: string) => Promise<SelfCheckResult>;
    now?: () => number;
  } = {},
) {
  const bytes = options.bytes ?? artifact();
  const manifest = options.manifest === undefined ? manifestFor(bytes) : options.manifest;
  const fs = memoryFs(options.initial ?? { "/rt/muzzle-mcp": "old-binary" });
  const transport = transportFor(manifest, bytes);
  const checks: string[] = [];
  const instance = createSelfUpdater({
    version: options.version ?? VERSION,
    paths: PATHS,
    transport,
    isReady: () => options.ready ?? true,
    fs,
    log: (line) => checks.push(line),
    retryFailedMs: 0,
    selfCheck:
      options.selfCheck ??
      (async () => ({
        kind: "ok",
        report: { ok: true, version: NEW_VERSION, sha256: sha256(bytes) },
      })),
    now: options.now,
  });
  return { updater: instance, fs, transport, bytes, manifest, logs: checks };
}

describe("self updater rate limiting", () => {
  /** A transport that fails its first fetch with `rate_limited`, then serves the artifact. */
  function flakyTransport(
    manifest: UpdateManifest,
    bytes: Uint8Array,
    rateLimitError: ApiRateLimitedError,
  ): { transport: UpdateTransport; fetchedOffsets: number[] } {
    const fetchedOffsets: number[] = [];
    let fetches = 0;
    const transport: UpdateTransport = {
      checkUpdate: async () => manifest,
      fetchUpdateChunk: async (offset, length) => {
        fetchedOffsets.push(offset);
        fetches += 1;
        if (fetches === 1) throw rateLimitError;
        const end = Math.min(offset + length, bytes.byteLength);
        return {
          offset,
          dataBase64: Buffer.from(bytes.slice(offset, end)).toString("base64"),
          eof: end >= bytes.byteLength,
          sizeBytes: bytes.byteLength,
        };
      },
    };
    return { transport, fetchedOffsets };
  }

  test("a rate_limited chunk fetch waits retryAfterMs and retries the same offset", async () => {
    // Two chunks, so the retry must not disturb the tiling of the second.
    const bytes = artifact(MAX_UPDATE_CHUNK_BYTES + 10);
    const manifest = manifestFor(bytes);
    const fs = memoryFs({ "/rt/muzzle-mcp": "old-binary" });
    const { transport, fetchedOffsets } = flakyTransport(
      manifest,
      bytes,
      new ApiRateLimitedError("muzzle: rate_limited: Operation rate limit exceeded.", 1234),
    );
    const sleeps: number[] = [];
    const logs: string[] = [];
    const instance = createSelfUpdater({
      version: VERSION,
      paths: PATHS,
      transport,
      isReady: () => true,
      fs,
      log: (line) => logs.push(line),
      sleep: async (ms) => {
        sleeps.push(ms);
      },
      selfCheck: async () => ({
        kind: "ok",
        report: { ok: true, version: NEW_VERSION, sha256: sha256(bytes) },
      }),
    });

    await instance.checkNow();

    // One wait of exactly the advertised delay, then the same offset retried.
    expect(sleeps).toEqual([1234]);
    expect(fetchedOffsets).toEqual([0, 0, MAX_UPDATE_CHUNK_BYTES]);
    expect(logs.some((line) => line.includes("rate limited"))).toBe(true);
    // The staged result is byte-exact despite the failed first fetch, and it
    // sits on the STAGED path — the live binary is untouched (0.10.5 T2).
    expect(instance.posture()).toEqual({ stagedVersion: NEW_VERSION, updateStatus: "staged" });
    expect(fs.files.get("/rt/muzzle-mcp.staged")).toEqual(bytes);
    expect(new TextDecoder().decode(fs.files.get("/rt/muzzle-mcp"))).toBe("old-binary");
    expect(instance.staged()).toEqual({
      path: "/rt/muzzle-mcp.staged",
      version: NEW_VERSION,
      sha256: sha256(bytes),
    });
  });

  test("a non-rate fetch error still fails the update without sleeping", async () => {
    const bytes = artifact();
    const manifest = manifestFor(bytes);
    const fs = memoryFs({ "/rt/muzzle-mcp": "old-binary" });
    const sleeps: number[] = [];
    const transport: UpdateTransport = {
      checkUpdate: async () => manifest,
      fetchUpdateChunk: async () => {
        throw new Error("muzzle: exclave session lost");
      },
    };
    const instance = createSelfUpdater({
      version: VERSION,
      paths: PATHS,
      transport,
      isReady: () => true,
      fs,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
    });

    await instance.checkNow();

    expect(sleeps).toEqual([]);
    expect(instance.posture().updateStatus).toBe("failed");
    expect(instance.posture().updateError).toContain("session lost");
  });

  test("a rate_limited update.check is transient: no failure, no backoff, next poll retries", async () => {
    const bytes = artifact();
    const manifest = manifestFor(bytes);
    const fs = memoryFs({ "/rt/muzzle-mcp": "old-binary" });
    let checks = 0;
    const transport: UpdateTransport = {
      checkUpdate: async () => {
        checks += 1;
        if (checks === 1) {
          throw new ApiRateLimitedError(
            "muzzle: rate_limited: Operation rate limit exceeded.",
            500,
          );
        }
        return manifest;
      },
      fetchUpdateChunk: async (offset, length) => {
        const end = Math.min(offset + length, bytes.byteLength);
        return {
          offset,
          dataBase64: Buffer.from(bytes.slice(offset, end)).toString("base64"),
          eof: end >= bytes.byteLength,
          sizeBytes: bytes.byteLength,
        };
      },
    };
    // A long backoff and a frozen clock: if the rate-limited check marked the
    // version failed, the immediate second pass would be skipped.
    const instance = createSelfUpdater({
      version: VERSION,
      paths: PATHS,
      transport,
      isReady: () => true,
      fs,
      retryFailedMs: 60 * 60 * 1000,
      now: () => 1_000_000,
      selfCheck: async () => ({
        kind: "ok",
        report: { ok: true, version: NEW_VERSION, sha256: sha256(bytes) },
      }),
    });

    await instance.checkNow();
    expect(instance.posture()).toEqual({});

    await instance.checkNow();
    expect(instance.posture()).toEqual({ stagedVersion: NEW_VERSION, updateStatus: "staged" });
    expect(fs.files.get("/rt/muzzle-mcp.staged")).toEqual(bytes);
  });
});

describe("self updater", () => {
  test("stages a newer release onto the staged path without touching the live binary", async () => {
    const { updater: instance, fs, bytes } = updater();

    await instance.checkNow();

    expect(instance.posture()).toEqual({ stagedVersion: NEW_VERSION, updateStatus: "staged" });
    // 0.10.5 T2: staging never replaces the live binary or .prev.
    expect(new TextDecoder().decode(fs.files.get("/rt/muzzle-mcp"))).toBe("old-binary");
    expect(fs.exists("/rt/muzzle-mcp.prev")).toBe(false);
    expect(fs.files.get("/rt/muzzle-mcp.staged")).toEqual(bytes);
    expect(JSON.parse(new TextDecoder().decode(fs.files.get("/rt/staged.json")))).toEqual({
      version: NEW_VERSION,
      sha256: sha256(bytes),
    });
    // The temp files are gone: the runtime dir holds the live binary, the
    // staged file and its marker.
    expect(fs.exists("/rt/muzzle-mcp.staged.tmp-0")).toBe(false);
    expect(fs.exists("/rt/staged.json.tmp-0")).toBe(false);
    expect(fs.modes.get("/rt/muzzle-mcp.staged.tmp-0")).toBeUndefined();
    expect(instance.staged()).toEqual({
      path: "/rt/muzzle-mcp.staged",
      version: NEW_VERSION,
      sha256: sha256(bytes),
    });
  });

  test("a first install stages without creating a live binary or .prev", async () => {
    const { updater: instance, fs } = updater({ initial: {} });
    await instance.checkNow();
    expect(fs.exists("/rt/muzzle-mcp.prev")).toBe(false);
    expect(fs.exists("/rt/muzzle-mcp")).toBe(false);
    expect(fs.exists("/rt/muzzle-mcp.staged")).toBe(true);
    expect(fs.exists("/rt/staged.json")).toBe(true);
  });

  test("a digest mismatch leaves the running binary, .prev and the staged path untouched", async () => {
    const bytes = artifact();
    const {
      updater: instance,
      fs,
      transport,
    } = updater({
      manifest: manifestFor(bytes, { sha256: "b".repeat(64) }),
    });
    transport.corrupt = bytes;

    await instance.checkNow();

    expect(instance.posture().updateStatus).toBe("failed");
    expect(instance.posture().updateError).toContain("sha_mismatch");
    expect(new TextDecoder().decode(fs.files.get("/rt/muzzle-mcp"))).toBe("old-binary");
    expect(fs.exists("/rt/muzzle-mcp.prev")).toBe(false);
    expect(fs.exists("/rt/muzzle-mcp.staged")).toBe(false);
    expect(fs.exists("/rt/staged.json")).toBe(false);
    expect(fs.exists("/rt/muzzle-mcp.staged.tmp-0")).toBe(false);
    expect(instance.staged()).toBeNull();
  });

  test("a manifest that lies about the size is refused at the first chunk, before the digest", async () => {
    // 0.10.5 T2: every chunk must declare the manifest's total size, so a
    // manifest that disagrees with the Hub's own chunks fails immediately —
    // before a byte is verified or staged.
    const bytes = artifact();
    const { updater: instance, fs } = updater({
      manifest: manifestFor(bytes, { sizeBytes: bytes.byteLength + 1 }),
    });

    await instance.checkNow();

    expect(instance.posture().updateStatus).toBe("failed");
    expect(instance.posture().updateError).toContain("changed the artifact size");
    expect(new TextDecoder().decode(fs.files.get("/rt/muzzle-mcp"))).toBe("old-binary");
    expect(fs.exists("/rt/muzzle-mcp.staged")).toBe(false);
    expect(instance.staged()).toBeNull();
  });

  test("a staged binary that fails its own --self-check is never staged", async () => {
    const { updater: instance, fs } = updater({
      selfCheck: async () => ({ kind: "failed", reason: "exited with code 1" }),
    });

    await instance.checkNow();

    expect(instance.posture().updateError).toContain("self_check_failed");
    expect(new TextDecoder().decode(fs.files.get("/rt/muzzle-mcp"))).toBe("old-binary");
    expect(fs.exists("/rt/muzzle-mcp.staged.tmp-0")).toBe(false);
    expect(fs.exists("/rt/muzzle-mcp.staged")).toBe(false);
    expect(fs.exists("/rt/staged.json")).toBe(false);
  });

  test("a self-check that reports another version is refused", async () => {
    const { updater: instance, fs } = updater({
      selfCheck: selfCheckOk("0.1.0"),
    });

    await instance.checkNow();

    expect(instance.posture().updateError).toContain("self_check_version_mismatch");
    expect(new TextDecoder().decode(fs.files.get("/rt/muzzle-mcp"))).toBe("old-binary");
  });

  test("a self-check that hashes itself differently is refused", async () => {
    // The parent's own digest already matched the manifest, so only the child
    // can disagree — which is exactly the case the self-check exists for.
    const { updater: instance, fs } = updater({
      selfCheck: async () => ({
        kind: "ok",
        report: { ok: true, version: NEW_VERSION, sha256: "c".repeat(64) },
      }),
    });

    await instance.checkNow();

    expect(instance.posture().updateError).toContain("self_check_sha_mismatch");
    expect(new TextDecoder().decode(fs.files.get("/rt/muzzle-mcp"))).toBe("old-binary");
  });

  test("a downgrade is refused unless the Hub explicitly allows it", async () => {
    const bytes = artifact();
    const older = manifestFor(bytes, { version: "0.1.0" });
    const refused = updater({ manifest: older, version: "0.2.0" });

    await refused.updater.checkNow();

    expect(refused.updater.posture().updateStatus).toBe("failed");
    expect(refused.updater.posture().updateError).toContain("refused_downgrade");
    expect(refused.transport.fetches).toBe(0);
    expect(new TextDecoder().decode(refused.fs.files.get("/rt/muzzle-mcp"))).toBe("old-binary");

    const allowed = updater({
      manifest: { ...older, allowDowngrade: true },
      version: "0.2.0",
      // The staged binary must agree with the manifest it was downloaded for.
      selfCheck: async () => ({
        kind: "ok",
        report: { ok: true, version: "0.1.0", sha256: older.sha256 },
      }),
    });
    await allowed.updater.checkNow();
    expect(allowed.updater.posture().updateStatus).toBe("staged");
  });

  test("the version it already runs is not an update", async () => {
    const bytes = artifact();
    const { updater: instance, transport } = updater({
      manifest: manifestFor(bytes, { version: VERSION }),
      version: VERSION,
    });
    await instance.checkNow();
    expect(instance.posture()).toEqual({});
    expect(transport.fetches).toBe(0);
  });

  test("a Hub with nothing to offer leaves the updater idle", async () => {
    const { updater: instance, transport } = updater({ manifest: null });
    await instance.checkNow();
    expect(instance.posture()).toEqual({});
    expect(transport.fetches).toBe(0);
  });

  test("a check only runs on a ready session", async () => {
    const { updater: instance, transport } = updater({ ready: false });
    await instance.checkNow();
    expect(transport.checks).toBe(0);
  });

  test("a failed version is not retried before the backoff window", async () => {
    const bytes = artifact();
    let clock = 1_000_000;
    const { updater: instance, transport } = updater({
      manifest: manifestFor(bytes, { sha256: "d".repeat(64) }),
      now: () => clock,
    });
    // A zero retry window is the test default; this case needs the real one.
    const delayed = createSelfUpdater({
      version: VERSION,
      paths: PATHS,
      transport,
      isReady: () => true,
      fs: memoryFs({ "/rt/muzzle-mcp": "old-binary" }),
      retryFailedMs: 60_000,
      now: () => clock,
      selfCheck: async () => ({
        kind: "ok",
        report: { ok: true, version: NEW_VERSION, sha256: "e".repeat(64) },
      }),
    });

    await delayed.checkNow();
    const afterFirst = transport.fetches;
    await delayed.checkNow();
    expect(transport.fetches).toBe(afterFirst);

    clock += 61_000;
    await delayed.checkNow();
    expect(transport.fetches).toBeGreaterThan(afterFirst);

    await instance.checkNow();
  });

  test("the download stops at the announced end of the artifact", async () => {
    const bytes = artifact(MAX_UPDATE_CHUNK_BYTES * 2 + 10);
    const { updater: instance, transport } = updater({ bytes });
    await instance.checkNow();
    expect(transport.fetches).toBe(3);
    expect(instance.posture().updateStatus).toBe("staged");
  });

  test("a throwing transport is a failed update, not a crash", async () => {
    const instance = createSelfUpdater({
      version: VERSION,
      paths: PATHS,
      transport: {
        checkUpdate: async () => {
          throw new Error("muzzle: exclave session lost");
        },
        fetchUpdateChunk: async () => {
          throw new Error("unused");
        },
      },
      isReady: () => true,
      fs: memoryFs(),
    });
    await instance.checkNow();
    expect(instance.posture().updateStatus).toBe("failed");
    expect(instance.posture().updateError).toContain("session lost");
  });

  test("a Hub that predates self-update is not an error (typed ApiUnsupportedMethodError)", async () => {
    const logs: string[] = [];
    const instance = createSelfUpdater({
      version: VERSION,
      paths: PATHS,
      transport: {
        checkUpdate: async () => {
          throw new ApiUnsupportedMethodError("update.check");
        },
        fetchUpdateChunk: async () => {
          throw new Error("unused");
        },
      },
      isReady: () => true,
      fs: memoryFs(),
      log: (line) => logs.push(line),
    });
    await instance.checkNow();
    expect(instance.posture()).toEqual({});
    // The quiet log line is emitted exactly once.
    expect(logs.some((line) => line.includes("does not offer self-update"))).toBe(true);

    // A second check stays quiet (no duplicate log).
    const logCountAfterFirst = logs.length;
    await instance.checkNow();
    expect(logs.length).toBe(logCountAfterFirst);
  });

  test("a plain Error with a 'does not support' message is NOT treated as unsupported", async () => {
    // The old substring-matching implementation would have quietly swallowed
    // this. The typed classifier must not: only ApiUnsupportedMethodError
    // counts as an unsupported Hub.
    const instance = createSelfUpdater({
      version: VERSION,
      paths: PATHS,
      transport: {
        checkUpdate: async () => {
          throw new Error("muzzle: server does not support update.check");
        },
        fetchUpdateChunk: async () => {
          throw new Error("unused");
        },
      },
      isReady: () => true,
      fs: memoryFs(),
    });
    await instance.checkNow();
    // A plain Error with a misleading message is a real failure, not a quiet skip.
    expect(instance.posture().updateStatus).toBe("failed");
    expect(instance.posture().updateError).toContain("does not support");
  });

  test("transient socket/TLS errors are not misclassified as unsupported", async () => {
    for (const message of [
      "muzzle: exclave session lost (close 1006)",
      "muzzle: op update.check timed out after 10000ms",
      "ECONNRESET",
      "socket hang up",
      "TLS handshake timeout",
    ]) {
      const instance = createSelfUpdater({
        version: VERSION,
        paths: PATHS,
        transport: {
          checkUpdate: async () => {
            throw new Error(message);
          },
          fetchUpdateChunk: async () => {
            throw new Error("unused");
          },
        },
        isReady: () => true,
        fs: memoryFs(),
      });
      await instance.checkNow();
      // Transient errors are failures (retried on the next poll), not quiet skips.
      expect(instance.posture().updateStatus).toBe("failed");
    }
  });

  test("a runtime path is derived from the XDG data home", () => {
    expect(runtimePaths("ex_1", { HOME: "/home/agent" })).toEqual({
      dir: "/home/agent/.local/share/muzzle/ex_1",
      binary: "/home/agent/.local/share/muzzle/ex_1/muzzle-mcp",
      previous: "/home/agent/.local/share/muzzle/ex_1/muzzle-mcp.prev",
      staged: "/home/agent/.local/share/muzzle/ex_1/muzzle-mcp.staged",
      stagedMarker: "/home/agent/.local/share/muzzle/ex_1/staged.json",
      marker: "/home/agent/.local/share/muzzle/ex_1/activate.json",
    });
    expect(runtimePaths("ex_1", { XDG_DATA_HOME: "/data" }).dir).toBe("/data/muzzle/ex_1");
    expect(runtimePaths("ex_1", { MUZZLE_RUNTIME_DIR: "/srv/muzzle" }).dir).toBe(
      "/srv/muzzle/ex_1",
    );
    expect(() => runtimePaths("  ")).toThrow(/exclave id/);
  });

  test("a stage error carries a stable code for the posture", () => {
    const error = new UpdateStageError("sha_mismatch", "boom");
    expect(error.code).toBe("sha_mismatch");
    expect(error.message).toBe("boom");
  });
});

/**
 * 0.10.5 T2: crash-safe staging, activation and recovery. A staged update
 * lives on disk (staged file + atomic pin marker) across restarts; recovery
 * verifies everything before adopting it and fails closed on anything that
 * cannot be verified.
 */
describe("staged update recovery", () => {
  const STAGED_CONTENTS = "the staged release";
  const STAGED_SHA = sha256(new TextEncoder().encode(STAGED_CONTENTS));

  function markerJson(version: string, sha: string): string {
    return `${JSON.stringify({ version, sha256: sha })}\n`;
  }

  /** An updater whose Hub offers nothing, so only recovery can stage something. */
  function recoveringUpdater(initial: Record<string, string>, version = VERSION) {
    return updater({ initial, manifest: null, version });
  }

  test("adopts a staged file whose marker and pin verify, without polling the Hub", async () => {
    const { updater: instance, transport } = recoveringUpdater({
      "/rt/muzzle-mcp": "old-binary",
      "/rt/muzzle-mcp.staged": STAGED_CONTENTS,
      "/rt/staged.json": markerJson(NEW_VERSION, STAGED_SHA),
    });

    await instance.checkNow();

    expect(instance.posture()).toEqual({ stagedVersion: NEW_VERSION, updateStatus: "staged" });
    expect(instance.staged()).toEqual({
      path: "/rt/muzzle-mcp.staged",
      version: NEW_VERSION,
      sha256: STAGED_SHA,
    });
    // Adopted from disk: no check, no download.
    expect(transport.checks).toBe(0);
    expect(transport.fetches).toBe(0);
  });

  test("a broken marker fails closed: it and the staged file are removed, nothing adopted", async () => {
    const {
      updater: instance,
      fs,
      transport,
    } = recoveringUpdater({
      "/rt/muzzle-mcp": "old-binary",
      "/rt/muzzle-mcp.staged": STAGED_CONTENTS,
      "/rt/staged.json": "not json",
    });

    await instance.checkNow();

    expect(instance.posture()).toEqual({});
    expect(instance.staged()).toBeNull();
    expect(fs.exists("/rt/staged.json")).toBe(false);
    expect(fs.exists("/rt/muzzle-mcp.staged")).toBe(false);
    expect(transport.fetches).toBe(0);
  });

  test("a staged file that fails its sha256 pin is removed with its marker", async () => {
    const { updater: instance, fs } = recoveringUpdater({
      "/rt/muzzle-mcp": "old-binary",
      "/rt/muzzle-mcp.staged": STAGED_CONTENTS,
      "/rt/staged.json": markerJson(NEW_VERSION, "f".repeat(64)),
    });

    await instance.checkNow();

    expect(instance.posture()).toEqual({});
    expect(fs.exists("/rt/staged.json")).toBe(false);
    expect(fs.exists("/rt/muzzle-mcp.staged")).toBe(false);
  });

  test("a stale marker without a staged file (crash after the swap) is removed", async () => {
    const { updater: instance, fs } = recoveringUpdater({
      "/rt/muzzle-mcp": "old-binary",
      "/rt/staged.json": markerJson(NEW_VERSION, STAGED_SHA),
    });

    await instance.checkNow();

    expect(instance.posture()).toEqual({});
    expect(fs.exists("/rt/staged.json")).toBe(false);
  });

  test("a recovered version that is no longer an acceptable update is removed", async () => {
    // The running binary (0.5.0) is newer than the staged release (0.3.0):
    // activating it would be a downgrade without operator consent.
    const { updater: instance, fs } = recoveringUpdater(
      {
        "/rt/muzzle-mcp": "old-binary",
        "/rt/muzzle-mcp.staged": STAGED_CONTENTS,
        "/rt/staged.json": markerJson("0.3.0", STAGED_SHA),
      },
      "0.5.0",
    );

    await instance.checkNow();

    expect(instance.posture()).toEqual({});
    expect(fs.exists("/rt/staged.json")).toBe(false);
    expect(fs.exists("/rt/muzzle-mcp.staged")).toBe(false);
  });
});

describe("download hardening (0.10.5 T2)", () => {
  test("a chunk that declares a different total size fails the update", async () => {
    const bytes = artifact();
    const manifest = manifestFor(bytes);
    const transport: UpdateTransport = {
      checkUpdate: async () => manifest,
      fetchUpdateChunk: async (offset, length) => {
        const end = Math.min(offset + length, bytes.byteLength);
        return {
          offset,
          dataBase64: Buffer.from(bytes.slice(offset, end)).toString("base64"),
          eof: end >= bytes.byteLength,
          // The lie: a different total size than the manifest's.
          sizeBytes: bytes.byteLength + 1,
        };
      },
    };
    const instance = createSelfUpdater({
      version: VERSION,
      paths: PATHS,
      transport,
      isReady: () => true,
      fs: memoryFs({ "/rt/muzzle-mcp": "old-binary" }),
    });

    await instance.checkNow();

    expect(instance.posture().updateStatus).toBe("failed");
    expect(instance.posture().updateError).toContain("changed the artifact size");
    expect(instance.staged()).toBeNull();
  });

  test("a Hub that never ends the artifact hits the fetch cap", async () => {
    const bytes = artifact(64);
    const manifest = manifestFor(bytes);
    let fetches = 0;
    const transport: UpdateTransport = {
      checkUpdate: async () => manifest,
      fetchUpdateChunk: async (offset) => {
        fetches += 1;
        // One byte per answer, never eof: the download would spin forever
        // without the cap.
        return {
          offset,
          dataBase64: Buffer.from(bytes.slice(offset, offset + 1)).toString("base64"),
          eof: false,
          sizeBytes: manifest.sizeBytes,
        };
      },
    };
    const instance = createSelfUpdater({
      version: VERSION,
      paths: PATHS,
      transport,
      isReady: () => true,
      fs: memoryFs({ "/rt/muzzle-mcp": "old-binary" }),
    });

    await instance.checkNow();

    // ceil(64 / 48 KiB) * 4 + 16 = 20 ops, then the cap throws.
    expect(fetches).toBe(20);
    expect(instance.posture().updateStatus).toBe("failed");
    expect(instance.posture().updateError).toContain("fetch cap");
  });

  test("endless rate limiting hits the retry cap instead of spinning", async () => {
    const bytes = artifact();
    const manifest = manifestFor(bytes);
    let fetches = 0;
    const sleeps: number[] = [];
    const transport: UpdateTransport = {
      checkUpdate: async () => manifest,
      fetchUpdateChunk: async () => {
        fetches += 1;
        throw new ApiRateLimitedError("muzzle: rate_limited: slow down.", 1234);
      },
    };
    const instance = createSelfUpdater({
      version: VERSION,
      paths: PATHS,
      transport,
      isReady: () => true,
      fs: memoryFs({ "/rt/muzzle-mcp": "old-binary" }),
      sleep: async (ms) => {
        sleeps.push(ms);
      },
    });

    await instance.checkNow();

    // 8 waits, then the 9th rate-limited answer fails the update.
    expect(sleeps).toEqual(new Array(8).fill(1234));
    expect(fetches).toBe(9);
    expect(instance.posture().updateStatus).toBe("failed");
    expect(instance.posture().updateError).toContain("rate limited");
  });

  test("an eof that ends short of the manifest size fails the bytes accounting", async () => {
    const bytes = artifact();
    const manifest = manifestFor(bytes, { sizeBytes: bytes.byteLength + 10 });
    const transport: UpdateTransport = {
      checkUpdate: async () => manifest,
      fetchUpdateChunk: async (offset, length) => {
        const end = Math.min(offset + length, bytes.byteLength);
        return {
          offset,
          dataBase64: Buffer.from(bytes.slice(offset, end)).toString("base64"),
          eof: end >= bytes.byteLength,
          sizeBytes: manifest.sizeBytes,
        };
      },
    };
    const instance = createSelfUpdater({
      version: VERSION,
      paths: PATHS,
      transport,
      isReady: () => true,
      fs: memoryFs({ "/rt/muzzle-mcp": "old-binary" }),
    });

    await instance.checkNow();

    expect(instance.posture().updateStatus).toBe("failed");
    expect(instance.posture().updateError).toContain("ended at");
    expect(instance.staged()).toBeNull();
  });

  test("more bytes than the manifest announces fail immediately", async () => {
    const bytes = artifact();
    const manifest = manifestFor(bytes, { sizeBytes: bytes.byteLength - 10 });
    const transport: UpdateTransport = {
      checkUpdate: async () => manifest,
      fetchUpdateChunk: async (offset, length) => {
        const end = Math.min(offset + length, bytes.byteLength);
        return {
          offset,
          dataBase64: Buffer.from(bytes.slice(offset, end)).toString("base64"),
          eof: false,
          sizeBytes: manifest.sizeBytes,
        };
      },
    };
    const instance = createSelfUpdater({
      version: VERSION,
      paths: PATHS,
      transport,
      isReady: () => true,
      fs: memoryFs({ "/rt/muzzle-mcp": "old-binary" }),
    });

    await instance.checkNow();

    expect(instance.posture().updateStatus).toBe("failed");
    expect(instance.posture().updateError).toContain("more bytes than the manifest");
    expect(instance.staged()).toBeNull();
  });
});

describe("updater locking and activation failure (0.10.5 T2)", () => {
  test("concurrent checkNow calls are single-flight", async () => {
    let releaseCheck: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      releaseCheck = resolve;
    });
    let checks = 0;
    const transport: UpdateTransport = {
      checkUpdate: async () => {
        checks += 1;
        await gate;
        return null;
      },
      fetchUpdateChunk: async () => {
        throw new Error("unused");
      },
    };
    const instance = createSelfUpdater({
      version: VERSION,
      paths: PATHS,
      transport,
      isReady: () => true,
      fs: memoryFs({ "/rt/muzzle-mcp": "old-binary" }),
    });

    const first = instance.checkNow();
    const second = instance.checkNow();
    releaseCheck();
    await Promise.all([first, second]);

    expect(checks).toBe(1);
  });

  test("activationFailed keeps the staged file, marker and live binary on disk, and backs off", async () => {
    const bytes = artifact();
    const manifest = manifestFor(bytes);
    const transport = transportFor(manifest, bytes);
    const fs = memoryFs({ "/rt/muzzle-mcp": "old-binary" });
    const instance = createSelfUpdater({
      version: VERSION,
      paths: PATHS,
      transport,
      isReady: () => true,
      fs,
      retryFailedMs: 60_000,
      now: () => 1_000_000,
      selfCheck: async () => ({
        kind: "ok",
        report: { ok: true, version: NEW_VERSION, sha256: sha256(bytes) },
      }),
    });

    await instance.checkNow();
    expect(instance.staged()).not.toBeNull();
    const stagedBefore = fs.files.get("/rt/muzzle-mcp.staged");

    instance.activationFailed("ENOEXEC: bad image");

    // Nothing on disk was lost: the staged file, its marker and the live
    // binary are exactly as they were.
    expect(fs.files.get("/rt/muzzle-mcp.staged")).toEqual(stagedBefore);
    expect(fs.exists("/rt/staged.json")).toBe(true);
    expect(new TextDecoder().decode(fs.files.get("/rt/muzzle-mcp"))).toBe("old-binary");
    expect(fs.exists("/rt/muzzle-mcp.prev")).toBe(false);
    expect(instance.staged()).toBeNull();
    expect(instance.posture().updateStatus).toBe("failed");
    expect(instance.posture().updateError).toContain("activate_failed");

    // The version's backoff applies: an immediate re-check does not
    // re-download (no tight retry loop on a broken staged update).
    const fetchesAfter = transport.fetches;
    await instance.checkNow();
    expect(transport.fetches).toBe(fetchesAfter);
  });
});
