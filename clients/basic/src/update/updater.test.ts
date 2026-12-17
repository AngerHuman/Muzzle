import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  MAX_UPDATE_CHUNK_BYTES,
  type UpdateChunk,
  type UpdateManifest,
} from "@muzzle/protocol/update";
import type { UpdateTransport } from "../api";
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

describe("self updater", () => {
  test("stages a newer release, keeping the running binary as .prev", async () => {
    const { updater: instance, fs, bytes } = updater();

    await instance.checkNow();

    expect(instance.posture()).toEqual({ stagedVersion: NEW_VERSION, updateStatus: "staged" });
    expect(fs.files.get("/rt/muzzle-mcp")).toEqual(bytes);
    expect(new TextDecoder().decode(fs.files.get("/rt/muzzle-mcp.prev"))).toBe("old-binary");
    // The temp file is gone: the runtime dir holds the binary, its previous
    // release and nothing else.
    expect(fs.exists("/rt/muzzle-mcp.tmp-0")).toBe(false);
    expect(fs.modes.get("/rt/muzzle-mcp.tmp-0")).toBeUndefined();
    expect(instance.staged()).toEqual({
      path: "/rt/muzzle-mcp",
      version: NEW_VERSION,
      sha256: sha256(bytes),
    });
  });

  test("a first install has no .prev", async () => {
    const { updater: instance, fs } = updater({ initial: {} });
    await instance.checkNow();
    expect(fs.exists("/rt/muzzle-mcp.prev")).toBe(false);
    expect(fs.exists("/rt/muzzle-mcp")).toBe(true);
  });

  test("a digest mismatch leaves the running binary and .prev untouched", async () => {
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
    expect(fs.exists("/rt/muzzle-mcp.tmp-0")).toBe(false);
    expect(instance.staged()).toBeNull();
  });

  test("a size mismatch is refused before the digest is even compared", async () => {
    const bytes = artifact();
    const { updater: instance, fs } = updater({
      manifest: manifestFor(bytes, { sizeBytes: bytes.byteLength + 1 }),
    });

    await instance.checkNow();

    expect(instance.posture().updateError).toContain("size_mismatch");
    expect(new TextDecoder().decode(fs.files.get("/rt/muzzle-mcp"))).toBe("old-binary");
  });

  test("a staged binary that fails its own --self-check is never installed", async () => {
    const { updater: instance, fs } = updater({
      selfCheck: async () => ({ kind: "failed", reason: "exited with code 1" }),
    });

    await instance.checkNow();

    expect(instance.posture().updateError).toContain("self_check_failed");
    expect(new TextDecoder().decode(fs.files.get("/rt/muzzle-mcp"))).toBe("old-binary");
    expect(fs.exists("/rt/muzzle-mcp.tmp-0")).toBe(false);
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

  test("a Hub that predates self-update is not an error", async () => {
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
    expect(instance.posture()).toEqual({});
  });

  test("a runtime path is derived from the XDG data home", () => {
    expect(runtimePaths("ex_1", { HOME: "/home/hermes" })).toEqual({
      dir: "/home/hermes/.local/share/muzzle/ex_1",
      binary: "/home/hermes/.local/share/muzzle/ex_1/muzzle-mcp",
      previous: "/home/hermes/.local/share/muzzle/ex_1/muzzle-mcp.prev",
      marker: "/home/hermes/.local/share/muzzle/ex_1/activate.json",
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
