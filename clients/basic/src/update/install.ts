/**
 * Staging one update on disk (`docs/design/self-update.md`).
 *
 * The order is the whole safety property, so it is one function and one file
 * system seam — the unit tests drive every failure between the steps:
 *
 * 1. create the runtime dir `0700` (it holds a binary and a private key's worth
 *    of identity);
 * 2. write the download to `muzzle-mcp.staged.tmp-<pid>` in the SAME directory,
 *    so the final `rename` is atomic (a different file system would copy);
 * 3. hash while writing, and refuse a size or digest mismatch;
 * 4. run the staged binary's own `--self-check` (exit 0, version and digest it
 *    reports must be the manifest's) — this is what proves the artifact is not
 *    just a well-hashed blob but the product version the Hub promised;
 * 5. `chmod 0700`, then move the verified file to `muzzle-mcp.staged` — the
 *    STAGED path, never the live `muzzle-mcp` / `.prev` (0.10.5 T2: staging
 *    must not replace the running binary before activation);
 * 6. write the pin marker `staged.json` (version + sha256) atomically:
 *    temp file + fsync + rename, so a crash never leaves a torn marker.
 *
 * The live binary and `.prev` are swapped only at activation time
 * (`swapStagedIntoPlace`, driven by `activation.ts`). Any staging failure
 * removes the temp file and leaves the running binary, `.prev` and any
 * previously staged update untouched: a broken update must not cost you the
 * working one.
 */

import { createHash } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeSync,
} from "node:fs";
import { sha256File } from "@muzzle/node-kit/fs";
import type { UpdateManifest } from "@muzzle/protocol/update";
import { SHA256_HEX_RE } from "@muzzle/protocol/wire-shapes";
import { parseStagedMarker, type StagedMarker } from "./validate";

/** The blob the running binary must say about itself (see `--self-check`). */
export interface SelfCheckReport {
  ok: boolean;
  version: string;
  sha256: string;
}

export type SelfCheckResult =
  | { kind: "ok"; report: SelfCheckReport }
  | { kind: "failed"; reason: string };

/**
 * The file system seam. Production passes `node:fs`; the tests pass an
 * in-memory implementation and assert on the exact call order, which is how the
 * "rename is atomic and `.prev` always survives" claim is actually covered.
 */
export interface UpdateFs {
  exists(path: string): boolean;
  size(path: string): number | null;
  mkdir(path: string): void;
  readFile(path: string): Uint8Array;
  /** Creates or truncates `path` and writes one chunk at `position`. */
  writeChunk(path: string, offset: number, data: Uint8Array): void;
  fsync(path: string): void;
  chmod(path: string, mode: number): void;
  rename(from: string, to: string): void;
  remove(path: string): void;
  /** Streamed sha256; the in-memory default is only for test doubles. */
  hashFile?(path: string): Promise<string>;
}

/** Production file system: plain synchronous calls, one open fd per file. */
export const nodeUpdateFs: UpdateFs = {
  exists: (path) => existsSync(path),
  size: (path) => {
    try {
      const stats = statSync(path);
      return stats.isFile() ? stats.size : null;
    } catch {
      return null;
    }
  },
  mkdir: (path) => mkdirSync(path, { recursive: true, mode: 0o700 }),
  readFile: (path) => new Uint8Array(readFileSync(path)),
  writeChunk: (path, offset, data) => {
    const fd = openSync(path, offset === 0 ? "w" : "r+", 0o600);
    try {
      writeSync(fd, data, 0, data.byteLength, offset);
    } finally {
      closeSync(fd);
    }
  },
  fsync: (path) => {
    const fd = openSync(path, "r+");
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  },
  chmod: (path, mode) => chmodSync(path, mode),
  rename: (from, to) => renameSync(from, to),
  remove: (path) => rmSync(path, { force: true }),
  hashFile: sha256File,
};

/** A stage failure with a stable code, so the posture reports a cause and not a stack. */
export class UpdateStageError extends Error {
  constructor(
    readonly code:
      | "size_mismatch"
      | "sha_mismatch"
      | "self_check_failed"
      | "self_check_version_mismatch"
      | "self_check_sha_mismatch"
      | "download_failed"
      | "dir_insecure"
      | "install_failed"
      | "staged_marker_invalid"
      | "staged_marker_mismatch"
      | "staged_sha_mismatch",
    message: string,
  ) {
    super(message);
    this.name = "UpdateStageError";
  }
}

export interface StageUpdateOptions {
  fs: UpdateFs;
  manifest: UpdateManifest;
  /** Runtime paths (`update/paths.ts`). */
  paths: {
    dir: string;
    binary: string;
    previous: string;
    staged: string;
    stagedMarker: string;
  };
  /** Pulls the artifact, handing each chunk to `write(offset, bytes)`. */
  download: (write: (offset: number, bytes: Uint8Array) => void) => Promise<void>;
  /** Runs `<staged> --self-check` under a deadline. */
  selfCheck: (path: string) => Promise<SelfCheckResult>;
  /** Temp file suffix (the pid in production, a fixed value in tests). */
  tempSuffix: string;
  log?: (message: string) => void;
}

export interface StageUpdateResult {
  /** Where the verified binary now sits (the staged path, not the live one). */
  stagedPath: string;
  version: string;
  sha256: string;
}

/**
 * Downloads, verifies and stages one manifest. Throws {@link UpdateStageError};
 * the caller turns that into the `failed` posture and keeps running.
 *
 * The live `paths.binary` / `paths.previous` are NEVER touched here (0.10.5
 * T2): the verified file lands on `paths.staged` and is pinned by the atomic
 * `paths.stagedMarker` marker; the swap into the live path happens only at
 * activation (`swapStagedIntoPlace`).
 */
export async function stageUpdate(options: StageUpdateOptions): Promise<StageUpdateResult> {
  const { fs, manifest, paths } = options;
  const tempPath = `${paths.staged}.tmp-${options.tempSuffix}`;
  const markerTempPath = `${paths.stagedMarker}.tmp-${options.tempSuffix}`;
  const log = options.log ?? (() => {});

  fs.mkdir(paths.dir);
  // `mkdir` does not re-apply its mode to a directory that already exists, and
  // this one holds a binary with a private key baked into it: enforce 0700
  // explicitly rather than trust whatever mode a previous install left.
  try {
    fs.chmod(paths.dir, 0o700);
  } catch (error) {
    throw new UpdateStageError(
      "dir_insecure",
      `could not restrict ${paths.dir} to 0700: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }
  // A temp file from a killed previous attempt is not a failed install: it is
  // garbage that must not be mistaken for a partial one.
  if (fs.exists(tempPath)) fs.remove(tempPath);
  if (fs.exists(markerTempPath)) fs.remove(markerTempPath);

  const hash = createHash("sha256");
  let received = 0;
  try {
    await options.download((offset, bytes) => {
      // The chunks must tile the file exactly: a gap would leave a hole of
      // zeros in the temp file and an overlap would hash bytes twice, so both
      // are refused before anything is verified or installed.
      if (offset !== received) {
        throw new UpdateStageError(
          "download_failed",
          `chunk at offset ${offset} breaks the sequence (expected ${received})`,
        );
      }
      fs.writeChunk(tempPath, offset, bytes);
      hash.update(bytes);
      received += bytes.byteLength;
    });
  } catch (error) {
    fs.remove(tempPath);
    throw new UpdateStageError(
      "download_failed",
      `download failed: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  if (received !== manifest.sizeBytes) {
    fs.remove(tempPath);
    throw new UpdateStageError(
      "size_mismatch",
      `received ${received} bytes, manifest says ${manifest.sizeBytes}`,
    );
  }

  const sha256 = hash.digest("hex");
  if (sha256 !== manifest.sha256) {
    fs.remove(tempPath);
    throw new UpdateStageError(
      "sha_mismatch",
      `sha256 ${sha256} does not match the manifest (${manifest.sha256})`,
    );
  }

  // The staged file must be executable before its own `--self-check` runs:
  // writeChunk creates it 0600, and an exec of a non-executable file is EACCES,
  // not a self-check failure.
  fs.chmod(tempPath, 0o700);
  try {
    fs.fsync(tempPath);
  } catch {
    // Durability is nice-to-have; the rename is the contract.
  }

  let check: SelfCheckResult;
  try {
    check = await options.selfCheck(tempPath);
  } catch (error) {
    fs.remove(tempPath);
    throw new UpdateStageError(
      "self_check_failed",
      `--self-check could not run: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  if (check.kind === "failed") {
    fs.remove(tempPath);
    throw new UpdateStageError("self_check_failed", `--self-check failed: ${check.reason}`);
  }
  if (check.report.version !== manifest.version) {
    fs.remove(tempPath);
    throw new UpdateStageError(
      "self_check_version_mismatch",
      `staged binary reports version ${check.report.version}, manifest says ${manifest.version}`,
    );
  }
  if (check.report.sha256 !== manifest.sha256) {
    fs.remove(tempPath);
    throw new UpdateStageError(
      "self_check_sha_mismatch",
      `staged binary hashes itself as ${check.report.sha256}, manifest says ${manifest.sha256}`,
    );
  }

  // Invalidate the previous pin BEFORE the new file lands: a crash between
  // the two renames must never leave a marker vouching for a different file
  // (the swap verifies the pin and fails closed on any mismatch).
  if (fs.exists(paths.stagedMarker)) fs.remove(paths.stagedMarker);

  // The verified file moves to the STAGED path only. The live binary and
  // `.prev` stay exactly as they were until activation swaps them.
  try {
    fs.rename(tempPath, paths.staged);
  } catch (error) {
    fs.remove(tempPath);
    throw new UpdateStageError(
      "install_failed",
      `could not move the verified file to the staged path: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }

  // The pin marker, written atomically (temp + fsync + rename): a crash here
  // leaves either no marker or a complete one, never a torn JSON file.
  try {
    const contents = new TextEncoder().encode(
      `${JSON.stringify({ version: manifest.version, sha256 })}\n`,
    );
    fs.writeChunk(markerTempPath, 0, contents);
    fs.fsync(markerTempPath);
    fs.rename(markerTempPath, paths.stagedMarker);
  } catch (error) {
    // A staged file without its marker can never be activated (recovery and
    // the swap both require the pin), so remove it rather than leave garbage.
    fs.remove(markerTempPath);
    fs.remove(paths.staged);
    throw new UpdateStageError(
      "install_failed",
      `could not write the staged marker: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  log(`staged v${manifest.version} at ${paths.staged}`);
  return { stagedPath: paths.staged, version: manifest.version, sha256 };
}

/**
 * Reads the staged pin marker. A missing, unreadable or malformed marker reads
 * as `null` — callers fail closed on it (0.10.5 T2).
 */
export function readStagedMarker(fs: UpdateFs, path: string): StagedMarker | null {
  try {
    if (!fs.exists(path)) return null;
    return parseStagedMarker(new TextDecoder().decode(fs.readFile(path)));
  } catch {
    return null;
  }
}

/**
 * The activation swap (0.10.5 T2): puts the verified staged file into the live
 * path, moving the running binary to `.prev`. Everything is verified BEFORE
 * the first rename, and a failure between the two renames rolls the move
 * aside back, so a failed swap never costs the working binary:
 *
 * 1. the marker must exist, parse, and match the update being activated;
 * 2. the staged file must still hash to the marker's sha256 (the pin — a file
 *    swapped or corrupted between staging and activation is refused);
 * 3. `binary` → `.prev` (an atomic replace of any older `.prev`), then
 *    `staged` → `binary`; if the second rename fails, `.prev` is moved back;
 * 4. the marker is removed: the staged update is live now.
 *
 * On any verification failure nothing on disk has moved: the live binary,
 * `.prev`, the staged file and the marker all stay in place.
 */
export async function swapStagedIntoPlace(options: {
  fs: UpdateFs;
  paths: { binary: string; previous: string; staged: string; stagedMarker: string };
  expected: { version: string; sha256: string };
}): Promise<void> {
  const { fs, paths, expected } = options;
  const marker = readStagedMarker(fs, paths.stagedMarker);
  if (marker === null) {
    throw new UpdateStageError(
      "staged_marker_invalid",
      "the staged marker is missing or broken; refusing to swap the staged file in",
    );
  }
  if (marker.version !== expected.version || marker.sha256 !== expected.sha256) {
    throw new UpdateStageError(
      "staged_marker_mismatch",
      `the staged marker (v${marker.version}) does not match the update being activated (v${expected.version})`,
    );
  }
  const hash = await sha256OfFile(fs, paths.staged);
  if (hash === null || hash !== marker.sha256) {
    throw new UpdateStageError(
      "staged_sha_mismatch",
      "the staged file does not match its sha256 pin; refusing to swap it in",
    );
  }

  let movedAside = false;
  if (fs.exists(paths.binary)) {
    try {
      // rename(2) replaces an older `.prev` atomically; no remove-first window.
      fs.rename(paths.binary, paths.previous);
      movedAside = true;
    } catch (error) {
      throw new UpdateStageError(
        "install_failed",
        `could not move the running binary aside: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
  }

  try {
    fs.rename(paths.staged, paths.binary);
  } catch (error) {
    // Put the release we just moved back where it was, so the next start works.
    if (movedAside && !fs.exists(paths.binary)) {
      try {
        fs.rename(paths.previous, paths.binary);
      } catch {
        // Best effort: restorePrevious at the next start heals this too.
      }
    }
    throw new UpdateStageError(
      "install_failed",
      `could not swap the staged binary in: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  // The staged update is live; the pin has done its job. A leftover marker
  // would be stale (no staged file) and is cleaned at the next recovery.
  try {
    fs.remove(paths.stagedMarker);
  } catch {
    // Best effort only.
  }
}

/**
 * sha256 of a file through the seam, for `Attest.posture.binarySha256`. The
 * production seam streams (the binary is tens of MiB, and a small host should
 * not hold it in memory at startup); a test double without `hashFile` falls
 * back to reading it whole.
 */
export async function sha256OfFile(fs: UpdateFs, path: string): Promise<string | null> {
  try {
    if (fs.hashFile) return await fs.hashFile(path);
    return createHash("sha256").update(fs.readFile(path)).digest("hex");
  } catch {
    return null;
  }
}

/**
 * Reads the `--self-check` output. The contract is one JSON line
 * (`{ ok, version, sha256 }`), so anything else — an empty stdout, a crash, a
 * string that is not JSON — is a failed check rather than a lenient pass.
 */
export function parseSelfCheckOutput(stdout: string): SelfCheckResult {
  const line = stdout
    .split("\n")
    .map((entry) => entry.trim())
    .filter((entry) => entry !== "")
    .pop();
  if (line === undefined) return { kind: "failed", reason: "no output" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    return { kind: "failed", reason: "output is not JSON" };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { kind: "failed", reason: "output is not an object" };
  }
  const value = parsed as Record<string, unknown>;
  if (value.ok !== true) return { kind: "failed", reason: "self-check did not report ok" };
  if (typeof value.version !== "string" || value.version === "") {
    return { kind: "failed", reason: "self-check did not report a version" };
  }
  if (typeof value.sha256 !== "string" || !SHA256_HEX_RE.test(value.sha256)) {
    return { kind: "failed", reason: "self-check did not report a sha256" };
  }
  return { kind: "ok", report: { ok: true, version: value.version, sha256: value.sha256 } };
}

/**
 * Cap on the bytes a `--self-check` may print per stream. Past the cap the
 * remainder is drained and discarded (never buffered, never left unread — an
 * undrained pipe blocks the child on a full buffer until the deadline).
 */
const SELF_CHECK_OUTPUT_CAP_BYTES = 64 * 1024;

/** Reads one child stream, keeping at most `capBytes` and draining the rest. */
async function drainCapped(stream: ReadableStream<Uint8Array>, capBytes: number): Promise<string> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let kept = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (kept < capBytes) {
        const slice = value.subarray(0, capBytes - kept);
        chunks.push(slice);
        kept += slice.byteLength;
      }
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(kept);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(out);
}

/**
 * Spawns `<path> --self-check` with the product's own deadline. The child gets a
 * clean environment: a check must never inherit a half-configured session.
 * Both streams are drained with a bounded buffer, and the timer plus the child
 * are cleaned up in one `finally` — a timed-out check never leaves the child
 * running (0.10.5 T2).
 */
export async function runSelfCheck(
  path: string,
  timeoutMs: number,
  env: Record<string, string | undefined> = process.env,
): Promise<SelfCheckResult> {
  const proc = Bun.spawn([path, "--self-check"], {
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
    env: cleanSelfCheckEnv(env),
  });
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const result = await Promise.race([
      (async () => {
        const [stdout, , exitCode] = await Promise.all([
          drainCapped(proc.stdout, SELF_CHECK_OUTPUT_CAP_BYTES),
          drainCapped(proc.stderr, SELF_CHECK_OUTPUT_CAP_BYTES),
          proc.exited,
        ]);
        return { stdout, exitCode };
      })(),
      new Promise<"timeout">((resolve) => {
        timer = setTimeout(() => resolve("timeout"), timeoutMs);
      }),
    ]);
    if (result === "timeout") {
      return { kind: "failed", reason: `timed out after ${timeoutMs}ms` };
    }
    if (result.exitCode !== 0) {
      return { kind: "failed", reason: `exited with code ${result.exitCode}` };
    }
    return parseSelfCheckOutput(result.stdout);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    // Cleanup in one place: whatever happened above, the child is not left
    // running and its exit is reaped before this returns.
    if (proc.exitCode === null) proc.kill("SIGKILL");
    await proc.exited;
  }
}

/** The only variables a `--self-check` child inherits (0.10.5 T2). */
const SELF_CHECK_ENV_ALLOWLIST = ["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TZ"] as const;

/**
 * The environment a staged binary gets: an ALLOWLIST, not a blocklist (0.10.5
 * T2). A `--self-check` needs nothing but a few benign runtime variables;
 * everything else — every `MUZZLE_*` variable, credentials, URLs, session
 * state — is dropped by default, so a broken artifact cannot appear to work
 * because the parent's environment filled in the gaps, and no secret can
 * leak to the child through an overlooked variable name.
 */
export function cleanSelfCheckEnv(env: Record<string, string | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of SELF_CHECK_ENV_ALLOWLIST) {
    const value = env[key];
    if (value !== undefined) out[key] = value;
  }
  return out;
}
