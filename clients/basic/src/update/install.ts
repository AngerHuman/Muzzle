/**
 * Staging one update on disk (`docs/design/self-update.md`).
 *
 * The order is the whole safety property, so it is one function and one file
 * system seam — the unit tests drive every failure between the steps:
 *
 * 1. create the runtime dir `0700` (it holds a binary and a private key's worth
 *    of identity);
 * 2. write the download to `muzzle-mcp.tmp-<pid>` in the SAME directory, so the
 *    final `rename` is atomic (a different file system would copy);
 * 3. hash while writing, and refuse a size or digest mismatch;
 * 4. run the staged binary's own `--self-check` (exit 0, version and digest it
 *    reports must be the manifest's) — this is what proves the artifact is not
 *    just a well-hashed blob but the product version the Hub promised;
 * 5. `chmod 0700`, move the running binary aside to `muzzle-mcp.prev`, then
 *    rename the staged file into place.
 *
 * Any failure removes the temp file and leaves both the running binary and
 * `.prev` untouched: a broken update must not cost you the working one.
 */

import { createHash } from "node:crypto";
import {
  chmodSync,
  closeSync,
  createReadStream,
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
import type { UpdateManifest } from "@muzzle/protocol/update";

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
  hashFile: (path) =>
    new Promise((resolve, reject) => {
      const hash = createHash("sha256");
      const stream = createReadStream(path);
      stream.on("data", (chunk) => hash.update(chunk));
      stream.on("end", () => resolve(hash.digest("hex")));
      stream.on("error", reject);
    }),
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
      | "install_failed",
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
  paths: { dir: string; binary: string; previous: string };
  /** Pulls the artifact, handing each chunk to `write(offset, bytes)`. */
  download: (write: (offset: number, bytes: Uint8Array) => void) => Promise<void>;
  /** Runs `<staged> --self-check` under a deadline. */
  selfCheck: (path: string) => Promise<SelfCheckResult>;
  /** Temp file suffix (the pid in production, a fixed value in tests). */
  tempSuffix: string;
  log?: (message: string) => void;
}

export interface StageUpdateResult {
  /** Where the verified binary now sits (the runtime path). */
  installedPath: string;
  /** The release it replaced, or `null` for a first install. */
  previousPath: string | null;
  version: string;
  sha256: string;
}

/**
 * Downloads, verifies and installs one manifest. Throws {@link UpdateStageError};
 * the caller turns that into the `failed` posture and keeps running.
 */
export async function stageUpdate(options: StageUpdateOptions): Promise<StageUpdateResult> {
  const { fs, manifest, paths } = options;
  const tempPath = `${paths.binary}.tmp-${options.tempSuffix}`;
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

  const check = await options.selfCheck(tempPath);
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

  // Move the running binary aside first: if this rename fails, nothing has
  // changed yet and the exception leaves a working process behind.
  let previousPath: string | null = null;
  if (fs.exists(paths.binary)) {
    if (fs.exists(paths.previous)) fs.remove(paths.previous);
    try {
      fs.rename(paths.binary, paths.previous);
      previousPath = paths.previous;
    } catch (error) {
      fs.remove(tempPath);
      throw new UpdateStageError(
        "install_failed",
        `could not move the running binary aside: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
  }

  try {
    fs.rename(tempPath, paths.binary);
  } catch (error) {
    // Put the release we just moved back where it was, so the next start works.
    if (previousPath !== null && !fs.exists(paths.binary)) fs.rename(previousPath, paths.binary);
    fs.remove(tempPath);
    throw new UpdateStageError(
      "install_failed",
      `could not install the staged binary: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }

  log(`staged v${manifest.version} at ${paths.binary}`);
  return { installedPath: paths.binary, previousPath, version: manifest.version, sha256 };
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
  if (typeof value.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(value.sha256)) {
    return { kind: "failed", reason: "self-check did not report a sha256" };
  }
  return { kind: "ok", report: { ok: true, version: value.version, sha256: value.sha256 } };
}

/**
 * Spawns `<path> --self-check` with the product's own deadline. The child gets a
 * clean environment: a check must never inherit a half-configured session.
 */
export async function runSelfCheck(
  path: string,
  timeoutMs: number,
  env: Record<string, string | undefined> = process.env,
): Promise<SelfCheckResult> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const proc = Bun.spawn([path, "--self-check"], {
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
    env: cleanSelfCheckEnv(env),
  });
  try {
    const result = await Promise.race([
      (async () => ({
        stdout: await new Response(proc.stdout).text(),
        exitCode: await proc.exited,
      }))(),
      new Promise<"timeout">((resolve) => {
        timer = setTimeout(() => resolve("timeout"), timeoutMs);
      }),
    ]);
    if (result === "timeout") {
      proc.kill("SIGKILL");
      return { kind: "failed", reason: `timed out after ${timeoutMs}ms` };
    }
    if (result.exitCode !== 0) {
      return { kind: "failed", reason: `exited with code ${result.exitCode}` };
    }
    return parseSelfCheckOutput(result.stdout);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * The environment a staged binary gets: no `MUZZLE_EMBED_*` and no credentials.
 * A compiled binary carries its identity inside itself; leaving the parent's
 * build/credential variables in place would only let a broken artifact appear
 * to work.
 */
export function cleanSelfCheckEnv(env: Record<string, string | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) continue;
    if (key.startsWith("MUZZLE_EMBED_")) continue;
    if (key === "CLIENT_CERT" || key === "CLIENT_KEY" || key === "SERVER_CERT") continue;
    if (key === "SERVER_CERTS" || key === "BASE_URL" || key === "EXCLAVE_ID") continue;
    if (key === "MUZZLE_MCP_STATE") continue;
    out[key] = value;
  }
  return out;
}
