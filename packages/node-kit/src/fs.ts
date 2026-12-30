/**
 * Node-capable filesystem primitives shared by the Hub and both clients
 * (0.10.13 DRY-11 / DRY-12).
 *
 * This package exists because `@muzzle/protocol` must stay runtime-pure (no
 * `node:` imports — scripts/check-boundaries.test.ts keeps every protocol
 * subpath browser-safe for the web console) and the two client packages must
 * not link each other. The primitives here need `node:fs`/`node:crypto`, so
 * they live in this node-only workspace package instead of being copied per
 * consumer.
 *
 * Error wrapping stays at the callers: these primitives throw/reject with the
 * underlying filesystem error, and each caller maps it to its own error type
 * (the executor's RunnerError, the Hub's route failure, …).
 */

import { createHash } from "node:crypto";
import {
  chmodSync,
  chownSync,
  closeSync,
  createReadStream,
  fsyncSync,
  mkdirSync,
  openSync,
  renameSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";

/**
 * sha256 of a file, streamed: a compiled Bun binary is tens of MiB, so the
 * whole file is never held in memory. Rejects with the underlying stream
 * error (a missing file, a read failure) — the caller wraps it.
 */
export async function sha256File(path: string): Promise<string> {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path)) {
    hash.update(chunk);
  }
  return hash.digest("hex");
}

export interface AtomicRootOwnedWriteOptions {
  /** File mode applied at open and re-applied after the write; default `0o644`. */
  mode?: number;
  /**
   * Create the parent directory recursively (`0o755`) before writing; default
   * `true`. Callers that require the directory to pre-exist (a missing state
   * directory is a misconfiguration, not something to paper over) pass `false`.
   */
  mkdir?: boolean;
}

/**
 * Writes `bytes` to `path` atomically as root-owned `mode`, fsyncing the file
 * and (best-effort) its directory. `bytes` may be a string or a Uint8Array.
 *
 * The durability pattern: same-directory temp file → write → fsync → chmod →
 * best-effort chown 0:0 → rename → best-effort directory fsync (the rename is
 * only metadata until the directory is synced). A crash mid-write leaves
 * either the old file or the complete new one, never a partial one.
 */
export function writeAtomicRootOwned(
  path: string,
  bytes: string | Uint8Array,
  options: AtomicRootOwnedWriteOptions = {},
): void {
  const mode = options.mode ?? 0o644;
  if (options.mkdir !== false) {
    mkdirSync(dirname(path), { recursive: true, mode: 0o755 });
  }
  const temp = `${path}.tmp-${process.pid}`;
  const fd = openSync(temp, "w", mode);
  try {
    // writeSync's overloads take string or buffer separately, so narrow first.
    if (typeof bytes === "string") writeSync(fd, bytes);
    else writeSync(fd, bytes);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  chmodSync(temp, mode);
  try {
    // We run as root, so the owner is already root; the explicit chown keeps
    // the file root-owned even under an odd umask or a copied-in file.
    chownSync(temp, 0, 0);
  } catch {
    // Non-root tests cannot chown; the file is still written as the test user.
  }
  renameSync(temp, path);
  // Durability: the rename is only metadata until the directory is synced.
  try {
    const dirFd = openSync(dirname(path), "r");
    try {
      fsyncSync(dirFd);
    } finally {
      closeSync(dirFd);
    }
  } catch {
    // Directory fsync is best-effort (some filesystems refuse a read-only fd).
  }
}
