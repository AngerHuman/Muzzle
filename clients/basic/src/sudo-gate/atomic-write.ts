/**
 * The atomic root-owned file write shared by the sudo-gate installer modules
 * (`host-state.ts` and `index.ts` used to each carry a copy).
 *
 * Why it lives HERE and not in `@muzzle/protocol`: the repo boundary contract
 * (scripts/check-boundaries.test.ts) keeps every protocol subpath runtime-pure
 * (no `node:` imports) so the web console can import any of them, and the two
 * client packages must not link each other — so `clients/execd` keeps its own
 * copy in `keys-set.ts` (documented there). Within this package there is one
 * implementation.
 *
 * The write is the durability pattern both copies converged on: same-directory
 * temp file → write → fsync → chmod → best-effort chown 0:0 → rename →
 * best-effort directory fsync (the rename is only metadata until the directory
 * is synced). A crash mid-write leaves either the old file or the complete new
 * one, never a partial one.
 */

import {
  chmodSync,
  chownSync,
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  renameSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";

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
