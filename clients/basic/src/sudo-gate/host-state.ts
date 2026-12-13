/**
 * The `host.json` writer: one host state, unioned on every re-run.
 *
 * Two exclaves on one machine share this file, so the update has to be a
 * read-modify-write under a lock:
 *
 * 1. take an exclusive lock,
 * 2. read + validate the current file (a corrupt file is a refusal, never a
 *    silent regeneration — regenerating would mint a new `hostId` and
 *    invalidate every grant already signed for this host),
 * 3. union `allowedUids` and `allowedExclaves`, keeping `hostId` exactly as it
 *    was (only a fresh file gets a new `host_<uuidv7>`),
 * 4. write a temp file in the same directory, `fsync`, `rename` it into place
 *    (`0644 root:root`), then `fsync` the directory,
 * 5. release the lock.
 *
 * The lock is an `O_EXCL` lock file with the owner pid in it — Bun/Node expose
 * no `flock(2)`, and this is the same mutual-exclusion contract the plan asks
 * for: a second `--sudo-gate` waits instead of losing an update, a lock left by
 * a killed run is stolen only once its pid is gone (or it is older than
 * `LOCK_STALE_MS`), and nothing is ever written outside the lock.
 */

import {
  chmodSync,
  chownSync,
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";
import {
  HOST_STATE_VERSION,
  type HostState,
  mergeHostState,
  validateHostState,
} from "@muzzle/protocol/host-state";

/** How long a lock file owned by a live process may block a second run. */
const LOCK_WAIT_MS = 10_000;

/** How often the waiter re-tries the lock. */
const LOCK_RETRY_MS = 25;

/** A lock older than this is treated as abandoned even if the pid looks alive. */
const LOCK_STALE_MS = 60_000;

/** A refused host-state update; the message names the file and the reason. */
export class HostStateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HostStateError";
  }
}

export interface EnsureHostStateOptions {
  /** `/var/lib/muzzle-execd/host.json`. */
  path: string;
  /** The validated agent uid to admit. */
  uid: number;
  /** The exclave this binary was built for. */
  exclaveId: string;
  /** `host_<uuidv7>` generator for a fresh file (never used on an existing one). */
  newHostId: () => string;
  /** Read seam (tests). */
  readFile?: (path: string) => string;
  /** Sleep seam (tests keep the retry loop instant). */
  sleep?: (ms: number) => void;
  /** Clock seam for the stale-lock rule. */
  now?: () => number;
}

/** What the update did, so the caller can print it. */
export interface HostStateOutcome {
  state: HostState;
  /** True when the file was created by this run. */
  created: boolean;
  /** True when this run changed the allow lists. */
  changed: boolean;
}

function pidAlive(pid: number): boolean {
  if (pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    // EPERM means the pid exists but belongs to another user: still ours.
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

/**
 * Takes the exclusive lock, waiting up to `LOCK_WAIT_MS`. Returns the lock file
 * path (the caller unlinks it). A lock whose pid is gone — or that is older
 * than `LOCK_STALE_MS` — is stolen, because a `sudo --sudo-gate` killed mid-run
 * must not wedge the next one.
 */
function acquireLock(path: string, sleep: (ms: number) => void, now: () => number): string {
  const lockPath = `${path}.lock`;
  const deadline = now() + LOCK_WAIT_MS;
  for (;;) {
    try {
      const fd = openSync(lockPath, "wx", 0o600);
      writeSync(fd, `${process.pid}\n`);
      closeSync(fd);
      return lockPath;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") {
        throw new HostStateError(
          `cannot lock ${path}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }

    let stale = false;
    try {
      const owner = Number.parseInt(readFileSync(lockPath, "utf8").trim(), 10);
      const age = now() - statSync(lockPath).mtimeMs;
      stale = !pidAlive(owner) || age > LOCK_STALE_MS;
    } catch {
      // The lock disappeared between the create attempt and the read: retry.
      stale = false;
    }
    if (stale) {
      try {
        unlinkSync(lockPath);
      } catch {
        // Someone else removed it first: the retry will settle it.
      }
      continue;
    }
    if (now() >= deadline) {
      throw new HostStateError(
        `${lockPath} is held by another --sudo-gate run; ` +
          "wait for it to finish (or remove the file if it is stale) and re-run.",
      );
    }
    sleep(LOCK_RETRY_MS);
  }
}

/** Writes `bytes` to `path` atomically as `0644 root:root`, fsyncing both. */
function writeAtomicRootOwned(path: string, bytes: string): void {
  const temp = `${path}.tmp-${process.pid}`;
  const fd = openSync(temp, "w", 0o644);
  try {
    writeSync(fd, bytes);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  chmodSync(temp, 0o644);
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

/**
 * Unions one uid and one exclave into `host.json`, creating the file (and its
 * directory) on first run. Returns what the file now says, so the caller can
 * print the posture it just configured.
 */
export function ensureHostState(options: EnsureHostStateOptions): HostStateOutcome {
  const read = options.readFile ?? ((path: string) => readFileSync(path, "utf8"));
  const sleep = options.sleep ?? ((ms: number) => Bun.sleepSync(ms));
  const now = options.now ?? (() => Date.now());

  mkdirSync(dirname(options.path), { recursive: true, mode: 0o700 });
  const lockPath = acquireLock(options.path, sleep, now);
  try {
    let current: HostState | null = null;
    let raw: string | null = null;
    try {
      raw = read(options.path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        throw new HostStateError(
          `cannot read ${options.path}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }
    if (raw !== null) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(raw);
      } catch {
        throw new HostStateError(
          `${options.path} is not valid JSON. Fix or remove it and re-run — ` +
            "regenerating it would mint a new hostId and invalidate every grant already signed.",
        );
      }
      const validation = validateHostState(parsed);
      if (!validation.ok) {
        throw new HostStateError(
          `${options.path} is invalid: ${validation.message} ` +
            "Fix or remove it and re-run — regenerating it would mint a new hostId.",
        );
      }
      current = validation.state;
    }

    const next = mergeHostState(current, {
      uid: options.uid,
      exclaveId: options.exclaveId,
      newHostId: options.newHostId,
    });
    const changed =
      current === null ||
      current.allowedUids.length !== next.allowedUids.length ||
      current.allowedExclaves.length !== next.allowedExclaves.length;
    if (changed) {
      writeAtomicRootOwned(options.path, `${JSON.stringify(next, null, 2)}\n`);
    }
    return { state: next, created: current === null, changed };
  } finally {
    try {
      unlinkSync(lockPath);
    } catch {
      // Already gone: nothing to release.
    }
  }
}

/** The state a fresh file starts from, for tests and for `--help` output. */
export function emptyHostState(hostId: string): HostState {
  return { v: HOST_STATE_VERSION, hostId, allowedUids: [], allowedExclaves: [] };
}

/** Re-exported so callers do not need two imports for one concept. */
export { mergeHostState, validateHostState };
