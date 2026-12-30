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
 * The lock is a lock file with the owner pid in it — Bun/Node expose no
 * `flock(2)`, and this is the same mutual-exclusion contract the plan asks
 * for: a second `--sudo-gate` waits instead of losing an update, a lock left
 * by a killed run is stolen only once its pid is gone (or it is older than
 * `LOCK_STALE_MS`), and nothing is ever written outside the lock.
 *
 * The lock is created ATOMICALLY (T5): the pid is written to a unique temp
 * file first (`<lock>.<pid>.tmp`), then `linkSync` hard-links it into place.
 * Hard-link creation is atomic and fails with `EEXIST` when the lock exists,
 * so the pid is complete the instant the lock file appears — the old
 * `openSync("wx")` + `writeSync` sequence left a window in which a concurrent
 * reader saw an empty lock, read no live pid, judged it stale and stole a
 * lock whose owner was alive.
 */

import {
  closeSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";
import { writeAtomicRootOwned } from "@muzzle/node-kit/fs";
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
 *
 * The pid is staged in a unique temp file and hard-linked into place: the
 * link is the atomic, fail-if-exists creation, so a concurrent reader either
 * sees no lock file at all or one whose pid is already complete — never the
 * empty/partial file the old create-then-write sequence exposed.
 */
function acquireLock(path: string, sleep: (ms: number) => void, now: () => number): string {
  const lockPath = `${path}.lock`;
  const deadline = now() + LOCK_WAIT_MS;
  for (;;) {
    const temp = `${lockPath}.${process.pid}.tmp`;
    let acquired = false;
    try {
      const fd = openSync(temp, "w", 0o600);
      try {
        writeSync(fd, `${process.pid}\n`);
      } finally {
        closeSync(fd);
      }
      // Atomic creation: fails with EEXIST when the lock already exists.
      linkSync(temp, lockPath);
      acquired = true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") {
        throw new HostStateError(
          `cannot lock ${path}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    } finally {
      // The temp file is only the staging area; the lock is the hard link.
      // Clean it up on every path — success, EEXIST, or a write failure.
      try {
        unlinkSync(temp);
      } catch {
        // Never created (the open failed) or already removed.
      }
    }
    if (acquired) return lockPath;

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
      // The shared @muzzle/node-kit/fs helper; mkdir stays false because the state
      // directory is created above with mode 0700 — a missing directory here
      // must not be papered over with a 0755 one.
      writeAtomicRootOwned(options.path, `${JSON.stringify(next, null, 2)}\n`, { mkdir: false });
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
