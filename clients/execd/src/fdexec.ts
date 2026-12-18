import {
  accessSync,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  type Stats,
  statSync,
} from "node:fs";
import { dirname } from "node:path";
import { isAbsolutePath } from "@muzzle/validator";
import { RunnerError } from "./errors";

/**
 * fd-exec: hash and execute the SAME inode (the TOCTOU closure).
 *
 * The v1 pipeline checked the binary by path (realpath + lstat + streaming
 * sha256) and then exec'd the path — the kernel re-resolved it at exec time,
 * so a swap in that window ran different content than the hash verified.
 * This module pins the inode once and carries that pin to the exec:
 *
 * 1. `openPinnedBinary` opens `execPath` with `O_PATH | O_NOFOLLOW |
 *    O_CLOEXEC` — one descriptor that references the exact dentry the checks
 *    run against. `O_NOFOLLOW` matters on merged-/usr hosts (`/bin` ->
 *    `/usr/bin`): the executor realpathSync's first, so the final component
 *    is never a symlink — and if a swap turns it into one before the open,
 *    the descriptor refers to the link itself and the fstat below refuses it
 *    (S_ISREG fails), fail-closed either way.
 * 2. The file invariants (regular file, root-owned, no group/world write,
 *    setuid rule) are checked with `fstat` ON THE DESCRIPTOR — the very inode
 *    that will be exec'd, not a path that can move.
 * 3. The hash streams `pinned.hashPath` (`/proc/self/fd/N`) with the same
 *    streaming sha256 the prepare path uses. That magic link jumps straight
 *    to the descriptor's dentry — it never re-resolves the original path
 *    (verified on the target host: after rename+replace the descriptor still
 *    reads the original inode) — so the hash covers the same inode the exec
 *    will run.
 * 4. The descriptor rides to the child as fd 3 (Bun.spawn `stdio[3]`; dup2
 *    clears CLOEXEC in the child) and `muzzle-execd-shim` execs
 *    `/proc/self/fd/3` — the same pinned inode, no path resolution at exec
 *    time. The shim marks the descriptor close-on-exec for ELF payloads so
 *    the payload does not inherit the pin; a shebang payload must keep it
 *    open (the kernel hands the interpreter the magic-link path string,
 *    which it re-opens — measured on kernel 7.0.0-48), so scripts keep the
 *    read-less O_PATH descriptor. See `shim/execveat-shim.c` for both that
 *    constraint and why the shim execve's the magic link instead of
 *    execveat(AT_EMPTY_PATH).
 *
 * `O_PATH`/`O_CLOEXEC` are not exposed by Bun's node:fs constants, so the
 * Linux-generic values are defined here (same on x86_64 and aarch64).
 */

/**
 * The stderr prefix the shim writes when IT fails (no payload argv, or the
 * execve of the pinned descriptor failed) before exiting 127. The runner
 * treats exit 127 + this prefix as a failed exec (fail-closed), not as a
 * payload exit code. Keep in sync with `shim/execveat-shim.c`, which prints
 * exactly this prefix on its own failure paths — and only there: the payload
 * never runs when the shim fails, so the marker always heads an otherwise
 * empty stderr stream. A payload that itself exits 127 without the marker is
 * an ordinary result.
 */
export const SHIM_FAILURE_PREFIX = "muzzle-execd-shim: ";

/** Linux O_PATH (all mainstream archs): obtain a descriptor without read/write. */
export const O_PATH = 0o10000000;
/** Linux O_CLOEXEC: close on exec — cleared in the child by the stdio dup2. */
export const O_CLOEXEC = 0o2000000;

/** A pinned binary: the descriptor plus the fstat facts checked against it. */
export interface PinnedBinary {
  /** The O_PATH descriptor; passed to the child as fd 3. */
  fd: number;
  /** fstat of the pinned inode — the invariants were checked against THIS. */
  stats: Stats;
  /** The magic-link path that streams the pinned inode's content. */
  hashPath: string;
}

/**
 * Opens `execPath` pinned and checks the file invariants on the descriptor.
 * Error codes match the pre-fd-exec path checks exactly:
 * - `binary_not_found` — the path vanished or cannot be opened;
 * - `binary_unsafe` — the pinned inode is not a root-owned, non-writable
 *   regular file (this covers a final-component symlink swap: O_PATH keeps
 *   the link itself and S_ISREG fails).
 */
export function openPinnedBinary(execPath: string): PinnedBinary {
  let fd: number;
  try {
    fd = openSync(execPath, O_PATH | constants.O_NOFOLLOW | O_CLOEXEC);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      throw new RunnerError("binary_not_found", "`execPath` vanished.", { execPath });
    }
    if (code === "ELOOP") {
      throw new RunnerError("binary_unsafe", "`execPath` is no longer a safe binary.", {
        execPath,
      });
    }
    throw new RunnerError(
      "binary_not_found",
      `\`execPath\` cannot be opened: ${error instanceof Error ? error.message : String(error)}`,
      { execPath },
    );
  }

  try {
    const stats = fstatSync(fd);
    if (!stats.isFile() || stats.uid !== 0 || (stats.mode & 0o022) !== 0) {
      throw new RunnerError("binary_unsafe", "`execPath` is no longer a safe binary.", {
        execPath,
      });
    }
    return { fd, stats, hashPath: `/proc/self/fd/${fd}` };
  } catch (error) {
    closeSync(fd);
    throw error;
  }
}

/** Releases the descriptor. Always called, on every pipeline exit path. */
export function closePinnedBinary(pinned: PinnedBinary): void {
  try {
    closeSync(pinned.fd);
  } catch {
    // Already closed; nothing to do.
  }
}

/**
 * Fail-closed shim gate: the daemon refuses to exec without a trustworthy
 * shim, because falling back to a path exec would reopen the very window this
 * module closes. The path must be ABSOLUTE without ".." segments (validated
 * through @muzzle/validator's `isAbsolutePath` — a relative path would make
 * the chain walk below spin, since dirname() converges to "." and never
 * reaches "/"). The shim must be a regular file — `lstat`, never `stat`:
 * a symlink is REFUSED, not followed (a followed link could be retargeted
 * between this check and the exec) — not group/world-writable and
 * executable — and, in production, root-owned (the same rule the config
 * files carry, because a writable or user-owned shim would let a non-root
 * user choose what root execs).
 *
 * With ownership enforced, the shim's PATH CHAIN carries the same rule the
 * payload binary carries (runner.ts `assertRootOwnedPathChain`): every
 * ancestor directory from `dirname(shimPath)` up to `/` must be root-owned
 * and free of the group/world write bits. The shim is exec'd by path — it is
 * the pin mechanism itself, so it cannot ride a descriptor — and a
 * user-writable ancestor could swap it between this check and the spawn.
 *
 * `enforceOwnership` relaxes ONLY the root-ownership checks (the file's and
 * the chain's), for unit tests running as a non-root user (the same switch
 * `config.ts` carries for its files); the type, write-bit and executable
 * rules always apply. Production never relaxes it. Errors are `exec_failed`
 * with a `reason` the operator can act on, raised BEFORE the jti is claimed
 * so the grant stays valid for a retry once the shim is installed.
 */
export function assertShimUsable(shimPath: string, enforceOwnership: boolean): void {
  // A relative path can never satisfy the chain walk below — dirname()
  // converges to "." and never reaches "/", so the walk would spin forever —
  // and a ".." segment could escape the checked chain. Refuse both up front,
  // before any stat, through @muzzle/validator's isAbsolutePath (the repo's
  // structured-input rule), so the walk below is guaranteed to converge.
  if (!isAbsolutePath(shimPath)) {
    throw new RunnerError(
      "exec_failed",
      `the fd-exec shim path ${shimPath} must be an absolute path without ".." segments.`,
      { reason: "shim_unsafe", shimPath },
    );
  }
  let stats: Stats;
  try {
    stats = lstatSync(shimPath);
  } catch {
    throw new RunnerError(
      "exec_failed",
      `the fd-exec shim is not installed at ${shimPath}; ` +
        "refusing to exec without it (a path exec would reopen the hash-to-exec TOCTOU window). " +
        "Install muzzle-execd-shim next to muzzle-execd (sudo-gate does this) or pass --shim.",
      { reason: "shim_missing", shimPath },
    );
  }
  if (!stats.isFile()) {
    throw new RunnerError(
      "exec_failed",
      `the fd-exec shim at ${shimPath} is not a regular file (a symlink is refused, not followed).`,
      {
        reason: "shim_unsafe",
        shimPath,
      },
    );
  }
  if ((stats.mode & 0o022) !== 0) {
    throw new RunnerError(
      "exec_failed",
      `the fd-exec shim at ${shimPath} must not be group/world writable.`,
      { reason: "shim_unsafe", shimPath },
    );
  }
  if (enforceOwnership && stats.uid !== 0) {
    throw new RunnerError("exec_failed", `the fd-exec shim at ${shimPath} must be root-owned.`, {
      reason: "shim_unsafe",
      shimPath,
    });
  }
  try {
    accessSync(shimPath, constants.X_OK);
  } catch {
    throw new RunnerError("exec_failed", `the fd-exec shim at ${shimPath} is not executable.`, {
      reason: "shim_unsafe",
      shimPath,
    });
  }
  if (enforceOwnership) {
    // The path-chain rule (see the module comment): walked with `statSync`
    // (never `lstat`), so every component is resolved — the same walk
    // `assertRootOwnedPathChain` performs for the payload binary.
    let directory = dirname(shimPath);
    for (;;) {
      let dirStats: Stats;
      try {
        dirStats = statSync(directory);
      } catch {
        throw new RunnerError(
          "exec_failed",
          `the fd-exec shim path ${directory} cannot be stat'd.`,
          { reason: "shim_unsafe", shimPath },
        );
      }
      if (!dirStats.isDirectory() || dirStats.uid !== 0 || (dirStats.mode & 0o022) !== 0) {
        throw new RunnerError(
          "exec_failed",
          `the fd-exec shim at ${shimPath} stands on a path that is not root-owned and ` +
            `non-writable (${directory}); install it under a root-owned directory such as ` +
            "/usr/local/sbin.",
          { reason: "shim_unsafe", shimPath },
        );
      }
      if (directory === "/") break;
      const parent = dirname(directory);
      if (parent === directory) {
        // Defensive only: for an absolute path (guaranteed by the upfront
        // isAbsolutePath refusal) dirname() always converges to "/", but a
        // non-converging walk must fail closed, never spin.
        throw new RunnerError(
          "exec_failed",
          `the fd-exec shim path chain does not converge above ${directory}.`,
          { reason: "shim_unsafe", shimPath },
        );
      }
      directory = parent;
    }
  }
}

/**
 * The shim argv for one exec: the shim binary, then the payload argv verbatim
 * (argv[0] = the exec path, exactly what a direct path spawn delivered). The
 * pinned descriptor is passed out-of-band as stdio fd 3, not in argv.
 */
export function shimArgv(shimPath: string, execPath: string, argv: readonly string[]): string[] {
  return [shimPath, execPath, ...argv];
}
