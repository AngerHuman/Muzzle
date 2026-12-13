/**
 * Self-install: move this binary to `/opt/muzzle/agents/<exclaveId>/muzzle-mcp`
 * (`0755 root:root`) and re-exec from there.
 *
 * Why the copy exists at all: `sudo ./muzzle-mcp --sudo-gate` is run from the
 * admin's download location, and the agent's MCP config must point at a binary
 * that an unprivileged user cannot swap. This module produces that binary once,
 * atomically.
 *
 * Both ends are strict:
 *
 * - the **source** must not be writable by anyone but root or the invoking
 *   admin. A world-writable directory such as `/tmp` is refused: an agent could
 *   swap the file between the check and the root copy. Copy the binary to your
 *   home (or another admin-owned directory) and run it from there.
 * - the **target** must be sound. Its file and every parent up to `/` must be
 *   root/admin-owned and free of the group/world write bits; anything else is a
 *   hard failure, because that is the file the agent will exec for months.
 */

import {
  chmodSync,
  chownSync,
  closeSync,
  copyFileSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
} from "node:fs";
import { dirname } from "node:path";
import { parseGroup, parsePasswd } from "./user";

/** One path component that is not fit to execute a root tool from. */
export interface PathProblem {
  path: string;
  reason: string;
}

export interface CheckPathOptions {
  /** `/etc/passwd`, for the "admin-owned" half of the rule. */
  passwdPath: string;
  /** `/etc/group`, same. */
  groupPath: string;
  /** Read seam; defaults to `readFileSync`. */
  read?: (path: string) => string;
}

/**
 * True when `uid` is allowed to own a component of a root tool's path: root
 * itself, or an account whose primary/supplementary groups include `admin`
 * (Debian/Ubuntu's administrator group, where `sudo` membership lives too).
 * The second half exists because a distro can legitimately put `/opt` under an
 * admin-group owner; root stays the common case.
 */
function isTrustedOwner(uid: number, options: CheckPathOptions): boolean {
  if (uid === 0) return true;
  const read = options.read ?? ((path: string) => readFileSync(path, "utf8"));
  const readOptional = (path: string): string => {
    try {
      return read(path);
    } catch {
      return "";
    }
  };
  const users = parsePasswd(readOptional(options.passwdPath)).filter((entry) => entry.uid === uid);
  if (users.length === 0) return false;
  const admins = parseGroup(readOptional(options.groupPath)).filter((group) =>
    ["admin", "sudo", "wheel"].includes(group.name),
  );
  for (const user of users) {
    for (const group of admins) {
      if (group.gid === user.gid || group.members.includes(user.name)) return true;
    }
  }
  return false;
}

/**
 * Reports every problem on the existing ancestors of `dir` up to `/`. Missing
 * components are skipped (the installer creates them as root), but a
 * pre-existing world-writable or foreign-owned directory is a hard problem:
 * it is the directory the root copy would land in.
 */
export function checkParentChain(
  dir: string,
  options: CheckPathOptions,
  stat: (path: string) => {
    isDirectory(): boolean;
    isFile(): boolean;
    uid: number;
    mode: number;
  } = statSync,
): PathProblem[] {
  const problems: PathProblem[] = [];
  let current = dir;
  for (;;) {
    let stats: ReturnType<typeof stat>;
    try {
      stats = stat(current);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        problems.push({
          path: current,
          reason: `cannot be stat'd (${error instanceof Error ? error.message : String(error)})`,
        });
        return problems;
      }
      const parent = dirname(current);
      if (parent === current) break;
      current = parent;
      continue;
    }
    if (!stats.isDirectory()) {
      problems.push({ path: current, reason: "is not a directory" });
    }
    if (!isTrustedOwner(stats.uid, options)) {
      problems.push({ path: current, reason: `is owned by uid ${stats.uid}` });
    }
    if ((stats.mode & 0o022) !== 0) {
      problems.push({
        path: current,
        reason: `is group/world writable (mode 0${(stats.mode & 0o777).toString(8)})`,
      });
    }
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return problems;
}

/**
 * Reports every problem on the way from `path` up to `/`: a non-directory
 * parent, an untrusted owner, or a group/world write bit on a directory, and
 * for the file itself "not a regular file".
 */
export function checkPathChain(
  path: string,
  options: CheckPathOptions,
  stat: (path: string) => {
    isDirectory(): boolean;
    isFile(): boolean;
    uid: number;
    mode: number;
  } = statSync,
): PathProblem[] {
  const problems: PathProblem[] = [];
  const resolved = existsSync(path) ? realpathSync(path) : path;
  try {
    const file = stat(resolved);
    if (!file.isFile()) problems.push({ path: resolved, reason: "is not a regular file" });
    if (!isTrustedOwner(file.uid, options)) {
      problems.push({ path: resolved, reason: `is owned by uid ${file.uid}` });
    }
    if ((file.mode & 0o022) !== 0) {
      problems.push({
        path: resolved,
        reason: `is group/world writable (mode 0${(file.mode & 0o777).toString(8)})`,
      });
    }
  } catch (error) {
    problems.push({
      path: resolved,
      reason: `cannot be stat'd (${error instanceof Error ? error.message : String(error)})`,
    });
    return problems;
  }

  let directory = dirname(resolved);
  for (;;) {
    try {
      const stats = stat(directory);
      if (!stats.isDirectory()) {
        problems.push({ path: directory, reason: "is not a directory" });
      }
      if (!isTrustedOwner(stats.uid, options)) {
        problems.push({ path: directory, reason: `is owned by uid ${stats.uid}` });
      }
      if ((stats.mode & 0o022) !== 0) {
        problems.push({
          path: directory,
          reason: `is group/world writable (mode 0${(stats.mode & 0o777).toString(8)})`,
        });
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        problems.push({
          path: directory,
          reason: `cannot be stat'd (${error instanceof Error ? error.message : String(error)})`,
        });
      }
    }
    if (directory === "/") return problems;
    directory = dirname(directory);
  }
}

export interface SelfInstallOptions {
  /** Where this process is running from (`process.execPath`). */
  binaryPath: string;
  /** `/opt/muzzle/agents/<exclaveId>/muzzle-mcp`. */
  targetPath: string;
  /** Path/ownership inputs for the checks. */
  check: CheckPathOptions;
  /** Seam: `statSync`. */
  stat?: (path: string) => { isDirectory(): boolean; isFile(): boolean; uid: number; mode: number };
  /** Seam: `copyFileSync`. */
  copy?: (from: string, to: string) => void;
}

export interface SelfInstallResult {
  /** The path to exec from — `binaryPath` when no copy was needed. */
  execPath: string;
  /** True when the caller must re-exec `execPath` with the same arguments. */
  reExec: boolean;
  /** Always empty; kept so callers can log a uniform result shape. */
  warnings: string[];
}

/**
 * Ensures `targetPath` holds this binary and reports whether a re-exec is due.
 * Refuses when the target is already the running binary but its path chain is
 * not root/admin-owned and clean.
 */
export function selfInstall(options: SelfInstallOptions): SelfInstallResult {
  const stat = options.stat ?? statSync;
  const copy = options.copy ?? ((from: string, to: string) => copyFileSync(from, to));
  const problems = checkPathChain(options.targetPath, options.check, stat);
  const sameBinary =
    existsSync(options.targetPath) &&
    safeRealpath(options.targetPath) === safeRealpath(options.binaryPath);

  if (sameBinary) {
    // Running from the install location: this is the file the agent will use,
    // so an unclean chain is a hard failure rather than a warning.
    if (problems.length > 0) {
      throw new Error(
        `${options.targetPath} is not a trustworthy install location: ` +
          problems.map((problem) => `${problem.path} ${problem.reason}`).join("; ") +
          ". Fix the ownership/mode (0755 root:root, root-owned parents) and re-run.",
      );
    }
    return { execPath: options.binaryPath, reExec: false, warnings: [] };
  }

  const sourceProblems = checkPathChain(options.binaryPath, options.check, stat).map(
    (problem) => `${problem.path} ${problem.reason}`,
  );
  if (sourceProblems.length > 0) {
    throw new Error(
      `${options.binaryPath} is not a trustworthy source: ${sourceProblems.join("; ")}. ` +
        "Copy it to a directory the agent user cannot write (for example your home) and re-run.",
    );
  }

  const targetParents = checkParentChain(dirname(options.targetPath), options.check, stat);
  if (targetParents.length > 0) {
    throw new Error(
      `${dirname(options.targetPath)} is not a trustworthy install location: ` +
        targetParents.map((problem) => `${problem.path} ${problem.reason}`).join("; ") +
        ". Fix the ownership/mode (0755 root:root, root-owned parents) and re-run.",
    );
  }

  mkdirSync(dirname(options.targetPath), { recursive: true, mode: 0o755 });
  // Copy next to the target and rename: a reader either sees the old binary or
  // the complete new one, never a half-written file.
  const temp = `${options.targetPath}.tmp-${process.pid}`;
  copy(options.binaryPath, temp);
  chmodSync(temp, 0o755);
  try {
    chownSync(temp, 0, 0);
  } catch {
    // Non-root tests: the copy still lands, ownership stays as-is.
  }
  try {
    const fd = openSync(temp, "r");
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  } catch {
    // Durability of the binary is nice-to-have; the rename is the contract.
  }
  renameSync(temp, options.targetPath);
  try {
    chmodSync(dirname(options.targetPath), 0o755);
    chownSync(dirname(options.targetPath), 0, 0);
  } catch {
    // Same non-root caveat.
  }
  return { execPath: options.targetPath, reExec: true, warnings: [] };
}

/** `realpathSync` that falls back to the input when the path does not exist. */
function safeRealpath(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return path;
  }
}

/** Exposed for the summary line: the mode a healthy install path must have. */
export const INSTALLED_BINARY_MODE = 0o755;
