/**
 * Path rules for `sudo ./muzzle-mcp --sudo-gate`.
 *
 * The installer used to copy itself into `/opt/muzzle/agents/<id>/muzzle-mcp`
 * and re-exec from there. That is gone (`docs/design/self-update.md`): the
 * running MCP binary is *user-owned* so the agent can replace it on update, and
 * a root-owned copy would be a second, stale binary the updater can never
 * touch. What remains here is the rule that made the copy worth having:
 *
 * - the **source** the operator ran must not be writable by anyone but root or
 *   the invoking admin. A world-writable directory such as `/tmp` is refused,
 *   because a root process executing from it can be swapped underneath itself.
 *   Copy the binary to your home (or another admin-owned directory) first.
 * - the **runtime directory**, when it already exists, must be owned by the
 *   agent uid with no group/world bits. It is the file the agent execs for
 *   months; a `0777 ~/.local/share/muzzle/<id>` would be a hole, so it is
 *   reported and refused rather than silently accepted.
 */

import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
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

export interface VerifySourceOptions {
  /** Where this process is running from (`process.execPath`). */
  binaryPath: string;
  /** Path/ownership inputs for the checks. */
  check: CheckPathOptions;
  /** Seam: `statSync`. */
  stat?: (path: string) => { isDirectory(): boolean; isFile(): boolean; uid: number; mode: number };
}

/**
 * Refuses to install from a path an unprivileged user could have written.
 *
 * Returns the binary path unchanged (the caller only needs the check to have
 * passed); throws with every problem found, because this is the one failure an
 * operator must fix before anything else runs.
 */
export function assertTrustedSource(options: VerifySourceOptions): string {
  const stat = options.stat ?? statSync;
  const problems = checkPathChain(options.binaryPath, options.check, stat).map(
    (problem) => `${problem.path} ${problem.reason}`,
  );
  if (problems.length > 0) {
    throw new Error(
      `${options.binaryPath} is not a trustworthy source: ${problems.join("; ")}. ` +
        "Copy it to a directory the agent user cannot write (for example your home) and re-run.",
    );
  }
  return options.binaryPath;
}

/** The mode a healthy runtime directory carries: agent-only. */
export const RUNTIME_DIR_MODE = 0o700;

/**
 * Checks the runtime directory of one exclave, without creating or changing it.
 *
 * The installer never writes this path — the agent owns it — so the check is
 * advisory in shape but strict in result: a directory that exists with another
 * owner or with group/world access is a problem the operator has to fix (the
 * message names the exact `chown`/`chmod`). A missing directory is not a
 * problem: the updater creates it `0700` on its first activation.
 */
export function checkRuntimeDir(
  dir: string,
  agentUid: number,
  stat: (path: string) => {
    isDirectory(): boolean;
    isFile(): boolean;
    uid: number;
    mode: number;
  } = statSync,
): PathProblem[] {
  let stats: ReturnType<typeof stat>;
  try {
    stats = stat(dir);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
    return [
      {
        path: dir,
        reason: `cannot be stat'd (${error instanceof Error ? error.message : String(error)})`,
      },
    ];
  }
  const problems: PathProblem[] = [];
  if (!stats.isDirectory()) problems.push({ path: dir, reason: "is not a directory" });
  if (stats.uid !== agentUid) {
    problems.push({
      path: dir,
      reason: `is owned by uid ${stats.uid}, not the agent uid ${agentUid}`,
    });
  }
  if ((stats.mode & 0o077) !== 0) {
    problems.push({
      path: dir,
      reason: `is group/world accessible (mode 0${(stats.mode & 0o777).toString(8)})`,
    });
  }
  return problems;
}
