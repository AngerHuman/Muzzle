import { afterEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkPathChain, INSTALLED_BINARY_MODE, selfInstall } from "./self-install";

/**
 * The self-install copy: a source under a world-writable directory is refused
 * (an agent could swap it before the root copy), a trusted source produces a
 * clean `0755` target, and a target that is already the running binary must be
 * refused unless its whole path chain is root/admin-owned and free of the
 * group/world write bits.
 *
 * The ownership checks are driven through the `stat` seam for the "clean host"
 * cases: a non-root test cannot create a root-owned directory.
 */

const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempRoot(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-self-install-"));
  dirs.push(dir);
  return dir;
}

const PASSWD = ["root:x:0:0:root:/root:/bin/bash", "hermes:x:1001:1001::/home/hermes:/bin/sh"].join(
  "\n",
);
const GROUP = ["root:x:0:", "admin:x:106:", "hermes:x:1001:"].join("\n");

function checkOptions() {
  return { passwdPath: "/nonexistent/passwd", groupPath: "/nonexistent/group" };
}

/** A `stat` that reports a root-owned `0755` chain — a healthy install host. */
function rootOwnedStat(kind: "file" | "directory" = "directory") {
  return (path: string) =>
    path.endsWith("muzzle-mcp")
      ? {
          isDirectory: () => false,
          isFile: () => true,
          uid: 0,
          mode: 0o755,
        }
      : {
          isDirectory: () => true,
          isFile: () => false,
          uid: 0,
          mode: kind === "directory" ? 0o755 : 0o777,
        };
}

describe("checkPathChain", () => {
  test("reports a user-owned, group/world-writable component", () => {
    const root = tempRoot();
    const binary = join(root, "muzzle-mcp");
    writeFileSync(binary, "#!/bin/sh\n");
    chmodSync(binary, 0o755);

    const problems = checkPathChain(binary, checkOptions());
    // `mkdtemp` gives 0700 owned by the test uid, and /tmp is 1777.
    expect(problems.some((problem) => problem.reason.includes("group/world writable"))).toBe(true);
    expect(problems.some((problem) => problem.path === binary)).toBe(true);
  });

  test("reports a non-regular target", () => {
    const root = tempRoot();
    const target = join(root, "agent-dir");
    mkdirSync(target);
    const problems = checkPathChain(target, checkOptions());
    expect(problems.some((problem) => problem.reason === "is not a regular file")).toBe(true);
  });

  test("accepts a chain the stat seam reports as root-owned 0755", () => {
    const problems = checkPathChain(
      "/opt/muzzle/agents/ex_a/muzzle-mcp",
      checkOptions(),
      rootOwnedStat(),
    );
    expect(problems).toEqual([]);
  });

  test("the admin group counts as a trusted owner", () => {
    const root = tempRoot();
    const passwd = join(root, "passwd");
    const group = join(root, "group");
    writeFileSync(passwd, PASSWD);
    writeFileSync(group, GROUP);
    // Owner uid 1001 is `hermes`, whose primary group is not admin: untrusted.
    const untrusted = checkPathChain(
      "/opt/muzzle/x/muzzle-mcp",
      {
        passwdPath: passwd,
        groupPath: group,
      },
      () => ({ isDirectory: () => true, isFile: () => true, uid: 1001, mode: 0o755 }),
    );
    expect(untrusted.some((problem) => problem.reason === "is owned by uid 1001")).toBe(true);

    // Now hermes is an admin member: the same owner becomes trusted.
    writeFileSync(group, `${GROUP}\nadmin:x:106:hermes`);
    const trusted = checkPathChain(
      "/opt/muzzle/x/muzzle-mcp",
      {
        passwdPath: passwd,
        groupPath: group,
      },
      () => ({ isDirectory: () => true, isFile: () => true, uid: 1001, mode: 0o755 }),
    );
    expect(trusted).toEqual([]);
  });
});

describe("selfInstall", () => {
  test("refuses a source under a world-writable directory", () => {
    const root = tempRoot();
    const source = join(root, "Downloads", "muzzle-mcp");
    mkdirSync(join(root, "Downloads"));
    writeFileSync(source, "#!/bin/sh\necho v2\n");
    chmodSync(source, 0o755);
    const target = join(root, "opt", "muzzle", "agents", "ex_a", "muzzle-mcp");

    // `/tmp` is 1777: an agent could swap the file between the check and the
    // copy, so the installer refuses instead of warning.
    expect(() =>
      selfInstall({ binaryPath: source, targetPath: target, check: checkOptions() }),
    ).toThrow(/not a trustworthy source/);
  });

  test("copies a trusted source into the install path and asks for a re-exec", () => {
    const root = tempRoot();
    const source = join(root, "Downloads", "muzzle-mcp");
    mkdirSync(join(root, "Downloads"));
    writeFileSync(source, "#!/bin/sh\necho v2\n");
    chmodSync(source, 0o755);
    const target = join(root, "opt", "muzzle", "agents", "ex_a", "muzzle-mcp");

    const result = selfInstall({
      binaryPath: source,
      targetPath: target,
      check: checkOptions(),
      stat: rootOwnedStat(),
    });

    expect(result.reExec).toBe(true);
    expect(result.execPath).toBe(target);
    expect(existsSync(target)).toBe(true);
    expect(readFileSync(target, "utf8")).toBe("#!/bin/sh\necho v2\n");
    expect(statSync(target).mode & 0o777).toBe(INSTALLED_BINARY_MODE);
    expect(result.warnings).toEqual([]);
  });

  test("a second run from the install path does not copy again", () => {
    const root = tempRoot();
    const source = join(root, "Downloads", "muzzle-mcp");
    mkdirSync(join(root, "Downloads"));
    writeFileSync(source, "binary");
    chmodSync(source, 0o755);
    const target = join(root, "opt", "muzzle", "agents", "ex_a", "muzzle-mcp");
    selfInstall({
      binaryPath: source,
      targetPath: target,
      check: checkOptions(),
      stat: rootOwnedStat(),
    });

    // The temp tree is owned by the test uid, so the "already installed" path
    // is exercised with a stat seam that reports the real host's root ownership.
    const again = selfInstall({
      binaryPath: target,
      targetPath: target,
      check: checkOptions(),
      stat: rootOwnedStat(),
    });
    expect(again.reExec).toBe(false);
    expect(again.execPath).toBe(target);
    expect(again.warnings).toEqual([]);
  });

  test("refuses a world-writable target parent before copying", () => {
    const root = tempRoot();
    const source = join(root, "Downloads", "muzzle-mcp");
    mkdirSync(join(root, "Downloads"));
    writeFileSync(source, "binary");
    chmodSync(source, 0o755);
    const parent = join(root, "opt", "muzzle", "agents", "ex_a");
    mkdirSync(parent, { recursive: true });
    chmodSync(parent, 0o777);
    const target = join(parent, "muzzle-mcp");
    const stat = (path: string) =>
      path === parent
        ? { isDirectory: () => true, isFile: () => false, uid: 0, mode: 0o777 }
        : rootOwnedStat()(path);

    expect(() =>
      selfInstall({ binaryPath: source, targetPath: target, check: checkOptions(), stat }),
    ).toThrow(/not a trustworthy install location/);
  });

  test("refuses to run from an install path that is not root/admin-owned", () => {
    const root = tempRoot();
    const target = join(root, "opt", "muzzle", "agents", "ex_a", "muzzle-mcp");
    mkdirSync(join(root, "opt", "muzzle", "agents", "ex_a"), { recursive: true });
    writeFileSync(target, "binary");
    chmodSync(target, 0o755);

    // Real stat: the temp tree is owned by the test uid and `/tmp` is 1777.
    expect(() =>
      selfInstall({ binaryPath: target, targetPath: target, check: checkOptions() }),
    ).toThrow(/not a trustworthy install location/);
  });

  test("a clean install path needs no copy and no re-exec", () => {
    const root = tempRoot();
    const target = join(root, "opt", "muzzle", "agents", "ex_a", "muzzle-mcp");
    mkdirSync(join(root, "opt", "muzzle", "agents", "ex_a"), { recursive: true });
    writeFileSync(target, "binary");
    chmodSync(target, 0o755);

    const result = selfInstall({
      binaryPath: target,
      targetPath: target,
      check: checkOptions(),
      stat: rootOwnedStat(),
    });
    expect(result).toEqual({ execPath: target, reExec: false, warnings: [] });
  });
});
