import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  assertTrustedSource,
  checkPathChain,
  checkRuntimeDir,
  RUNTIME_DIR_MODE,
} from "./self-install";

/**
 * The installer's path rules (`docs/design/self-update.md`): a source under a
 * world-writable directory is refused (a root process executing from there can
 * be swapped underneath itself), and the agent's runtime directory must be
 * agent-owned with no group/world access — that is the file the agent execs for
 * months, and root never writes it.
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

describe("assertTrustedSource", () => {
  test("refuses a source under a world-writable directory", () => {
    const root = tempRoot();
    const source = join(root, "Downloads", "muzzle-mcp");
    mkdirSync(join(root, "Downloads"));
    writeFileSync(source, "#!/bin/sh\necho v2\n");
    chmodSync(source, 0o755);

    // `/tmp` is 1777: an agent could swap the file between the check and the
    // exec, so the installer refuses instead of warning.
    expect(() => assertTrustedSource({ binaryPath: source, check: checkOptions() })).toThrow(
      /not a trustworthy source/,
    );
  });

  test("accepts a source whose whole chain is root/admin-owned", () => {
    const root = tempRoot();
    const source = join(root, "Downloads", "muzzle-mcp");
    mkdirSync(join(root, "Downloads"));
    writeFileSync(source, "#!/bin/sh\necho v2\n");
    chmodSync(source, 0o755);

    expect(
      assertTrustedSource({ binaryPath: source, check: checkOptions(), stat: rootOwnedStat() }),
    ).toBe(source);
  });

  test("never writes anything: the install path is not the caller's business", () => {
    const root = tempRoot();
    const source = join(root, "Downloads", "muzzle-mcp");
    mkdirSync(join(root, "Downloads"));
    writeFileSync(source, "#!/bin/sh\necho v2\n");
    chmodSync(source, 0o755);
    const runtime = join(root, "home", "hermes", ".local", "share", "muzzle", "ex_a", "muzzle-mcp");

    assertTrustedSource({ binaryPath: source, check: checkOptions(), stat: rootOwnedStat() });
    expect(existsSync(runtime)).toBe(false);
  });
});

describe("checkRuntimeDir", () => {
  const dir = "/home/hermes/.local/share/muzzle/ex_a";

  test("a missing directory is not a problem: the updater creates it", () => {
    const problems = checkRuntimeDir(dir, 1001, () => {
      throw Object.assign(new Error("ENOENT"), { code: "ENOENT" });
    });
    expect(problems).toEqual([]);
  });

  test("accepts an agent-owned 0700 directory", () => {
    const problems = checkRuntimeDir(dir, 1001, () => ({
      isDirectory: () => true,
      isFile: () => false,
      uid: 1001,
      mode: 0o40700,
    }));
    expect(problems).toEqual([]);
  });

  test("reports another owner, group/world access and a non-directory", () => {
    const problems = checkRuntimeDir(dir, 1001, () => ({
      isDirectory: () => false,
      isFile: () => true,
      uid: 0,
      mode: 0o100777,
    }));
    expect(problems.map((problem) => problem.reason)).toEqual([
      "is not a directory",
      "is owned by uid 0, not the agent uid 1001",
      "is group/world accessible (mode 0777)",
    ]);
  });

  test("the healthy mode is the one the updater creates", () => {
    expect(RUNTIME_DIR_MODE).toBe(0o700);
  });
});
