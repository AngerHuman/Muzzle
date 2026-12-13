import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  findSudoersGrant,
  groupNamesOf,
  inspectAllowedUids,
  parseGroup,
  parsePasswd,
} from "./host-inspect";

/**
 * The read-only mirror of the installer's account rules. These tests pin the
 * two halves that matter for `status`: a uid is resolved to its account, and
 * anything that already makes that account root-equivalent produces a warning
 * (never a silent pass).
 */

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function hostFiles(files: {
  passwd?: string;
  group?: string;
  sudoers?: string;
  dropins?: Record<string, string>;
}): {
  passwd: string;
  group: string;
  sudoers: string;
  sudoersDir: string;
} {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-inspect-"));
  dirs.push(dir);
  const paths = {
    passwd: join(dir, "passwd"),
    group: join(dir, "group"),
    sudoers: join(dir, "sudoers"),
    sudoersDir: join(dir, "sudoers.d"),
  };
  writeFileSync(
    paths.passwd,
    files.passwd ??
      ["root:x:0:0:root:/root:/bin/bash", "hermes:x:1001:1001::/home/hermes:/bin/bash", ""].join(
        "\n",
      ),
  );
  writeFileSync(
    paths.group,
    files.group ?? ["root:x:0:", "hermes:x:1001:", "sudo:x:27:", ""].join("\n"),
  );
  writeFileSync(paths.sudoers, files.sudoers ?? "");
  mkdirSync(paths.sudoersDir, { recursive: true });
  for (const [name, body] of Object.entries(files.dropins ?? {})) {
    writeFileSync(join(paths.sudoersDir, name), body);
  }
  return paths;
}

describe("parsePasswd / parseGroup", () => {
  test("reads the fields the report needs and skips junk", () => {
    const passwd = parsePasswd(
      ["# comment", "hermes:x:1001:1001::/home/hermes:/bin/bash", "junk"].join("\n"),
    );
    expect(passwd).toEqual([{ name: "hermes", uid: 1001, gid: 1001, groups: [] }]);

    const groups = parseGroup(["hermes:x:1001:hermes,ada", "sudo:x:27:", ""].join("\n"));
    expect(groups).toEqual([
      { name: "hermes", gid: 1001, members: ["hermes", "ada"] },
      { name: "sudo", gid: 27, members: [] },
    ]);
  });

  test("groupNamesOf unions the primary gid with every membership line", () => {
    const [hermes] = parsePasswd("hermes:x:1001:1001::/home:/bin/bash");
    const groups = parseGroup(
      ["hermes:x:1001:", "muzzle-sudo:x:995:hermes", "docker:x:998:hermes"].join("\n"),
    );
    expect(hermes).toBeDefined();
    if (hermes === undefined) return;
    expect(groupNamesOf(hermes, groups)).toEqual(["hermes", "muzzle-sudo", "docker"]);
  });
});

describe("inspectAllowedUids", () => {
  test("a clean account resolves and produces no warning", () => {
    const paths = hostFiles({
      group: ["root:x:0:", "hermes:x:1001:", "muzzle-sudo:x:995:hermes", ""].join("\n"),
    });
    const [inspected] = inspectAllowedUids([1001], paths);
    expect(inspected?.account?.name).toBe("hermes");
    expect(inspected?.warnings).toEqual([]);
  });

  test("a privileged group is a loud warning", () => {
    const paths = hostFiles({
      group: ["root:x:0:", "hermes:x:1001:", "sudo:x:27:hermes", ""].join("\n"),
    });
    const [inspected] = inspectAllowedUids([1001], paths);
    expect(inspected?.warnings.length).toBe(1);
    expect(inspected?.warnings[0]).toContain('privileged group "sudo"');
    expect(inspected?.warnings[0]).toContain("gpasswd -d hermes sudo");
  });

  test("a primary gid in a privileged group counts too", () => {
    const paths = hostFiles({
      passwd: "hermes:x:1001:27::/home/hermes:/bin/bash\n",
      group: "wheel:x:27:\n",
    });
    const [inspected] = inspectAllowedUids([1001], paths);
    expect(inspected?.warnings[0]).toContain('privileged group "wheel"');
  });

  test("a sudoers rule in the main file, a drop-in or through a group is reported", () => {
    const direct = hostFiles({ sudoers: "hermes ALL=(ALL) NOPASSWD: ALL\n" });
    expect(inspectAllowedUids([1001], direct)[0]?.warnings[0]).toContain("has a sudoers rule");

    const viaGroup = hostFiles({
      group: ["hermes:x:1001:", "sudo:x:27:hermes", ""].join("\n"),
      sudoers: "%sudo\tALL=(ALL:ALL) ALL\n",
    });
    const warned = inspectAllowedUids([1001], viaGroup)[0];
    expect(warned?.warnings.some((warning) => warning.includes("has a sudoers rule"))).toBe(true);

    const dropin = hostFiles({ dropins: { "90-hermes": "hermes ALL=(ALL) NOPASSWD: ALL\n" } });
    const fromDropin = inspectAllowedUids([1001], dropin)[0];
    expect(fromDropin?.warnings.some((warning) => warning.includes("90-hermes"))).toBe(true);

    const alias = hostFiles({
      sudoers: ["User_Alias OPS = hermes", "OPS ALL=(ALL) ALL", ""].join("\n"),
    });
    expect(inspectAllowedUids([1001], alias)[0]?.warnings[0]).toContain("has a sudoers rule");
  });

  test("comments, Defaults and other users' rules are not grants", () => {
    const paths = hostFiles({
      sudoers: ["# hermes ALL=(ALL) ALL", "Defaults env_reset", "ada ALL=(ALL) ALL", ""].join("\n"),
    });
    const inspected = inspectAllowedUids([1001], paths)[0];
    expect(inspected?.warnings).toEqual([]);
  });

  test("a uid with no account is a warning, not a crash", () => {
    const paths = hostFiles({});
    const [inspected] = inspectAllowedUids([4242], paths);
    expect(inspected?.account).toBeNull();
    expect(inspected?.warnings[0]).toContain("uid 4242 has no account");
  });

  test("missing files degrade to no verdict instead of throwing", () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-inspect-empty-"));
    dirs.push(dir);
    const inspected = inspectAllowedUids(
      [1001],
      {
        passwd: join(dir, "absent-passwd"),
        group: join(dir, "absent-group"),
        sudoers: join(dir, "absent-sudoers"),
        sudoersDir: join(dir, "absent-sudoers.d"),
      },
      {
        read: () => {
          throw new Error("ENOENT");
        },
        listDir: () => {
          throw new Error("ENOENT");
        },
      },
    );
    expect(inspected[0]?.warnings[0]).toContain("has no account");
  });
});

describe("findSudoersGrant", () => {
  test("matches the bare name, a %group and ALL", () => {
    const account = { name: "hermes", uid: 1001, gid: 1001, groups: ["hermes", "muzzle-sudo"] };
    expect(findSudoersGrant("hermes ALL=(ALL) ALL", account, new Set(), "s")).toContain(
      "hermes ALL",
    );
    expect(findSudoersGrant("ALL ALL=(ALL) ALL", account, new Set(), "s")).toContain("ALL");
    expect(findSudoersGrant("%%weird ALL=(ALL) ALL", account, new Set(), "s")).toBeNull();
    expect(findSudoersGrant("%:muzzle-sudo ALL=(ALL) ALL", account, new Set(), "s")).toContain(
      "%:muzzle-sudo",
    );
  });
});
