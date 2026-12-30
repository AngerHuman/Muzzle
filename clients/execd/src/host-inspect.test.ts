import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  findSudoersGrant,
  PRIVILEGED_GROUPS as PROTOCOL_PRIVILEGED_GROUPS,
  RUNUSER_CANDIDATES as PROTOCOL_RUNUSER_CANDIDATES,
  SUDO_CANDIDATES as PROTOCOL_SUDO_CANDIDATES,
} from "@muzzle/protocol/os-accounts";
import {
  groupNamesOf,
  inspectAllowedUids,
  PRIVILEGED_GROUPS,
  parseGroup,
  parsePasswd,
} from "./host-inspect";
import { RUNUSER_CANDIDATES, SUDO_CANDIDATES } from "./paths";

/**
 * The read-only mirror of the installer's account rules. These tests pin the
 * two halves that matter for `status`: a uid is resolved to its account, and
 * anything that already makes that account root-equivalent produces a warning
 * (never a silent pass). The sudoers grant detection is the SHARED
 * @muzzle/protocol/os-accounts parser, so the bypass forms the executor's old
 * local parser missed (continuations, quoted subjects, comma lists, negation,
 * numeric specs, cross-file aliases) are pinned here as detected.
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
      ["root:x:0:0:root:/root:/bin/bash", "agent:x:1001:1001::/home/agent:/bin/bash", ""].join(
        "\n",
      ),
  );
  writeFileSync(
    paths.group,
    files.group ?? ["root:x:0:", "agent:x:1001:", "sudo:x:27:", ""].join("\n"),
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
      ["# comment", "agent:x:1001:1001::/home/agent:/bin/bash", "junk"].join("\n"),
    );
    expect(passwd).toEqual([{ name: "agent", uid: 1001, gid: 1001, groups: [] }]);

    const groups = parseGroup(["agent:x:1001:agent,ada", "sudo:x:27:", ""].join("\n"));
    expect(groups).toEqual([
      { name: "agent", gid: 1001, members: ["agent", "ada"] },
      { name: "sudo", gid: 27, members: [] },
    ]);
  });

  test("groupNamesOf unions the primary gid with every membership line", () => {
    const [agent] = parsePasswd("agent:x:1001:1001::/home:/bin/bash");
    const groups = parseGroup(
      ["agent:x:1001:", "muzzle-sudo:x:995:agent", "docker:x:998:agent"].join("\n"),
    );
    expect(agent).toBeDefined();
    if (agent === undefined) return;
    expect(groupNamesOf(agent, groups)).toEqual(["agent", "muzzle-sudo", "docker"]);
  });
});

describe("inspectAllowedUids", () => {
  test("a clean account resolves and produces no warning", () => {
    const paths = hostFiles({
      group: ["root:x:0:", "agent:x:1001:", "muzzle-sudo:x:995:agent", ""].join("\n"),
    });
    const [inspected] = inspectAllowedUids([1001], paths);
    expect(inspected?.account?.name).toBe("agent");
    expect(inspected?.warnings).toEqual([]);
  });

  test("a privileged group is a loud warning", () => {
    const paths = hostFiles({
      group: ["root:x:0:", "agent:x:1001:", "sudo:x:27:agent", ""].join("\n"),
    });
    const [inspected] = inspectAllowedUids([1001], paths);
    expect(inspected?.warnings.length).toBe(1);
    expect(inspected?.warnings[0]).toContain('privileged group "sudo"');
    expect(inspected?.warnings[0]).toContain("gpasswd -d agent sudo");
  });

  test("a primary gid in a privileged group counts too", () => {
    const paths = hostFiles({
      passwd: "agent:x:1001:27::/home/agent:/bin/bash\n",
      group: "wheel:x:27:\n",
    });
    const [inspected] = inspectAllowedUids([1001], paths);
    expect(inspected?.warnings[0]).toContain('privileged group "wheel"');
  });

  test("a sudoers rule in the main file, a drop-in or through a group is reported", () => {
    const direct = hostFiles({ sudoers: "agent ALL=(ALL) NOPASSWD: ALL\n" });
    expect(inspectAllowedUids([1001], direct)[0]?.warnings[0]).toContain("has a sudoers rule");

    const viaGroup = hostFiles({
      group: ["agent:x:1001:", "sudo:x:27:agent", ""].join("\n"),
      sudoers: "%sudo\tALL=(ALL:ALL) ALL\n",
    });
    const warned = inspectAllowedUids([1001], viaGroup)[0];
    expect(warned?.warnings.some((warning) => warning.includes("has a sudoers rule"))).toBe(true);

    const dropin = hostFiles({ dropins: { "90-agent": "agent ALL=(ALL) NOPASSWD: ALL\n" } });
    const fromDropin = inspectAllowedUids([1001], dropin)[0];
    expect(fromDropin?.warnings.some((warning) => warning.includes("90-agent"))).toBe(true);

    const alias = hostFiles({
      sudoers: ["User_Alias OPS = agent", "OPS ALL=(ALL) ALL", ""].join("\n"),
    });
    expect(inspectAllowedUids([1001], alias)[0]?.warnings[0]).toContain("has a sudoers rule");
  });

  test("comments, Defaults and other users' rules are not grants", () => {
    const paths = hostFiles({
      sudoers: ["# agent ALL=(ALL) ALL", "Defaults env_reset", "ada ALL=(ALL) ALL", ""].join("\n"),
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

describe("the sudoers forms the old local parser missed (now detected)", () => {
  /** The warnings of uid 1001 under one sudoers/drop-in fixture. */
  function warningsFor(files: {
    group?: string;
    sudoers?: string;
    dropins?: Record<string, string>;
  }): string[] {
    return inspectAllowedUids([1001], hostFiles(files))[0]?.warnings ?? [];
  }

  test("a rule hidden behind a backslash line continuation is still read", () => {
    // sudo drops the backslash+newline, so `agent\` + ` ALL=(ALL) ALL` is one
    // rule granting agent; the old parser read the physical lines separately
    // and saw the tokens `agent\` and `ALL=(ALL)`, neither of which matched.
    const warnings = warningsFor({ sudoers: "agent\\\n ALL=(ALL) ALL\n" });
    expect(warnings.some((warning) => warning.includes("has a sudoers rule"))).toBe(true);
  });

  test("a quoted subject names the account (the quotes are syntax)", () => {
    const warnings = warningsFor({ sudoers: '"agent" ALL=(ALL) ALL\n' });
    expect(warnings.some((warning) => warning.includes("has a sudoers rule"))).toBe(true);
  });

  test("every subject of a comma-separated user list counts, not just the first", () => {
    const warnings = warningsFor({ sudoers: "ada, agent ALL=(ALL) ALL\n" });
    expect(warnings.some((warning) => warning.includes("has a sudoers rule"))).toBe(true);
  });

  test("bang-negation keeps sudo's last-match-wins verdict", () => {
    // `!agent, ALL` grants agent (ALL is the last match) — the old parser saw
    // only the first token `!agent,` and reported nothing.
    const granted = warningsFor({ sudoers: "!agent, ALL ALL=(ALL) ALL\n" });
    expect(granted.some((warning) => warning.includes("has a sudoers rule"))).toBe(true);
    // `ALL, !agent` denies agent — no warning, and no false positive either.
    const denied = warningsFor({ sudoers: "ALL, !agent ALL=(ALL) ALL\n" });
    expect(denied.some((warning) => warning.includes("has a sudoers rule"))).toBe(false);
  });

  test("a #<uid> spec at the start of a line is a user spec, not a comment", () => {
    const warnings = warningsFor({ sudoers: "#1001 ALL=(ALL) ALL\n" });
    expect(warnings.some((warning) => warning.includes("has a sudoers rule"))).toBe(true);
    // Another uid's spec grants nothing.
    const other = warningsFor({ sudoers: "#1002 ALL=(ALL) ALL\n" });
    expect(other.some((warning) => warning.includes("has a sudoers rule"))).toBe(false);
  });

  test("a %#<gid> spec matches every gid the account holds", () => {
    const primary = warningsFor({ sudoers: "%#1001 ALL=(ALL) ALL\n" });
    expect(primary.some((warning) => warning.includes("has a sudoers rule"))).toBe(true);
    const supplementary = warningsFor({
      group: ["agent:x:1001:", "ops:x:995:agent", ""].join("\n"),
      sudoers: "%#995 ALL=(ALL) ALL\n",
    });
    expect(supplementary.some((warning) => warning.includes("has a sudoers rule"))).toBe(true);
    const foreign = warningsFor({ sudoers: "%#27 ALL=(ALL) ALL\n" });
    expect(foreign.some((warning) => warning.includes("has a sudoers rule"))).toBe(false);
  });

  test("an alias defined in another file (or below its use) still resolves", () => {
    // The rule sits in the main file, the definition in a drop-in: the old
    // parser scanned the main file before the alias existed and never looked
    // back.
    const acrossFiles = warningsFor({
      sudoers: "OPS ALL=(ALL) ALL\n",
      dropins: { "10-aliases": "User_Alias OPS = agent\n" },
    });
    expect(acrossFiles.some((warning) => warning.includes("has a sudoers rule"))).toBe(true);

    const belowUse = warningsFor({
      sudoers: ["OPS ALL=(ALL) ALL", "User_Alias OPS = agent", ""].join("\n"),
    });
    expect(belowUse.some((warning) => warning.includes("has a sudoers rule"))).toBe(true);
  });

  test("an inline comment cannot hide the rule it trails", () => {
    const warnings = warningsFor({ sudoers: "ada ALL=(ALL) ALL # agent ALL=(ALL) ALL\n" });
    // The commented-out tail grants nothing...
    expect(warnings.some((warning) => warning.includes("has a sudoers rule"))).toBe(false);
    // ...but a rule in front of its own comment is still seen.
    const trailed = warningsFor({ sudoers: "agent ALL=(ALL) ALL # note\n" });
    expect(trailed.some((warning) => warning.includes("has a sudoers rule"))).toBe(true);
  });
});

describe("findSudoersGrant (the shared @muzzle/protocol/os-accounts parser)", () => {
  const account = {
    name: "agent",
    uid: 1001,
    gid: 1001,
    groups: ["agent", "muzzle-sudo"],
    gids: [1001, 995],
  };
  const aliases = new Map<string, string[]>();

  test("matches the bare name, a %group and ALL", () => {
    expect(findSudoersGrant("agent ALL=(ALL) ALL", account, aliases, "s")).toContain("agent ALL");
    expect(findSudoersGrant("ALL ALL=(ALL) ALL", account, aliases, "s")).toContain("ALL");
    expect(findSudoersGrant("%%weird ALL=(ALL) ALL", account, aliases, "s")).toBeNull();
    expect(findSudoersGrant("%:muzzle-sudo ALL=(ALL) ALL", account, aliases, "s")).toContain(
      "%:muzzle-sudo",
    );
  });

  test("matches numeric #<uid> and %#<gid> specs against the account", () => {
    expect(findSudoersGrant("#1001 ALL=(ALL) ALL", account, aliases, "s")).toContain("#1001");
    expect(findSudoersGrant("#1002 ALL=(ALL) ALL", account, aliases, "s")).toBeNull();
    expect(findSudoersGrant("%#995 ALL=(ALL) ALL", account, aliases, "s")).toContain("%#995");
    expect(findSudoersGrant("%#27 ALL=(ALL) ALL", account, aliases, "s")).toBeNull();
  });
});

describe("host-policy constants parity (0.10.14 T44)", () => {
  test("the executor re-exports ARE the protocol owners, not local copies", () => {
    expect(PRIVILEGED_GROUPS).toBe(PROTOCOL_PRIVILEGED_GROUPS);
    expect(SUDO_CANDIDATES).toBe(PROTOCOL_SUDO_CANDIDATES);
    expect(RUNUSER_CANDIDATES).toBe(PROTOCOL_RUNUSER_CANDIDATES);
    expect(PRIVILEGED_GROUPS).toEqual(["root", "sudo", "wheel", "admin"]);
  });
});
