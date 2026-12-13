import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { groupNamesOf, parseGroup, parsePasswd, resolveAgentUser } from "./user";

/**
 * The agent-account validator. Every case drives the real parser against
 * fixture files in a temp root, so the sudoers/group rules are exercised the way
 * the installer exercises them — with no root and no ability to touch the real
 * `/etc`.
 */

const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempRoot(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-user-"));
  dirs.push(dir);
  return dir;
}

const PASSWD = [
  "root:x:0:0:root:/root:/bin/bash",
  "hermes:x:1001:1001::/home/hermes:/bin/sh",
  "builder:x:1002:1002::/home/builder:/bin/sh",
  "ops:x:1003:27::/home/ops:/bin/sh", // primary gid 27 == sudo
].join("\n");

const GROUP = [
  "root:x:0:",
  "sudo:x:27:ops",
  "users:x:100:",
  "hermes:x:1001:",
  "builder:x:1002:",
  "ops:x:27:",
].join("\n");

interface Fixture {
  root: string;
  passwd: string;
  group: string;
  sudoers: string;
  sudoersDir: string;
}

function fixture(options: {
  passwd?: string;
  group?: string;
  sudoers?: string;
  dropIns?: Record<string, string>;
}): Fixture {
  const root = tempRoot();
  const etc = join(root, "etc");
  const sudoersDir = join(etc, "sudoers.d");
  mkdirSync(sudoersDir, { recursive: true });
  const passwd = join(etc, "passwd");
  const group = join(etc, "group");
  const sudoers = join(etc, "sudoers");
  writeFileSync(passwd, options.passwd ?? PASSWD);
  writeFileSync(group, options.group ?? GROUP);
  writeFileSync(sudoers, options.sudoers ?? "Defaults env_reset\n#includedir /etc/sudoers.d\n");
  for (const [name, body] of Object.entries(options.dropIns ?? {})) {
    writeFileSync(join(sudoersDir, name), body);
  }
  return { root, passwd, group, sudoers, sudoersDir };
}

describe("parsePasswd / parseGroup", () => {
  test("reads the fields the validator needs and skips junk", () => {
    const users = parsePasswd(`${PASSWD}\n# comment\nbroken-line\n`);
    expect(users.map((user) => user.name)).toEqual(["root", "hermes", "builder", "ops"]);
    expect(users.find((user) => user.name === "hermes")?.uid).toBe(1001);

    const groups = parseGroup(`${GROUP}\n`);
    expect(groups.find((group) => group.name === "sudo")?.members).toEqual(["ops"]);
  });

  test("groupNamesOf unions the primary group with every membership", () => {
    const users = parsePasswd(PASSWD);
    const groups = parseGroup(GROUP);
    const hermes = users.find((user) => user.name === "hermes");
    expect(hermes).toBeDefined();
    if (hermes === undefined) return;
    // Only the primary group: `users` never lists hermes as a member.
    expect(groupNamesOf(hermes, groups)).toEqual(["hermes"]);
  });
});

describe("resolveAgentUser", () => {
  test("resolves --allow-uid to an existing non-root account", () => {
    const files = fixture({});
    const user = resolveAgentUser({ ...files, allowUid: 1001 });
    expect(user.uid).toBe(1001);
    expect(user.name).toBe("hermes");
    expect(user.groups).toContain("hermes");
    expect(user.checked).toContain("sudoers (no rule)");
  });

  test("resolves --agent-user by name", () => {
    const files = fixture({});
    expect(resolveAgentUser({ ...files, agentUser: "hermes" }).uid).toBe(1001);
  });

  test("refuses both flags, and refuses neither", () => {
    const files = fixture({});
    for (const options of [{ ...files, allowUid: 1001, agentUser: "hermes" }, { ...files }]) {
      expect(() => resolveAgentUser(options)).toThrow(/exactly one/);
    }
  });

  test("refuses a uid or name that does not exist — and never creates one", () => {
    const files = fixture({});
    expect(() => resolveAgentUser({ ...files, allowUid: 4242 })).toThrow(/does not exist/);
    expect(() => resolveAgentUser({ ...files, agentUser: "ghost" })).toThrow(
      /never creates a user/,
    );
  });

  test("refuses root", () => {
    const files = fixture({});
    expect(() => resolveAgentUser({ ...files, allowUid: 0 })).toThrow(/is root/);
  });

  test("refuses a supplementary privileged group", () => {
    const files = fixture({
      group: GROUP.replace("users:x:100:", "users:x:100:hermes"),
    });
    // hermes is not in a privileged group yet…
    expect(() => resolveAgentUser({ ...files, allowUid: 1001 })).not.toThrow();

    const sudoMember = fixture({
      group: GROUP.replace("sudo:x:27:ops", "sudo:x:27:ops,hermes"),
    });
    expect(() => resolveAgentUser({ ...sudoMember, allowUid: 1001 })).toThrow(
      /privileged group "sudo"/,
    );
  });

  test("refuses a primary gid that is a privileged group (ops, gid 27)", () => {
    const files = fixture({});
    expect(() => resolveAgentUser({ ...files, allowUid: 1003 })).toThrow(/privileged group "sudo"/);
  });

  test("refuses a direct sudoers rule and names the line", () => {
    const files = fixture({ sudoers: "root ALL=(ALL:ALL) ALL\nhermes ALL=(ALL) NOPASSWD: ALL\n" });
    expect(() => resolveAgentUser({ ...files, allowUid: 1001 })).toThrow(
      /already has a sudoers rule/,
    );
    expect(() => resolveAgentUser({ ...files, allowUid: 1001 })).toThrow(/hermes ALL/);
  });

  test("refuses an ALL subject and every group-rule shape", () => {
    // A leading `#` subject is a comment in sudoers, so it cannot grant: the
    // "ignores comments" case below covers it explicitly.
    for (const rule of [
      "ALL ALL=(ALL) ALL",
      "%hermes ALL=(ALL) ALL",
      "%:hermes ALL=(ALL) ALL",
      "%wheel ALL=(ALL) ALL",
    ]) {
      // `%wheel` only matters when the account is in it; add it for that case.
      const group = rule.startsWith("%wheel")
        ? GROUP.replace("hermes:x:1001:", "wheel:x:10:hermes")
        : GROUP;
      const files = fixture({ sudoers: `${rule}\n`, group });
      const options = { ...files, allowUid: 1001 };
      if (rule.startsWith("%wheel")) {
        expect(() => resolveAgentUser(options), rule).toThrow(
          /privileged group "wheel"|sudoers rule/,
        );
      } else {
        expect(() => resolveAgentUser(options), rule).toThrow(/sudoers rule/);
      }
    }
  });

  test("refuses a rule hidden in a drop-in directory", () => {
    const files = fixture({ dropIns: { agent: "hermes ALL=(ALL) NOPASSWD: ALL\n" } });
    expect(() => resolveAgentUser({ ...files, allowUid: 1001 })).toThrow(/sudoers\.d\/agent/);
  });

  test("refuses a rule reached through a User_Alias", () => {
    const files = fixture({
      sudoers: "User_Alias AGENTS = hermes, builder\nAGENTS ALL=(ALL) ALL\n",
    });
    expect(() => resolveAgentUser({ ...files, allowUid: 1001 })).toThrow(/sudoers rule/);
    // The alias also covers the other member.
    expect(() => resolveAgentUser({ ...files, allowUid: 1002 })).toThrow(/sudoers rule/);
  });

  test("ignores comments, Defaults lines and directives", () => {
    const files = fixture({
      sudoers: [
        "# hermes ALL=(ALL) ALL",
        "Defaults:hermes !requiretty",
        "#includedir /etc/sudoers.d",
        "#include /etc/sudoers.other",
        "",
      ].join("\n"),
    });
    expect(() => resolveAgentUser({ ...files, allowUid: 1001 })).not.toThrow();
  });

  test("a missing sudoers file or drop-in directory is not an error", () => {
    const root = tempRoot();
    const passwd = join(root, "passwd");
    writeFileSync(passwd, PASSWD);
    const user = resolveAgentUser({
      allowUid: 1001,
      passwd,
      group: join(root, "absent-group"),
      sudoers: join(root, "absent-sudoers"),
      sudoersDir: join(root, "absent-d"),
    });
    expect(user.name).toBe("hermes");
    // With no /etc/group the only group name known is… none: the check cannot
    // invent one, so the account passes the group gate.
    expect(user.groups).toEqual([]);
  });
});
