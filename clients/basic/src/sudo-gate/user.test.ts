import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { groupIdsOf, groupNamesOf, parseGroup, parsePasswd, resolveAgentUser } from "./user";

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

  test("groupIdsOf unions the passwd gid with every membership gid", () => {
    const users = parsePasswd(PASSWD);
    const hermes = users.find((user) => user.name === "hermes");
    expect(hermes).toBeDefined();
    if (hermes === undefined) return;
    expect(groupIdsOf(hermes, parseGroup(GROUP))).toEqual([1001]);
    // A supplementary membership contributes its gid too: `%#100` must match.
    const joined = parseGroup(GROUP.replace("users:x:100:", "users:x:100:hermes"));
    expect(groupIdsOf(hermes, joined)).toEqual([1001, 100]);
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
    // A `#` followed by a non-digit starts a comment and grants nothing (covered
    // by the "ignores comments" case below); a `#<id>` is a user spec instead —
    // see the numeric-spec tests.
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
    // The gid still comes from /etc/passwd, so `%#1001` remains catchable.
    expect(user.gids).toEqual([1001]);
  });
});

/**
 * The shapes sudoers accepts and the v1 gate used to miss. Each test drives the
 * real validator against a fixture, so a "not refused" assertion proves the
 * parser did not invent a grant either.
 */

/** The refusal message for `allowUid`, or `null` when the account is admitted. */
function refusal(files: Fixture, allowUid: number): string | null {
  try {
    resolveAgentUser({ ...files, allowUid });
    return null;
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}

describe("sudoers user lists", () => {
  test("refuses the second name of `alice,bob ALL=(ALL) ALL`", () => {
    const files = fixture({
      passwd: `${PASSWD}\nbob:x:1010:1010::/home/bob:/bin/sh`,
      sudoers: "alice,bob ALL=(ALL) ALL\n",
    });
    expect(refusal(files, 1010)).toContain("bob already has a sudoers rule");
  });

  test("refuses every account in a comma-separated list, not just the first", () => {
    const files = fixture({ sudoers: "alice,hermes ALL=(ALL) ALL\n" });
    expect(refusal(files, 1001)).toContain("hermes already has a sudoers rule");
  });

  test("does not flag an account that is not in the list", () => {
    const files = fixture({ sudoers: "alice,builder ALL=(ALL) ALL\n" });
    expect(refusal(files, 1001)).toBeNull();
  });

  test("tolerates whitespace around the commas", () => {
    expect(refusal(fixture({ sudoers: "alice,  hermes ALL=(ALL) NOPASSWD: ALL\n" }), 1001)).toMatch(
      /hermes\s+ALL=\(ALL\) NOPASSWD: ALL/,
    );
    expect(refusal(fixture({ sudoers: "alice , hermes ALL=(ALL) ALL\n" }), 1001)).toContain(
      "already has a sudoers rule",
    );
  });

  test("reads a subject that follows another subject's group rule", () => {
    const files = fixture({ sudoers: "alice,%builder,hermes ALL=(ALL) ALL\n" });
    expect(refusal(files, 1001)).toContain("already has a sudoers rule");
  });
});

describe("sudoers numeric user and group specs", () => {
  test("refuses a #<uid> subject matching the account's uid", () => {
    const files = fixture({ sudoers: "alice, #1001 ALL=(ALL) ALL\n" });
    expect(refusal(files, 1001)).toContain("hermes already has a sudoers rule");
  });

  test("does not flag a #<uid> subject for another uid", () => {
    expect(refusal(fixture({ sudoers: "alice, #1002 ALL=(ALL) ALL\n" }), 1001)).toBeNull();
    // A non-numeric `#` subject is not an id either.
    expect(refusal(fixture({ sudoers: "alice, #hermes ALL=(ALL) ALL\n" }), 1001)).toBeNull();
  });

  test("refuses a #<uid> rule at the start of a line — sudo's lexer reads it as a user spec", () => {
    const files = fixture({ sudoers: "#1001 ALL=(ALL) ALL\n" });
    expect(refusal(files, 1001)).toContain("hermes already has a sudoers rule");
    // Also as a later member of the list, and with the optional minus parsed as an id.
    expect(refusal(fixture({ sudoers: "#1001,builder ALL=(ALL) ALL\n" }), 1001)).toContain(
      "already has a sudoers rule",
    );
  });

  test("a negative uid spec only matches an account whose passwd uid really is negative", () => {
    // `#-1` is an id per the ID regex, not a comment — but no normal account
    // has uid -1, so it grants nothing and must not refuse hermes.
    expect(refusal(fixture({ sudoers: "#-1 ALL=(ALL) ALL\n" }), 1001)).toBeNull();
    // Fail-closed: if an account with that uid exists, the rule is its.
    const files = fixture({
      passwd: `${PASSWD}\nneg:x:-1:-1::/home/neg:/bin/sh`,
      sudoers: "#-1 ALL=(ALL) ALL\n",
    });
    expect(refusal(files, -1)).toContain("neg already has a sudoers rule");
  });

  test("# followed by a non-digit is still a comment or an include directive", () => {
    const files = fixture({
      sudoers: [
        "# hermes ALL=(ALL) ALL",
        "#hermes ALL=(ALL) ALL",
        "#includedir /etc/sudoers.d",
        "#include /etc/sudoers.other",
        "#- hermes ALL=(ALL) ALL",
      ].join("\n"),
    });
    expect(refusal(files, 1001)).toBeNull();
  });

  test("refuses a %#<gid> subject matching the account's primary gid", () => {
    const files = fixture({ sudoers: "%#1001 ALL=(ALL) ALL\n" });
    expect(refusal(files, 1001)).toContain("already has a sudoers rule");
  });

  test("refuses a %#<gid> subject matching a supplementary gid", () => {
    const files = fixture({
      sudoers: "%#100 ALL=(ALL) ALL\n",
      group: GROUP.replace("users:x:100:", "users:x:100:hermes"),
    });
    expect(refusal(files, 1001)).toContain("already has a sudoers rule");
  });

  test("does not flag a %#<gid> subject for a gid the account does not hold", () => {
    expect(refusal(fixture({ sudoers: "%#999 ALL=(ALL) ALL\n" }), 1001)).toBeNull();
  });
});

describe("sudoers User_Alias resolution", () => {
  test("refuses a member of an alias defined below the rule that uses it", () => {
    const files = fixture({
      sudoers: "AGENTS ALL=(ALL) ALL\nUser_Alias AGENTS = hermes, builder\n",
    });
    expect(refusal(files, 1001)).toContain("hermes already has a sudoers rule");
    expect(refusal(files, 1002)).toContain("builder already has a sudoers rule");
  });

  test("does not flag an account that is in no alias the rule names", () => {
    const files = fixture({
      sudoers: "AGENTS ALL=(ALL) ALL\nUser_Alias AGENTS = alice, builder\n",
    });
    expect(refusal(files, 1001)).toBeNull();
  });

  test("an alias definition alone grants nothing", () => {
    const files = fixture({ sudoers: "User_Alias AGENTS = hermes, builder\n" });
    expect(refusal(files, 1001)).toBeNull();
  });

  test("follows nested aliases", () => {
    const files = fixture({
      sudoers: [
        "User_Alias INNER = hermes",
        "User_Alias OUTER = INNER, builder",
        "OUTER ALL=(ALL) ALL",
        "",
      ].join("\n"),
    });
    expect(refusal(files, 1001)).toContain("hermes already has a sudoers rule");
    expect(refusal(files, 1002)).toContain("builder already has a sudoers rule");
  });

  test("terminates on alias cycles and still finds the real member", () => {
    const cyclic = fixture({
      sudoers: ["User_Alias A = B, hermes", "User_Alias B = A", "A ALL=(ALL) ALL", ""].join("\n"),
    });
    expect(refusal(cyclic, 1001)).toContain("hermes already has a sudoers rule");

    // A pure cycle covers nobody: the parser must stop, not hang.
    const empty = fixture({
      sudoers: ["User_Alias A = B", "User_Alias B = A", "A ALL=(ALL) ALL", ""].join("\n"),
    });
    expect(refusal(empty, 1001)).toBeNull();
  });

  test("resolves an alias across files with numeric and group members", () => {
    const files = fixture({
      sudoers: "User_Alias AGENTS = %hermes, #1001, alice\n",
      dropIns: { agents: "AGENTS ALL=(ALL) ALL\n" },
    });
    expect(refusal(files, 1001)).toContain("sudoers.d/agents");
  });

  test("collects every colon-separated alias on one User_Alias line", () => {
    // `User_Alias A = alice : B = hermes` defines two aliases, not one whose
    // members are "alice" and "B = hermes".
    const files = fixture({ sudoers: "User_Alias A = alice : B = hermes\nB ALL=(ALL) ALL\n" });
    expect(refusal(files, 1001)).toContain("hermes already has a sudoers rule");
  });

  test("handles several colon-separated specs and a negative case", () => {
    const files = fixture({
      sudoers: "User_Alias A = alice : B = hermes : C = builder\nC ALL=(ALL) ALL\n",
    });
    expect(refusal(files, 1002)).toContain("builder already has a sudoers rule");
    // A and B hold accounts that are not the one being validated.
    const others = fixture({
      sudoers: "User_Alias A = alice : B = builder : C = ops\nC ALL=(ALL) ALL\n",
    });
    expect(refusal(others, 1001)).toBeNull();
  });

  test("does not split the ':' of %:group or an escaped colon", () => {
    // `%:hermes` is one subject; splitting it would lose the group and let the
    // rule through.
    const files = fixture({ sudoers: "User_Alias A = %:hermes\nA ALL=(ALL) ALL\n" });
    expect(refusal(files, 1001)).toContain("already has a sudoers rule");
    const escaped = fixture({ sudoers: "User_Alias A = alice\\:bob\nA ALL=(ALL) ALL\n" });
    expect(refusal(escaped, 1001)).toBeNull();
  });
});

describe("sudoers negation", () => {
  test("the LAST matching subject decides: !hermes, ALL grants; ALL, !hermes does not", () => {
    // sudo's userlist_matches() keeps the verdict of the last matching item in
    // source order, so order matters — this is not a positive/negative set.
    const refused = "already has a sudoers rule";
    expect(refusal(fixture({ sudoers: "!hermes, ALL ALL=(ALL) ALL\n" }), 1001)).toContain(refused);
    expect(refusal(fixture({ sudoers: "ALL, !hermes ALL=(ALL) ALL\n" }), 1001)).toBeNull();
    expect(refusal(fixture({ sudoers: "!hermes, hermes ALL=(ALL) ALL\n" }), 1001)).toContain(
      refused,
    );
    expect(refusal(fixture({ sudoers: "hermes, !hermes ALL=(ALL) ALL\n" }), 1001)).toBeNull();
  });

  test("!!hermes and !!ALL are grants; !!!hermes is not", () => {
    for (const rule of ["!!hermes ALL=(ALL) ALL", "!!ALL ALL=(ALL) ALL"]) {
      expect(refusal(fixture({ sudoers: `${rule}\n` }), 1001), rule).toContain(
        "already has a sudoers rule",
      );
    }
    // Three `!`s flip twice and once: deny.
    expect(refusal(fixture({ sudoers: "!!!hermes ALL=(ALL) ALL\n" }), 1001)).toBeNull();
  });

  test("a negated subject of another kind only excludes that kind", () => {
    // hermes is allowed by name and excluded by nothing that matches her.
    const files = fixture({ sudoers: "hermes, !builder ALL=(ALL) ALL\n" });
    expect(refusal(files, 1001)).toContain("already has a sudoers rule");
    // The same shape excludes by group, uid and gid.
    for (const rule of [
      "ALL, !%hermes ALL=(ALL) ALL",
      "ALL, !#1001 ALL=(ALL) ALL",
      "ALL, !%#1001 ALL=(ALL) ALL",
    ]) {
      expect(refusal(fixture({ sudoers: `${rule}\n` }), 1001), rule).toBeNull();
    }
  });

  test("negation applies to an alias used in the rule", () => {
    const defs = "User_Alias AGENTS = hermes\n";
    expect(refusal(fixture({ sudoers: `${defs}!AGENTS ALL=(ALL) ALL\n` }), 1001)).toBeNull();
    expect(refusal(fixture({ sudoers: `${defs}!!AGENTS ALL=(ALL) ALL\n` }), 1001)).toContain(
      "already has a sudoers rule",
    );
  });

  test("an alias contributes its own last-match verdict, and an outer ! flips it", () => {
    // A = ALL, !hermes: A's verdict for hermes is deny (its last matching member),
    // for builder it is allow.
    const defs = "User_Alias A = ALL, !hermes\n";
    const withA = fixture({ sudoers: `${defs}A ALL=(ALL) ALL\n` });
    expect(refusal(withA, 1001)).toBeNull();
    expect(refusal(withA, 1002)).toContain("builder already has a sudoers rule");
    // ALL after A re-allows hermes; A after ALL denies her again.
    expect(refusal(fixture({ sudoers: `${defs}A, ALL ALL=(ALL) ALL\n` }), 1001)).toContain(
      "already has a sudoers rule",
    );
    expect(refusal(fixture({ sudoers: `${defs}ALL, A ALL=(ALL) ALL\n` }), 1001)).toBeNull();
    // !A flips the alias's deny into an allow, so hermes is granted.
    expect(refusal(fixture({ sudoers: `${defs}!A ALL=(ALL) ALL\n` }), 1001)).toContain(
      "already has a sudoers rule",
    );
  });

  test("carries negation through alias member lists and nesting", () => {
    // A = ALL, !hermes: the alias covers everyone except hermes.
    const files = fixture({
      sudoers: "User_Alias A = ALL, !hermes\nA ALL=(ALL) ALL\n",
    });
    expect(refusal(files, 1001)).toBeNull();
    expect(refusal(files, 1002)).toContain("builder already has a sudoers rule");

    // Nested: OUTER = INNER, INNER = ALL, !hermes — hermes stays excluded.
    const nested = fixture({
      sudoers: [
        "User_Alias INNER = ALL, !hermes",
        "User_Alias OUTER = INNER",
        "OUTER ALL=(ALL) ALL",
        "",
      ].join("\n"),
    });
    expect(refusal(nested, 1001)).toBeNull();
    expect(refusal(nested, 1002)).toContain("already has a sudoers rule");
  });

  test("whitespace between the ! run and its subject does not end the user list", () => {
    // sudo's lexer discards whitespace globally: `! hermes` is `!hermes`.
    const refused = "already has a sudoers rule";
    expect(refusal(fixture({ sudoers: "! hermes, ALL ALL=(ALL) ALL\n" }), 1001)).toContain(refused);
    expect(refusal(fixture({ sudoers: "ALL, ! hermes ALL=(ALL) ALL\n" }), 1001)).toBeNull();
    expect(refusal(fixture({ sudoers: "!! hermes ALL=(ALL) ALL\n" }), 1001)).toContain(refused);
    expect(refusal(fixture({ sudoers: "!! ALL ALL=(ALL) ALL\n" }), 1001)).toContain(refused);
    expect(refusal(fixture({ sudoers: "! #1001, ALL ALL=(ALL) ALL\n" }), 1001)).toContain(refused);
    expect(refusal(fixture({ sudoers: "! %hermes, ALL ALL=(ALL) ALL\n" }), 1001)).toContain(
      refused,
    );
    // Bangs apart from each other still XOR: `! ! hermes` allows hermes.
    expect(refusal(fixture({ sudoers: "! ! hermes, !hermes ALL=(ALL) ALL\n" }), 1001)).toBeNull();
    expect(refusal(fixture({ sudoers: "! ! hermes ALL=(ALL) ALL\n" }), 1001)).toContain(refused);
    // A lone negation that matches is a deny, never a grant.
    expect(refusal(fixture({ sudoers: "! hermes ALL=(ALL) ALL\n" }), 1001)).toBeNull();
  });

  test("a token that merely ends with ! is a name, not a negation run", () => {
    // `alice!` is not `!` applied to `hermes`: the list ends at the whitespace, so
    // the rest of the line is the host list and hermes is not granted.
    expect(refusal(fixture({ sudoers: "alice! hermes ALL=(ALL) ALL\n" }), 1001)).toBeNull();
  });

  test("a comma directly before a ! run does not end the user list", () => {
    const refused = "already has a sudoers rule";
    // `alice,! ! hermes`: the backward scan must stop at the comma, so the token
    // is `!` — two bangs cancel, hermes is allowed.
    expect(refusal(fixture({ sudoers: "alice,! ! hermes ALL=(ALL) ALL\n" }), 1001)).toContain(
      refused,
    );
    expect(refusal(fixture({ sudoers: "alice,!! hermes ALL=(ALL) ALL\n" }), 1001)).toContain(
      refused,
    );
    // `ALL,! hermes`: the last matching subject is `!hermes`, so hermes is denied.
    expect(refusal(fixture({ sudoers: "ALL,! hermes ALL=(ALL) ALL\n" }), 1001)).toBeNull();
  });

  test("still terminates on a negated alias cycle", () => {
    const files = fixture({
      sudoers: ["User_Alias A = !B, hermes", "User_Alias B = A", "A ALL=(ALL) ALL", ""].join("\n"),
    });
    expect(refusal(files, 1001)).toContain("hermes already has a sudoers rule");
  });
});

describe("sudoers inline comments", () => {
  const refused = "already has a sudoers rule";

  test("an unquoted # in an alias member list starts a comment", () => {
    const files = fixture({
      sudoers: "User_Alias AGENTS = alice, hermes # agent accounts\nAGENTS ALL=(ALL) ALL\n",
    });
    expect(refusal(files, 1001)).toContain("hermes already has a sudoers rule");
  });

  test("an unquoted # in a rule's user list starts a comment, hermes is still seen", () => {
    expect(refusal(fixture({ sudoers: "alice, hermes#comment ALL=(ALL) ALL\n" }), 1001)).toContain(
      refused,
    );
    expect(
      refusal(fixture({ sudoers: "alice, #1001 ALL=(ALL) ALL # trailing comment\n" }), 1001),
    ).toContain(refused);
  });

  test("a # inside quotes is not a comment", () => {
    expect(refusal(fixture({ sudoers: '"a#b", hermes ALL=(ALL) ALL\n' }), 1001)).toContain(refused);
  });

  test("#<id> and %#<gid> are ids, not comments", () => {
    expect(refusal(fixture({ sudoers: "#1001 ALL=(ALL) ALL\n" }), 1001)).toContain(refused);
    expect(refusal(fixture({ sudoers: "%#1001 ALL=(ALL) ALL\n" }), 1001)).toContain(refused);
    expect(
      refusal(fixture({ sudoers: "alice, #1002 # not hermes\nALL=(ALL) ALL\n" }), 1001),
    ).toBeNull();
  });

  test("an escaped # is a literal name, not a comment and not a grant", () => {
    expect(refusal(fixture({ sudoers: "\\#hermes ALL=(ALL) ALL\n" }), 1001)).toBeNull();
  });

  test("a comment does not swallow a continuation and the rule after it", () => {
    const files = fixture({
      sudoers: "alice ALL=(ALL) ALL # trailing \\\nhermes ALL=(ALL) ALL\n",
    });
    expect(refusal(files, 1001)).toContain(refused);
  });
});

describe("sudoers quoted and escaped subjects", () => {
  const refused = "already has a sudoers rule";

  test("a double-quoted user spec grants the named account", () => {
    expect(refusal(fixture({ sudoers: '"hermes" ALL=(ALL) ALL\n' }), 1001)).toContain(refused);
    // A quoted other account is not flagged.
    expect(refusal(fixture({ sudoers: '"builder" ALL=(ALL) ALL\n' }), 1001)).toBeNull();
  });

  test("a quoted member of a comma-separated list", () => {
    expect(refusal(fixture({ sudoers: 'alice, "hermes" ALL=(ALL) ALL\n' }), 1001)).toContain(
      refused,
    );
  });

  test("whitespace and commas inside quotes do not end or split the list", () => {
    expect(
      refusal(fixture({ sudoers: 'alice, "bob smith", hermes ALL=(ALL) ALL\n' }), 1001),
    ).toContain(refused);
    expect(
      refusal(fixture({ sudoers: 'alice, "bob,smith", hermes ALL=(ALL) ALL\n' }), 1001),
    ).toContain(refused);
  });

  test("quoted uid and group specs still match", () => {
    expect(refusal(fixture({ sudoers: '"#1001" ALL=(ALL) ALL\n' }), 1001)).toContain(refused);
    expect(refusal(fixture({ sudoers: '"%hermes" ALL=(ALL) ALL\n' }), 1001)).toContain(refused);
    expect(refusal(fixture({ sudoers: '"%#1001" ALL=(ALL) ALL\n' }), 1001)).toContain(refused);
  });

  test("a quoted alias member is unquoted before matching", () => {
    const files = fixture({ sudoers: 'User_Alias A = "hermes"\nA ALL=(ALL) ALL\n' });
    expect(refusal(files, 1001)).toContain(refused);
  });

  test("a comma inside a quoted alias member is not a separator", () => {
    // `"a,b"` is the single name `a,b`, so the alias grants nobody here …
    const oneMember = fixture({ sudoers: 'User_Alias A = "a,b"\nA ALL=(ALL) ALL\n' });
    expect(refusal(oneMember, 1001)).toBeNull();
    // … while the unquoted member after it still counts.
    const files = fixture({ sudoers: 'User_Alias A = "a,b", hermes\nA ALL=(ALL) ALL\n' });
    expect(refusal(files, 1001)).toContain(refused);
  });

  test("a backslash-escaped character is part of the name, not a delimiter", () => {
    expect(refusal(fixture({ sudoers: "ali\\ ce, hermes ALL=(ALL) ALL\n" }), 1001)).toContain(
      refused,
    );
    // An escaped space inside a quoted name, and an escaped comma.
    expect(refusal(fixture({ sudoers: '"ali\\ ce", hermes ALL=(ALL) ALL\n' }), 1001)).toContain(
      refused,
    );
    expect(refusal(fixture({ sudoers: '"ali\\,ce", hermes ALL=(ALL) ALL\n' }), 1001)).toContain(
      refused,
    );
    // `\!` is a literal bang, not a negation: the account is not denied by it.
    expect(refusal(fixture({ sudoers: "\\!hermes ALL=(ALL) ALL\n" }), 1001)).toBeNull();
  });
});

describe("sudoers line continuations", () => {
  test("finds a rule split by a trailing backslash", () => {
    const files = fixture({ sudoers: "hermes \\\n  ALL=(ALL) NOPASSWD: ALL\n" });
    expect(refusal(files, 1001)).toMatch(/hermes\s+ALL=\(ALL\) NOPASSWD: ALL/);
  });

  test("finds a user list split by a trailing backslash", () => {
    const files = fixture({ sudoers: "alice, \\\n  hermes ALL=(ALL) ALL\n" });
    expect(refusal(files, 1001)).toContain("already has a sudoers rule");
  });

  test("does not flag an account the split rule does not name", () => {
    const files = fixture({ sudoers: "builder \\\n  ALL=(ALL) ALL\n" });
    expect(refusal(files, 1001)).toBeNull();
  });

  test("does not join an escaped backslash at end of line", () => {
    // `\\` is a literal backslash: the next line is a rule of its own, so a
    // parser that joined it would report only `builder` and miss `hermes`.
    const files = fixture({ sudoers: "builder ALL=(ALL) ALL\\\\\nhermes ALL=(ALL) ALL\n" });
    expect(refusal(files, 1001)).toContain("hermes already has a sudoers rule");
  });
});
