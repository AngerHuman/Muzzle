import { describe, expect, test } from "bun:test";
import {
  collectUserAliases,
  findSudoersGrant,
  groupIdsOf,
  groupNamesOf,
  parseGroupRows,
  parsePasswdRows,
  type SudoersSubject,
  type UserAliasTable,
} from "./os-accounts";

/**
 * The shared OS-account parsers (`@muzzle/protocol/os-accounts`) — the single
 * implementation both `clients/basic/src/sudo-gate/user.ts` (the installer's
 * refusal) and `clients/execd/src/host-inspect.ts` (the executor's `status`
 * warning) build on. These tests drive the public parser surface directly:
 * `collectUserAliases` + `findSudoersGrant` over fixture text, the same way
 * both consumers use it.
 */

const AGENT: SudoersSubject = {
  name: "agent",
  uid: 1001,
  groups: ["agent", "ops"],
  gids: [1001, 27],
};

/** Collects the aliases of every text, then finds the first grant in `text`. */
function grantIn(text: string, user: SudoersSubject = AGENT, extra: string[] = []): string | null {
  const aliases: UserAliasTable = new Map();
  for (const source of [text, ...extra]) collectUserAliases(source, aliases);
  return findSudoersGrant(text, user, aliases, "fixture");
}

describe("parsePasswdRows / parseGroupRows", () => {
  test("read the fields and skip malformed rows without failing", () => {
    const passwd = parsePasswdRows(
      ["# comment", "agent:x:1001:1001::/home/agent:/bin/bash", "junk", "x:x:abc:1::"].join("\n"),
    );
    expect(passwd).toEqual([
      { name: "agent", uid: 1001, gid: 1001, home: "/home/agent", shell: "/bin/bash" },
    ]);

    const groups = parseGroupRows(["ops:x:27:agent, ada", "bad:x:notanumber:", ""].join("\n"));
    expect(groups).toEqual([{ name: "ops", gid: 27, members: ["agent", "ada"] }]);
  });

  test("groupNamesOf / groupIdsOf union the primary gid with every membership", () => {
    const groups = parseGroupRows(
      ["agent:x:1001:", "ops:x:27:agent", "wheel:x:10:agent"].join("\n"),
    );
    expect(groupNamesOf({ name: "agent", gid: 1001 }, groups)).toEqual(["agent", "ops", "wheel"]);
    expect(groupIdsOf({ name: "agent", gid: 1001 }, groups)).toEqual([1001, 27, 10]);
  });
});

describe("the shared sudoers parser", () => {
  test("matches the bare name, ALL, %group and %:group subjects", () => {
    expect(grantIn("agent ALL=(ALL) ALL")).toContain("agent ALL");
    expect(grantIn("ALL ALL=(ALL) ALL")).toContain("ALL");
    expect(grantIn("* ALL=(ALL) ALL")).toContain("*");
    expect(grantIn("%ops ALL=(ALL) ALL")).toContain("%ops");
    expect(grantIn("%:ops ALL=(ALL) ALL")).toContain("%:ops");
    expect(grantIn("%wheel ALL=(ALL) ALL")).toBeNull();
    expect(grantIn("ada ALL=(ALL) ALL")).toBeNull();
    expect(grantIn("%%weird ALL=(ALL) ALL")).toBeNull();
  });

  test("reads the whole comma-separated user list, with or without whitespace", () => {
    expect(grantIn("ada,agent ALL=(ALL) ALL")).toContain("ada,agent");
    expect(grantIn("ada, agent ALL=(ALL) ALL")).toContain("ada, agent");
    expect(grantIn("ada ,agent ALL=(ALL) ALL")).toContain("ada ,agent");
    expect(grantIn("ada,bob ALL=(ALL) ALL")).toBeNull();
  });

  test("quoted and escaped subjects name the account behind the syntax", () => {
    expect(grantIn('"agent" ALL=(ALL) ALL')).toContain('"agent"');
    expect(grantIn('"agent,x" ALL=(ALL) ALL')).toBeNull(); // one subject named agent,x
    expect(grantIn("ali\\ ce ALL=(ALL) ALL", { ...AGENT, name: "ali ce" })).toContain("ali\\ ce");
  });

  test("joins backslash line continuations into one logical rule", () => {
    expect(grantIn("agent\\\n ALL=(ALL) ALL")).toContain("agent");
    expect(grantIn("ada,\\\nagent ALL=(ALL) ALL")).toContain("agent");
    // A dangling continuation at end of file still reads as one rule.
    expect(grantIn("agent ALL=(ALL) ALL\\")).toContain("agent");
  });

  test("strips inline comments but keeps #<id> specs and quoted #", () => {
    expect(grantIn("agent ALL=(ALL) ALL # trailing note")).toContain("agent");
    expect(grantIn("ada ALL=(ALL) ALL # agent ALL=(ALL) ALL")).toBeNull();
    expect(grantIn('"agent#x" ALL=(ALL) ALL', { ...AGENT, name: "agent#x" })).toContain("agent#x");
    expect(grantIn("#1001 ALL=(ALL) ALL")).toContain("#1001");
    expect(grantIn("#include /etc/sudoers.d")).toBeNull();
    expect(grantIn("# a plain comment")).toBeNull();
  });

  test("skips Defaults lines, alias definitions and include directives", () => {
    expect(grantIn("Defaults env_reset")).toBeNull();
    expect(grantIn("Defaults:agent env_reset")).toBeNull();
    expect(grantIn("User_Alias OPS = agent")).toBeNull();
    expect(grantIn("Runas_Alias OPS = root")).toBeNull();
    expect(grantIn("@includedir /etc/sudoers.d")).toBeNull();
  });

  test("matches numeric #<uid> and %#<gid> specs against the account", () => {
    expect(grantIn("#1001 ALL=(ALL) ALL")).toContain("#1001");
    expect(grantIn("#1002 ALL=(ALL) ALL")).toBeNull();
    expect(grantIn("#1001,#1002 ALL=(ALL) ALL")).toContain("#1001");
    expect(grantIn("%#27 ALL=(ALL) ALL")).toContain("%#27"); // supplementary gid
    expect(grantIn("%#1001 ALL=(ALL) ALL")).toContain("%#1001"); // primary gid
    expect(grantIn("%#10 ALL=(ALL) ALL")).toBeNull();
    // The signed form only matches an account whose uid really is negative.
    expect(grantIn("#-1 ALL=(ALL) ALL")).toBeNull();
    expect(grantIn("#-1 ALL=(ALL) ALL", { ...AGENT, uid: -1 })).toContain("#-1");
  });

  test("applies ! negation with sudo's last-match-wins verdict", () => {
    expect(grantIn("!agent, ALL ALL=(ALL) ALL")).toContain("!agent, ALL"); // ALL is last
    expect(grantIn("ALL, !agent ALL=(ALL) ALL")).toBeNull(); // !agent is last
    expect(grantIn("!!agent ALL=(ALL) ALL")).toContain("!!agent"); // XOR parity
    expect(grantIn("!!!agent ALL=(ALL) ALL")).toBeNull();
    expect(grantIn("! agent, ALL ALL=(ALL) ALL")).toContain("! agent"); // whitespace is discarded
    expect(grantIn("!ada, agent ALL=(ALL) ALL")).toContain("agent"); // !ada excludes only ada
  });

  test("resolves User_Alias membership in two passes", () => {
    // Defined below its use.
    expect(grantIn(["OPS ALL=(ALL) ALL", "User_Alias OPS = agent"].join("\n"))).toContain("OPS");
    // Nested aliases.
    expect(
      grantIn(
        ["OPS ALL=(ALL) ALL", "User_Alias OPS = STAFF", "User_Alias STAFF = agent"].join("\n"),
      ),
    ).toContain("OPS");
    // Several colon-separated aliases on one line.
    expect(grantIn(["OPS ALL=(ALL) ALL", "User_Alias A = ada : OPS = agent"].join("\n"))).toContain(
      "OPS",
    );
    // An alias defined in another scanned file (the drop-in case).
    expect(grantIn("OPS ALL=(ALL) ALL", AGENT, ["User_Alias OPS = agent"])).toContain("OPS");
    // An alias cycle terminates and contributes nothing.
    expect(
      grantIn(["OPS ALL=(ALL) ALL", "User_Alias OPS = LOOP", "User_Alias LOOP = OPS"].join("\n")),
    ).toBeNull();
    // The ':' of a %:group or an escaped colon never splits specs.
    expect(grantIn(["OPS ALL=(ALL) ALL", "User_Alias OPS = %:ops"].join("\n"))).toContain("OPS");
  });

  test("an outer ! flips an alias's own verdict", () => {
    // The alias denies agent (ALL, !agent inside), so !OPS flips deny to allow.
    expect(grantIn(["!OPS ALL=(ALL) ALL", "User_Alias OPS = ALL, !agent"].join("\n"))).toContain(
      "!OPS",
    );
    expect(grantIn(["OPS ALL=(ALL) ALL", "User_Alias OPS = ALL, !agent"].join("\n"))).toBeNull();
  });

  test("a rule for another account never matches", () => {
    expect(grantIn("ada ALL=(ALL) ALL", { ...AGENT, name: "bob", uid: 1002 })).toBeNull();
    expect(grantIn("ALL ALL=(ALL) ALL", { ...AGENT, name: "bob", uid: 1002 })).toContain("ALL");
  });
});
