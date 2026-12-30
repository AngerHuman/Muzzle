/**
 * Who may become the sudo-gate agent user — and why the installer refuses,
 * rather than creates, a user.
 *
 * `--allow-uid` / `--agent-user` name an **existing** account. The installer
 * validates that account and never calls `useradd`: creating an account whose
 * shell, home and group membership the operator never reviewed, then handing it
 * a mediated root channel, is exactly the kind of quiet privilege expansion this
 * gate exists to avoid. If the account is missing, the operator creates it.
 *
 * The refusal rules, all fail-closed:
 * - the account exists and is not root (`uid >= 1`);
 * - it is not in a privileged group (`sudo`, `wheel`, `admin`, and gid 0),
 *   neither as a member nor through its primary gid;
 * - it appears in no `sudoers` rule — not in `/etc/sudoers`, not in a
 *   `/etc/sudoers.d/*` drop-in, and not through a `User_Alias` it belongs to;
 * - group rules (`%sudo`, `%wheel`, …) count too: a `%sudo ALL=(ALL) ALL` line
 *   already gives the user full sudo, so the gate would be a downgrade.
 *
 * Comments — whole-line, and inline from an unquoted, unescaped `#` that is not
 * an id — `Defaults` lines and `#include`/`@includedir` directives grant nothing
 * and are skipped, and the drop-ins are scanned directly, so an `#includedir`
 * line cannot hide a rule there.
 *
 * The sudoers parsing itself is the SHARED `@muzzle/protocol/os-accounts`
 * implementation (also used by `clients/execd/src/host-inspect.ts`), so the
 * installer and the executor's `status` report cannot drift apart. It follows
 * the forms sudoers actually accepts, and fails closed on each one:
 * - a rule's whole user list, comma-separated with optional whitespace, so
 *   `alice,bob ALL=(ALL) ALL` covers `bob` too;
 * - quoted and escaped subjects: `"agent"` names agent (the quotes are
 *   syntax, not part of the name) and `ali\ ce` is the single name `ali ce`, so
 *   whitespace or commas inside quotes or after a backslash neither end nor
 *   split the user list — the same applies to `User_Alias` member lists;
 * - numeric specs — `#<uid>` for an account and `%#<gid>` for a group — matched
 *   against the passwd uid and every gid the account holds. sudo's lexer only
 *   reads `#` as a comment when no id follows it, so `#1001 ALL=(ALL) ALL` at
 *   the start of a line is a user spec and grants uid 1001; `#include` and a
 *   `#` followed by anything but an id stay comments/directives. The signed
 *   `#-1` is parsed as an id too, so it can only ever match an account whose
 *   passwd uid really is -1;
 * - `User_Alias` membership, resolved in two passes so an alias defined below
 *   its use, an alias nested in another alias, several aliases on one
 *   colon-separated `User_Alias` line, and an alias split across the main file
 *   and a drop-in all still count. Alias cycles terminate;
 * - `!` negation, last match wins: sudo's `userlist_matches()` keeps the verdict
 *   of the LAST matching item in the list, so a rule covers the account only when
 *   that verdict is allow — `!agent, ALL` grants agent (ALL is last) while
 *   `ALL, !agent` does not. Every `!` flips the verdict (XOR), so `!!agent`
 *   grants; an alias contributes its own member-list verdict, and an outer `!`
 *   flips allow<->deny, so `!A` on an alias that denies the account still grants.
 *   Alias cycles contribute `unspec` and terminate. Whitespace is discarded
 *   globally by sudo's lexer, so `! agent` is `!agent` and a `!`-only token does
 *   not end the user list;
 * - `\` line continuations, so a rule that a split line hides is still read.
 *
 * What it cannot see is stated rather than assumed away: a `+netgroup` subject,
 * a rule sudo reaches through LDAP/SSSD, and whatever a `#include`d file outside
 * `/etc/sudoers.d` holds are invisible here. That residue is why the installer
 * prints what it validated for the operator to read.
 */

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  collectUserAliases,
  findSudoersGrant,
  groupIdsOf,
  groupNamesOf,
  parseGroupRows,
  parsePasswdRows,
  type UserAliasTable,
} from "@muzzle/protocol/os-accounts";

export { groupIdsOf, groupNamesOf };

/** Groups whose membership is root-equivalent on the platforms we support. */
const PRIVILEGED_GROUPS = ["root", "sudo", "wheel", "admin"] as const;

/** One `/etc/passwd` row, in field order. */
export interface PasswdEntry {
  name: string;
  uid: number;
  gid: number;
  home: string;
  shell: string;
}

/** One `/etc/group` row: `name:passwd:gid:member,member`. */
export interface GroupEntry {
  name: string;
  gid: number;
  members: string[];
}

/** A validated agent account plus the facts the installer prints. */
export interface AgentUser {
  name: string;
  uid: number;
  gid: number;
  /**
   * The account's home from `/etc/passwd`. The agent's own MCP binary lives
   * under `<home>/.local/share/muzzle/<exclaveId>/` (user-owned runtime), so the
   * installer can name the exact path without guessing.
   */
  home: string;
  /** Every group name the account belongs to (primary + supplementary). */
  groups: string[];
  /** Every gid the account holds (primary + supplementary), for `%#<gid>` rules. */
  gids: number[];
  /** Problems that were checked and passed, for the operator-facing summary. */
  checked: string[];
}

/** A refused account: the message is what the operator reads and acts on. */
export class SudoGateUserError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SudoGateUserError";
  }
}

/**
 * Parses `/etc/passwd`; malformed rows are skipped, not fatal.
 *
 * Documented exception to the AGENTS.md validator rule: this is OS/external
 * file format parsing (`/etc/passwd`, sudoers), not a structured DTO input —
 * no decorator set describes the colon-separated system format. The parsing
 * itself is the shared @muzzle/protocol/os-accounts implementation (also used
 * by clients/execd), so the two packages cannot drift.
 */
export function parsePasswd(text: string): PasswdEntry[] {
  return parsePasswdRows(text);
}

/** Parses `/etc/group`; malformed rows are skipped, not fatal. */
export function parseGroup(text: string): GroupEntry[] {
  return parseGroupRows(text);
}

/** Reads `path`, returning `""` when it does not exist (a host may have no file). */
function readOptional(read: (path: string) => string, path: string): string {
  try {
    return read(path);
  } catch {
    return "";
  }
}

export interface ResolveAgentUserOptions {
  /** `--allow-uid <uid>` (mutually exclusive with `agentUser`). */
  allowUid?: number | null;
  /** `--agent-user <name>` (mutually exclusive with `allowUid`). */
  agentUser?: string | null;
  passwd: string;
  group: string;
  sudoers: string;
  sudoersDir: string;
  /** Read seam; defaults to `readFileSync(..., "utf8")`. */
  readFile?: (path: string) => string;
  /** `readdirSync` seam for the sudoers drop-in directory. */
  listDir?: (path: string) => string[];
}

/**
 * Resolves and validates `--allow-uid` / `--agent-user`. Never creates a user;
 * every refusal names the account, the rule and what to do about it.
 */
export function resolveAgentUser(options: ResolveAgentUserOptions): AgentUser {
  const read = options.readFile ?? ((path: string) => readFileSync(path, "utf8"));
  const listDir =
    options.listDir ??
    ((path: string) => {
      try {
        return readdirSync(path);
      } catch {
        // No drop-in directory is a normal host shape, not an error.
        return [];
      }
    });

  const hasUid = options.allowUid !== undefined && options.allowUid !== null;
  const hasName = options.agentUser !== undefined && options.agentUser !== null;
  if (hasUid === hasName) {
    throw new SudoGateUserError(
      "pass exactly one of --allow-uid <uid> or --agent-user <name> " +
        "(the installer never picks or creates the agent user for you).",
    );
  }

  const passwd = parsePasswd(readOptional(read, options.passwd));
  const groups = parseGroup(readOptional(read, options.group));

  const entry = hasUid
    ? passwd.find((candidate) => candidate.uid === options.allowUid)
    : passwd.find((candidate) => candidate.name === options.agentUser);
  const requested = hasUid ? `uid ${options.allowUid}` : `user "${options.agentUser}"`;
  if (entry === undefined) {
    throw new SudoGateUserError(
      `${requested} does not exist in ${options.passwd}. --sudo-gate never creates a user: ` +
        "create the account first (a normal, unprivileged account), then re-run.",
    );
  }
  if (entry.uid === 0) {
    throw new SudoGateUserError(
      `${requested} is root; the sudo gate elevates to root, so the agent must run as a ` +
        "non-root account.",
    );
  }

  const user: AgentUser = {
    name: entry.name,
    uid: entry.uid,
    gid: entry.gid,
    home: entry.home,
    groups: groupNamesOf(entry, groups),
    gids: groupIdsOf(entry, groups),
    checked: [],
  };

  for (const group of user.groups) {
    if ((PRIVILEGED_GROUPS as readonly string[]).includes(group)) {
      throw new SudoGateUserError(
        `${user.name} is in the privileged group "${group}" (uid ${user.uid}). ` +
          "The agent must not already be root-equivalent — remove it from the group " +
          "(`gpasswd -d " +
          `${user.name} ${group}\`) and re-run.`,
      );
    }
  }
  user.checked.push(`groups (${user.groups.join(", ") || "none"})`);

  // Every sudoers source, read before anything is resolved: an alias in the main
  // file may be used by a drop-in, so all definitions are collected first.
  const sources = [
    { path: options.sudoers, text: readOptional(read, options.sudoers) },
    ...listDir(options.sudoersDir)
      .sort()
      .map((name) => {
        const path = join(options.sudoersDir, name);
        return { path, text: readOptional(read, path) };
      }),
  ];
  const aliases: UserAliasTable = new Map();
  for (const source of sources) collectUserAliases(source.text, aliases);
  const grant =
    sources
      .map((source) => findSudoersGrant(source.text, user, aliases, source.path))
      .find((found) => found !== null) ?? null;
  if (grant !== null) {
    throw new SudoGateUserError(
      `${user.name} already has a sudoers rule — ${grant}. ` +
        "The sudo gate must not be a second, weaker path to root: remove the rule and re-run.",
    );
  }
  user.checked.push("sudoers (no rule)");

  return user;
}
