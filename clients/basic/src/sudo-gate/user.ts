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
 * Comments and `#include`/`#includedir` directives are skipped, and the
 * drop-ins are scanned directly, so an `#includedir` line cannot hide a rule.
 * This is a guard against the obvious misconfiguration, not a sudoers compiler:
 * an `LDAP`-backed or `%#gid` rule can still slip through, which is why the
 * installer prints what it validated for the operator to read.
 */

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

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
  /** Every group name the account belongs to (primary + supplementary). */
  groups: string[];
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

/** Parses `/etc/passwd`; malformed rows are skipped, not fatal. */
export function parsePasswd(text: string): PasswdEntry[] {
  const entries: PasswdEntry[] = [];
  for (const line of text.split("\n")) {
    if (line.trim() === "" || line.startsWith("#")) continue;
    const fields = line.split(":");
    const name = fields[0];
    const uid = Number.parseInt(fields[2] ?? "", 10);
    const gid = Number.parseInt(fields[3] ?? "", 10);
    if (name === undefined || !Number.isSafeInteger(uid) || !Number.isSafeInteger(gid)) continue;
    entries.push({ name, uid, gid, home: fields[5] ?? "", shell: fields[6] ?? "" });
  }
  return entries;
}

/** Parses `/etc/group`; malformed rows are skipped, not fatal. */
export function parseGroup(text: string): GroupEntry[] {
  const entries: GroupEntry[] = [];
  for (const line of text.split("\n")) {
    if (line.trim() === "" || line.startsWith("#")) continue;
    const fields = line.split(":");
    const name = fields[0];
    const gid = Number.parseInt(fields[2] ?? "", 10);
    if (name === undefined || !Number.isSafeInteger(gid)) continue;
    const members = (fields[3] ?? "")
      .split(",")
      .map((member) => member.trim())
      .filter((member) => member.length > 0);
    entries.push({ name, gid, members });
  }
  return entries;
}

/** Every group name the account belongs to: primary first, then supplementary. */
export function groupNamesOf(user: PasswdEntry, groups: GroupEntry[]): string[] {
  const names = new Set<string>();
  for (const group of groups) {
    if (group.gid === user.gid) names.add(group.name);
    if (group.members.includes(user.name)) names.add(group.name);
  }
  return [...names];
}

/**
 * The sudoers subjects one line grants to, or `null` when the line grants to
 * nobody (a comment, a blank line, a `Defaults` line or a directive).
 */
function sudoersSubjects(line: string): string[] | null {
  const trimmed = line.trim();
  if (trimmed === "" || trimmed.startsWith("#") || trimmed.startsWith("@")) return null;
  if (/^Defaults([:@>!]|[\s]|$)/i.test(trimmed)) return null;
  // `User_Alias NAME = a, b` is a definition, not a rule: it grants nothing on
  // its own, but membership in an alias makes every rule using it apply.
  const aliasMatch = /^User_Alias\s+([A-Za-z0-9_]+)\s*=\s*(.+)$/i.exec(trimmed);
  if (aliasMatch !== null) {
    return [`alias:${aliasMatch[1]}`, ...(aliasMatch[2] ?? "").split(",").map((s) => s.trim())];
  }
  const subject = trimmed.split(/\s+/)[0];
  return subject === undefined ? null : [subject];
}

/**
 * True when one sudoers subject covers the account: the bare name, `%<group>` /
 * `%:<group>` for any of its groups, `ALL`, or an alias the account belongs to.
 *
 * A `#<uid>` subject is deliberately absent: sudo reads a line starting with `#`
 * as a comment, so such a rule grants nothing and cannot be a hidden path to
 * root. `%#<gid>` is skipped for the same reason (`isGrantedByGid` is off).
 */
function subjectCovers(subject: string, user: AgentUser, aliases: Set<string>): boolean {
  const value = subject.trim();
  if (value === "*" || value.toUpperCase() === "ALL") return true;
  if (value === user.name) return true;
  if (value.startsWith("%%")) return false;
  if (value.startsWith("%:")) return user.groups.includes(value.slice(2));
  if (value.startsWith("%#")) return false;
  if (value.startsWith("%")) return user.groups.includes(value.slice(1));
  // A rule may name an alias the user is a member of.
  return aliases.has(value);
}

/** The first sudoers line that grants something to `user`, or `null`. */
export function findSudoersGrant(
  text: string,
  user: AgentUser,
  aliases: Set<string>,
  where: string,
): string | null {
  for (const line of text.split("\n")) {
    const subjects = sudoersSubjects(line);
    if (subjects === null) continue;
    const [head, ...members] = subjects;
    if (head?.startsWith("alias:")) {
      const aliasName = head.slice("alias:".length);
      if (members.some((member) => subjectCovers(member, user, new Set()))) {
        aliases.add(aliasName);
      }
      continue;
    }
    if (head !== undefined && subjectCovers(head, user, aliases)) {
      return `${where}: ${line.trim()}`;
    }
  }
  return null;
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
    groups: groupNamesOf(entry, groups),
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

  const aliases = new Set<string>();
  const grant =
    findSudoersGrant(readOptional(read, options.sudoers), user, aliases, options.sudoers) ??
    listDir(options.sudoersDir)
      .sort()
      .map((name) =>
        findSudoersGrant(
          readOptional(read, join(options.sudoersDir, name)),
          user,
          aliases,
          join(options.sudoersDir, name),
        ),
      )
      .find((found) => found !== null) ??
    null;
  if (grant !== null) {
    throw new SudoGateUserError(
      `${user.name} already has a sudoers rule — ${grant}. ` +
        "The sudo gate must not be a second, weaker path to root: remove the rule and re-run.",
    );
  }
  user.checked.push("sudoers (no rule)");

  return user;
}
