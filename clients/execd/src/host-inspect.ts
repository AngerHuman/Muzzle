/**
 * Read-only account inspection for `muzzle-execd status`.
 *
 * `status` answers one operator question the daemon itself never asks: *are the
 * uids `host.json` admits still safe to admit?* The installer refuses an
 * account that is already root-equivalent, but nothing re-checks that after
 * the fact — someone can add `agent` to `sudo` months later and the gate keeps
 * working, quietly widening the blast radius from "one mediated root call" to
 * "unmediated sudo".
 *
 * The rules are a mirror of `clients/basic/src/sudo-gate/user.ts` (the
 * installer's refusal list), with one deliberate difference: the installer
 * **refuses**, this module only **warns** — `status` is a report, and a report
 * that cannot run on a misconfigured host is useless. The two copies live in
 * different packages on purpose: `clients/execd` is the root-only side and must
 * not link the agent binary (`@muzzle/exclave`), and the parsing is 60 lines of
 * `/etc/passwd`-shape reading rather than a shared contract.
 *
 * Everything here is best-effort and non-fatal: a missing file, an unparseable
 * row or an unreachable LDAP-backed user simply produces no verdict.
 */

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

/** Groups whose membership is root-equivalent on the platforms v2 supports. */
export const PRIVILEGED_GROUPS = ["root", "sudo", "wheel", "admin"] as const;

export interface HostAccount {
  name: string;
  uid: number;
  gid: number;
  /** Every group name the account belongs to: primary first, then supplementary. */
  groups: string[];
}

export interface HostInspectPaths {
  passwd: string;
  group: string;
  sudoers: string;
  sudoersDir: string;
}

/** One admitted uid, resolved and judged. */
export interface UidInspection {
  uid: number;
  /** `null` when the uid has no `/etc/passwd` row (a deleted account). */
  account: HostAccount | null;
  /** Loud but non-fatal: root-equivalence, a sudoers rule, a missing account. */
  warnings: string[];
}

export type ReadText = (path: string) => string;
export type ListDir = (path: string) => string[];

const defaultRead: ReadText = (path) => readFileSync(path, "utf8");
const defaultListDir: ListDir = (path) => readdirSync(path);

/** Reads `path`, returning `""` when it does not exist (a host may have no file). */
function readOptional(read: ReadText, path: string): string {
  try {
    return read(path);
  } catch {
    return "";
  }
}

/**
 * Parses `/etc/passwd`; malformed rows are skipped, not fatal.
 *
 * Documented exception to the AGENTS.md validator rule: this is OS/external
 * file format parsing (`/etc/passwd`, `/etc/group`, sudoers), not a structured
 * DTO input — see also `clients/basic/src/sudo-gate/user.ts`.
 */
export function parsePasswd(text: string): HostAccount[] {
  const entries: HostAccount[] = [];
  for (const line of text.split("\n")) {
    if (line.trim() === "" || line.startsWith("#")) continue;
    const fields = line.split(":");
    const name = fields[0];
    const uid = Number.parseInt(fields[2] ?? "", 10);
    const gid = Number.parseInt(fields[3] ?? "", 10);
    if (
      name === undefined ||
      name === "" ||
      !Number.isSafeInteger(uid) ||
      !Number.isSafeInteger(gid)
    ) {
      continue;
    }
    entries.push({ name, uid, gid, groups: [] });
  }
  return entries;
}

/** One `/etc/group` row: `name:x:gid:member,member`. */
export interface GroupRow {
  name: string;
  gid: number;
  members: string[];
}

/** Parses `/etc/group`; malformed rows are skipped, not fatal. */
export function parseGroup(text: string): GroupRow[] {
  const rows: GroupRow[] = [];
  for (const line of text.split("\n")) {
    if (line.trim() === "" || line.startsWith("#")) continue;
    const fields = line.split(":");
    const name = fields[0];
    const gid = Number.parseInt(fields[2] ?? "", 10);
    if (name === undefined || name === "" || !Number.isSafeInteger(gid)) continue;
    rows.push({
      name,
      gid,
      members: (fields[3] ?? "")
        .split(",")
        .map((member) => member.trim())
        .filter((member) => member.length > 0),
    });
  }
  return rows;
}

/** Every group name an account belongs to: primary first, then supplementary. */
export function groupNamesOf(account: HostAccount, groups: GroupRow[]): string[] {
  const names: string[] = [];
  for (const group of groups) {
    if (group.gid === account.gid) names.push(group.name);
    if (group.members.includes(account.name) && !names.includes(group.name)) names.push(group.name);
  }
  return names;
}

/**
 * The sudoers subjects one line grants to, or `null` when the line grants to
 * nobody (a comment, a blank line, a `Defaults` line or a directive).
 */
function sudoersSubjects(line: string): string[] | null {
  const trimmed = line.trim();
  if (trimmed === "" || trimmed.startsWith("#") || trimmed.startsWith("@")) return null;
  if (/^Defaults([:@>!]|[\s]|$)/i.test(trimmed)) return null;
  const aliasMatch = /^User_Alias\s+([A-Za-z0-9_]+)\s*=\s*(.+)$/i.exec(trimmed);
  if (aliasMatch !== null) {
    return [`alias:${aliasMatch[1]}`, ...(aliasMatch[2] ?? "").split(",").map((s) => s.trim())];
  }
  const subject = trimmed.split(/\s+/)[0];
  return subject === undefined ? null : [subject];
}

/** True when one sudoers subject covers the account (mirror of the installer's rule). */
function subjectCovers(subject: string, account: HostAccount, aliases: Set<string>): boolean {
  const value = subject.trim();
  if (value === "*" || value.toUpperCase() === "ALL") return true;
  if (value === account.name) return true;
  if (value.startsWith("%%")) return false;
  if (value.startsWith("%:")) return account.groups.includes(value.slice(2));
  if (value.startsWith("%#")) return false;
  if (value.startsWith("%")) return account.groups.includes(value.slice(1));
  return aliases.has(value);
}

/** The first sudoers line in `text` that grants something to `account`, or `null`. */
export function findSudoersGrant(
  text: string,
  account: HostAccount,
  aliases: Set<string>,
  where: string,
): string | null {
  for (const line of text.split("\n")) {
    const subjects = sudoersSubjects(line);
    if (subjects === null) continue;
    const [head, ...members] = subjects;
    if (head?.startsWith("alias:")) {
      const aliasName = head.slice("alias:".length);
      if (members.some((member) => subjectCovers(member, account, new Set()))) {
        aliases.add(aliasName);
      }
      continue;
    }
    if (head !== undefined && subjectCovers(head, account, aliases)) {
      return `${where}: ${line.trim()}`;
    }
  }
  return null;
}

/**
 * Resolves each admitted uid and lists what looks wrong with it. Never throws:
 * `status` has to report the broken half of a host too.
 */
export function inspectAllowedUids(
  uids: readonly number[],
  paths: HostInspectPaths,
  seams: { read?: ReadText; listDir?: ListDir } = {},
): UidInspection[] {
  const read = seams.read ?? defaultRead;
  const listDir = seams.listDir ?? defaultListDir;

  const passwd = parsePasswd(readOptional(read, paths.passwd));
  const groups = parseGroup(readOptional(read, paths.group));

  return uids.map((uid) => {
    const entry = passwd.find((candidate) => candidate.uid === uid);
    if (entry === undefined) {
      return {
        uid,
        account: null,
        warnings: [
          `uid ${uid} has no account in ${paths.passwd}: the executor admits a uid nobody ` +
            "owns, which is a stale host.json entry (or an LDAP-backed account it cannot read).",
        ],
      };
    }

    const account: HostAccount = { ...entry, groups: groupNamesOf(entry, groups) };
    const warnings: string[] = [];

    for (const group of account.groups) {
      if ((PRIVILEGED_GROUPS as readonly string[]).includes(group)) {
        warnings.push(
          `${account.name} (uid ${account.uid}) is in the privileged group "${group}": the agent ` +
            "can already become root without the gate. Remove it (`gpasswd -d " +
            `${account.name} ${group}\`) so the gate stays the only path to root.`,
        );
      }
    }

    const aliases = new Set<string>();
    const grant =
      findSudoersGrant(readOptional(read, paths.sudoers), account, aliases, paths.sudoers) ??
      listDirSafe(listDir, paths.sudoersDir)
        .sort()
        .map((name) =>
          findSudoersGrant(
            readOptional(read, join(paths.sudoersDir, name)),
            account,
            aliases,
            join(paths.sudoersDir, name),
          ),
        )
        .find((found) => found !== null) ??
      null;
    if (grant !== null) {
      warnings.push(
        `${account.name} (uid ${account.uid}) has a sudoers rule — ${grant}. ` +
          "The gate is meant to be the only path to root on this host.",
      );
    }

    return { uid, account, warnings };
  });
}

/** A host with no `/etc/sudoers.d` is normal, not an error. */
function listDirSafe(listDir: ListDir, path: string): string[] {
  try {
    return listDir(path);
  } catch {
    return [];
  }
}
