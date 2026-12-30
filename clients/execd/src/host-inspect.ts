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
 * that cannot run on a misconfigured host is useless. The parsing is NOT a
 * local copy: both packages import the single shared implementation from
 * `@muzzle/protocol/os-accounts` (they must not link each other), so the
 * executor sees exactly the sudoers forms the installer refuses — line
 * continuations, quoted and escaped subjects, comma-separated user lists,
 * `#<uid>`/`%#<gid>` numeric specs, bang-negation with last-match-wins, and
 * `User_Alias` resolution across the main file and every drop-in.
 *
 * Everything here is best-effort and non-fatal: a missing file, an unparseable
 * row or an unreachable LDAP-backed user simply produces no verdict.
 */

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  collectUserAliases,
  findSudoersGrant,
  type GroupRow,
  groupIdsOf,
  groupNamesOf,
  PRIVILEGED_GROUPS,
  parseGroupRows,
  parsePasswdRows,
  type SudoersSubject,
  type UserAliasTable,
} from "@muzzle/protocol/os-accounts";

// Root-equivalent groups are the shared host policy in
// `@muzzle/protocol/os-accounts` (0.10.14 T44), re-exported for the callers
// that read them from this module.
export { groupNamesOf, PRIVILEGED_GROUPS };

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
 * DTO input. The parsing itself is the shared @muzzle/protocol/os-accounts
 * implementation (also used by clients/basic), so the two packages cannot
 * drift; the executor's `HostAccount` projection adds the empty `groups` list
 * the report fills in later.
 */
export function parsePasswd(text: string): HostAccount[] {
  return parsePasswdRows(text).map((row) => ({
    name: row.name,
    uid: row.uid,
    gid: row.gid,
    groups: [],
  }));
}

/** One `/etc/group` row: `name:x:gid:member,member` — the shared os-accounts shape. */
export type { GroupRow };

/** Parses `/etc/group`; malformed rows are skipped, not fatal (the shared os-accounts parser). */
export function parseGroup(text: string): GroupRow[] {
  return parseGroupRows(text);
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

  // Every sudoers source, read up front: an alias defined in the main file may
  // be used by a drop-in (and vice versa), so all definitions are collected
  // into one table before any grant is looked up — the same two-pass rule the
  // installer applies.
  const sources = [
    { path: paths.sudoers, text: readOptional(read, paths.sudoers) },
    ...listDirSafe(listDir, paths.sudoersDir)
      .sort()
      .map((name) => {
        const path = join(paths.sudoersDir, name);
        return { path, text: readOptional(read, path) };
      }),
  ];
  const aliases: UserAliasTable = new Map();
  for (const source of sources) collectUserAliases(source.text, aliases);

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

    // The shared matcher's projection: the report shape stays HostAccount, the
    // gid set rides along for the `%#<gid>` subjects only.
    const subject: SudoersSubject = {
      name: account.name,
      uid: account.uid,
      groups: account.groups,
      gids: groupIdsOf(entry, groups),
    };
    const grant =
      sources
        .map((source) => findSudoersGrant(source.text, subject, aliases, source.path))
        .find((found) => found !== null) ?? null;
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
