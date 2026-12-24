/**
 * Pure `/etc/passwd` and `/etc/group` row parsers — the SINGLE implementation
 * for the copies that used to live in `clients/basic/src/sudo-gate/user.ts`
 * and `clients/execd/src/host-inspect.ts` (both packages already depend on
 * `@muzzle/protocol` and must not link each other).
 *
 * Documented AGENTS.md exception: this is OS/external file format parsing, not
 * structured DTO input — no decorator set describes the colon-separated system
 * format. Malformed rows (empty name, non-integer uid/gid) are skipped, not
 * fatal; the stricter of the two former copies wins, so a row with an empty
 * name is malformed everywhere.
 *
 * Pure string processing — no Node imports — so any consumer (including the
 * browser console, should it ever preview these files) can share it. Exposed
 * as the `@muzzle/protocol/os-accounts` subpath.
 */

/** One `/etc/passwd` row, in field order: `name:passwd:uid:gid:gecos:home:shell`. */
export interface PasswdRow {
  name: string;
  uid: number;
  gid: number;
  home: string;
  shell: string;
}

/** One `/etc/group` row: `name:passwd:gid:member,member`. */
export interface GroupRow {
  name: string;
  gid: number;
  members: string[];
}

/** Parses `/etc/passwd`; malformed rows are skipped, not fatal. */
export function parsePasswdRows(text: string): PasswdRow[] {
  const rows: PasswdRow[] = [];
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
    rows.push({ name, uid, gid, home: fields[5] ?? "", shell: fields[6] ?? "" });
  }
  return rows;
}

/** Parses `/etc/group`; malformed rows are skipped, not fatal. */
export function parseGroupRows(text: string): GroupRow[] {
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
