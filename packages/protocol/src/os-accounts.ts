/**
 * Pure `/etc/passwd`, `/etc/group` and sudoers parsers — the SINGLE
 * implementation for the copies that used to live in
 * `clients/basic/src/sudo-gate/user.ts` and `clients/execd/src/host-inspect.ts`
 * (both packages already depend on `@muzzle/protocol` and must not link each
 * other, so the parsing lives here where neither can drift from the other).
 *
 * Documented AGENTS.md exception: this is OS/external file format parsing, not
 * structured DTO input — no decorator set describes the colon-separated system
 * format or the sudoers grammar. Malformed rows (empty name, non-integer
 * uid/gid) are skipped, not fatal.
 *
 * The sudoers half follows the forms sudo itself accepts and fails closed on
 * each one (the full rationale lives with the installer policy in
 * `clients/basic/src/sudo-gate/user.ts`): `\` line continuations, inline
 * comments that are not `#<id>` specs, comma-separated multi-subject user
 * lists, quoted and backslash-escaped subjects, numeric `#<uid>` / `%#<gid>`
 * specs, two-pass `User_Alias` resolution (aliases defined below their use,
 * nested, or in another scanned file all count; cycles terminate), and `!`
 * negation with sudo's last-match-wins verdict.
 *
 * Pure string processing — no Node imports — so any consumer (including the
 * browser console, should it ever preview these files) can share it. Exposed
 * as the `@muzzle/protocol/os-accounts` subpath.
 */

// --- host-policy constants (0.10.14 T44) -------------------------------------
// The privilege-escalation probe policy both client packages used to declare
// independently (clients/basic/src/sudo-gate and clients/execd must not link
// each other, so the policy lives here where neither can drift). Pure data —
// no Node imports — like the parsers below.

/** Candidate `sudo` binaries, in probe order, for becoming an allowed uid. */
export const SUDO_CANDIDATES = ["/usr/bin/sudo", "/bin/sudo"] as const;

/** Fallback candidates when `sudo` is absent (`runuser` needs no password). */
export const RUNUSER_CANDIDATES = [
  "/usr/sbin/runuser",
  "/sbin/runuser",
  "/usr/bin/runuser",
] as const;

/** Groups whose membership is root-equivalent on the platforms we support. */
export const PRIVILEGED_GROUPS = ["root", "sudo", "wheel", "admin"] as const;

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

/** Every group name the account belongs to: primary first, then supplementary. */
export function groupNamesOf(account: { name: string; gid: number }, groups: GroupRow[]): string[] {
  const names = new Set<string>();
  for (const group of groups) {
    if (group.gid === account.gid) names.add(group.name);
    if (group.members.includes(account.name)) names.add(group.name);
  }
  return [...names];
}

/**
 * Every gid the account holds: the passwd gid first, then the gid of every
 * `/etc/group` row that lists it as a member. Sudoers `%#<gid>` subjects are
 * matched against exactly this set.
 */
export function groupIdsOf(account: { name: string; gid: number }, groups: GroupRow[]): number[] {
  const ids = new Set<number>([account.gid]);
  for (const group of groups) {
    if (group.gid === account.gid || group.members.includes(account.name)) ids.add(group.gid);
  }
  return [...ids];
}

// --- the shared sudoers parser ---------------------------------------------------------

/**
 * The account facts the sudoers matcher needs — the projection both clients
 * build from their own account rows (the installer's `AgentUser` and the
 * executor's `HostAccount` both satisfy it structurally).
 */
export interface SudoersSubject {
  name: string;
  uid: number;
  /** Every group name the account belongs to (primary + supplementary). */
  groups: string[];
  /** Every gid the account holds (primary + supplementary), for `%#<gid>` rules. */
  gids: number[];
}

/**
 * sudoers continues a line that ends in a backslash: the newline and the
 * backslash are dropped and the next line is appended. An escaped `\\` is a
 * literal backslash and does *not* continue, hence the parity check.
 */
function endsWithContinuation(line: string): boolean {
  let backslashes = 0;
  for (let index = line.length - 1; index >= 0 && line[index] === "\\"; index--) backslashes++;
  return backslashes % 2 === 1;
}

/**
 * Truncates a line at sudo's inline comment: the first `#` that is unquoted,
 * unescaped and not the start of an id. `#<digits>` and `#-<digits>` are user
 * specs (the ID rule), so `#1001 …` and `%#1001 …` survive; a `#` inside a quoted
 * string or after a backslash is literal and survives too.
 */
function stripInlineComment(line: string): string {
  let quoted = false;
  for (let index = 0; index < line.length; index++) {
    const char = line[index] ?? "";
    if (char === "\\" && index + 1 < line.length) {
      index++;
      continue;
    }
    if (char === '"') {
      quoted = !quoted;
      continue;
    }
    if (char === "#" && !quoted && !/^#-?[0-9]/.test(line.slice(index))) {
      return line.slice(0, index);
    }
  }
  return line;
}

/**
 * Splits sudoers text into logical lines, joining `\` continuations so a rule
 * split across physical lines is still one rule.
 *
 * The join uses one space: sudo concatenates, but a space can only ever split a
 * subject that sudo would read as one invalid token (and a malformed rule grants
 * nothing), whereas fusing two tokens could hide a grant.
 */
function logicalLines(text: string): string[] {
  const physical = text.split("\n");
  const lines: string[] = [];
  let index = 0;
  while (index < physical.length) {
    // Strip the inline comment per physical line, before joining: in sudo the
    // comment runs to the end of its own line, so it must not swallow a `\`
    // continuation and the rule on the next line.
    let line: string = stripInlineComment(physical[index] ?? "");
    index++;
    while (endsWithContinuation(line)) {
      // `?? ""` keeps a dangling continuation at end of file: the rule is still
      // one logical line, which is what a fail-closed read wants.
      line = `${line.slice(0, -1)} ${stripInlineComment(physical[index] ?? "")}`;
      index++;
    }
    lines.push(line);
  }
  return lines;
}

/**
 * Lines that grant nothing on their own: `Defaults` settings and every
 * `*_Alias` definition (`User_Alias` is also collected separately). Comments and
 * include directives are filtered before this by their leading `#`/`@`.
 */
const NOT_A_RULE = /^(?:Defaults(?:[:@>!]|\s|$)|(?:User|Runas|Host|Cmnd)_Alias\s)/i;

/**
 * sudo's lexer defines an id as `#-?[0-9]+` and only treats `#` as a comment when
 * a non-digit (or `-` + non-digit) follows; `#include`/`#includedir` are
 * matched earlier as directives. So a line starting with `#<id>` is a user
 * spec, not a comment: `#1001 ALL=(ALL) ALL` grants uid 1001 and must refuse.
 */
const LINE_START_UID_SPEC = /^#-?[0-9]/;

/**
 * Splits `text` on a separator that sits outside double quotes and is not escaped:
 * `"a,b"` is one element, and `\,` is a literal character, not a split.
 */
function splitOutsideQuotes(text: string, separator: string): string[] {
  const parts: string[] = [];
  let current = "";
  let quoted = false;
  for (let index = 0; index < text.length; index++) {
    const char = text[index] ?? "";
    if (char === "\\" && index + 1 < text.length) {
      current += char + (text[index + 1] ?? "");
      index++;
      continue;
    }
    if (char === '"') quoted = !quoted;
    if (char === separator && !quoted) {
      parts.push(current);
      current = "";
      continue;
    }
    current += char;
  }
  parts.push(current);
  return parts;
}

/**
 * Where the user list of a rule ends. A double-quoted string is opaque —
 * whitespace and commas inside it belong to the subject, not to the list — and a
 * backslash escapes the next character, so `"bob smith"` and `ali\ ce` are single
 * subjects and neither the space nor the comma inside them ends or splits the
 * list.
 */
function userListEnd(trimmed: string): number {
  let quoted = false;
  let index = 0;
  while (index < trimmed.length) {
    const char = trimmed[index] ?? "";
    if (char === "\\" && index + 1 < trimmed.length) {
      index += 2;
      continue;
    }
    if (char === '"') {
      quoted = !quoted;
      index++;
      continue;
    }
    if (quoted || !/\s/.test(char)) {
      index++;
      continue;
    }
    let next = index;
    while (next < trimmed.length && /\s/.test(trimmed[next] ?? "")) next++;
    // A comma on either side of the run keeps the user list going: `alice,  bob`
    // is two subjects, not `alice` and a rule whose host is `bob`.
    if (trimmed[index - 1] === "," || trimmed[next] === ",") {
      index = next;
      continue;
    }
    // So does a token made only of `!`: sudo discards whitespace globally, so in
    // `! agent, ALL …` the `!` negates `agent` and the list runs on. The token is
    // delimited by whitespace or a comma (`alice,! ! agent`), and a token that
    // merely ends with `!` (`alice!`) is a name, not a negation run.
    let start = index;
    while (start > 0 && !/[\s,]/.test(trimmed[start - 1] ?? "")) start--;
    if (/^!+$/.test(trimmed.slice(start, index))) {
      index = next;
      continue;
    }
    return index;
  }
  return trimmed.length;
}

/**
 * The user list one sudoers rule grants to, empty when the line is a blank, a
 * comment, an include directive, a `Defaults` line or an alias definition.
 *
 * The list is comma-separated and may be split by whitespace, so it ends at the
 * first top-level whitespace run that is neither adjacent to a comma nor
 * preceded by a `!`-only token: `alice, bob ALL=…` names two subjects,
 * `alice,bob ALL=…` names the same two inside one token, and `! agent, ALL …`
 * keeps going past the `!`.
 */
function sudoersSubjects(line: string): string[] {
  const trimmed = line.trim();
  // `@` starts an include directive; `#` starts a comment unless an id follows.
  if (trimmed === "" || trimmed.startsWith("@")) return [];
  if (trimmed.startsWith("#") && !LINE_START_UID_SPEC.test(trimmed)) return [];
  if (NOT_A_RULE.test(trimmed)) return [];
  return splitOutsideQuotes(trimmed.slice(0, userListEnd(trimmed)), ",")
    .map((subject) => subject.trim())
    .filter((subject) => subject.length > 0);
}

/**
 * Strips sudo's string syntax from a subject: the quotes of `"…"` are syntax, not
 * part of the name (so `"agent"` names agent), and a backslash escapes the next
 * character (`ali\ ce` is the single name `ali ce`, `\!` a literal bang).
 */
function unquote(subject: string): string {
  const body =
    subject.length >= 2 && subject.startsWith('"') && subject.endsWith('"')
      ? subject.slice(1, -1)
      : subject;
  let out = "";
  for (let index = 0; index < body.length; index++) {
    const char = body[index] ?? "";
    if (char === "\\" && index + 1 < body.length) {
      out += body[index + 1] ?? "";
      index++;
      continue;
    }
    out += char;
  }
  return out;
}

/** A decimal sudoers id (`#1000`, `%#100`, and the signed `#-1`), or `null`. */
function numericId(text: string): number | null {
  if (!/^-?\d+$/.test(text)) return null;
  const id = Number.parseInt(text, 10);
  return Number.isSafeInteger(id) ? id : null;
}

/** Alias name → its member subjects, merged across every file that was scanned. */
export type UserAliasTable = Map<string, string[]>;

/**
 * Splits the right-hand side of a `User_Alias` line into its specs. sudo's
 * grammar is `User_Alias User_Alias_Spec (':' User_Alias_Spec)*`, so a `:` only
 * separates two specs when a `NAME =` follows it; the `:` of `%:group`, an
 * escaped `\:` and quoted text belong to the spec and never split.
 */
function aliasSpecs(rest: string): string[] {
  const specs: string[] = [];
  let current = "";
  let quoted = false;
  for (let index = 0; index < rest.length; index++) {
    const char = rest[index] ?? "";
    if (char === "\\" && index + 1 < rest.length) {
      current += char + (rest[index + 1] ?? "");
      index++;
      continue;
    }
    if (char === '"') quoted = !quoted;
    if (char === ":" && !quoted && /^\s*[A-Za-z0-9_]+\s*=/.test(rest.slice(index + 1))) {
      specs.push(current);
      current = "";
      continue;
    }
    current += char;
  }
  specs.push(current);
  return specs;
}

/**
 * Collects every `User_Alias` definition in `text` into `into`, unioning members
 * when a name is defined twice. A line may define several aliases, separated by
 * `:` (`User_Alias A = alice : B = agent`), and two passes are needed because
 * sudo accepts an alias used before it is defined, nesting, and a definition in
 * the main file used by a drop-in.
 */
export function collectUserAliases(text: string, into: UserAliasTable = new Map()): UserAliasTable {
  for (const line of logicalLines(text)) {
    const trimmed = line.trim();
    if (!/^User_Alias\s/i.test(trimmed)) continue;
    for (const spec of aliasSpecs(trimmed.replace(/^User_Alias\s/i, ""))) {
      const match = /^\s*([A-Za-z0-9_]+)\s*=\s*([\s\S]*)$/.exec(spec);
      if (match === null) continue;
      const name = match[1] ?? "";
      const members = splitOutsideQuotes(match[2] ?? "", ",")
        .map((member) => member.trim())
        .filter((member) => member.length > 0);
      into.set(name, [...(into.get(name) ?? []), ...members]);
    }
  }
  return into;
}

/** What a subject (or a whole list) says about the account: grant, refuse, or silent. */
type Verdict = "allow" | "deny" | "unspec";

/** One element of a user list: a subject plus the parity of its leading `!`s. */
interface SubjectSpec {
  negated: boolean;
  value: string;
}

/**
 * Parses `!` polarity. sudo's lexer throws whitespace away globally, so the bangs
 * may sit apart from each other and from the subject (`! agent`, `! ! agent`,
 * `!agent` are the same token stream); the parity of the bang count is the
 * polarity, so `!!x` allows `x` and `!x` denies it (XOR).
 */
function parseSpec(subject: string): SubjectSpec {
  const match = /^((?:!\s*)+)(.+)$/.exec(subject.trim());
  if (match === null) return { negated: false, value: subject.trim() };
  const bangs = (match[1] ?? "").split("!").length - 1;
  return { negated: bangs % 2 === 1, value: (match[2] ?? "").trim() };
}

/** Applies one `!` (or none) to a verdict: allow<->deny, unspec stays unspec. */
function flip(negated: boolean, verdict: Verdict): Verdict {
  if (verdict === "unspec" || !negated) return verdict;
  return verdict === "allow" ? "deny" : "allow";
}

/**
 * The verdict of a subject list — a rule's user list, or an alias's member list.
 * sudo's `userlist_matches()` walks the list and keeps the LAST matching item's
 * verdict, so `!agent, ALL` allows agent (ALL is last) while `ALL, !agent`
 * denies her; a list where nothing matches is `unspec`.
 */
function specListVerdict(
  specs: string[],
  user: SudoersSubject,
  aliases: UserAliasTable,
  visiting: Set<string>,
): Verdict {
  let verdict: Verdict = "unspec";
  for (const raw of specs) {
    const spec = parseSpec(raw);
    if (spec.value === "") continue;
    const matched = flip(spec.negated, subjectVerdict(spec.value, user, aliases, visiting));
    if (matched !== "unspec") verdict = matched;
  }
  return verdict;
}

/**
 * The verdict of an alias: its member list under the same last-match-wins rule.
 * A `deny` is a real verdict — `!A` on an alias that denies the account flips it
 * to allow — so it must not be collapsed into "does not match". Cycles contribute
 * `unspec`, which terminates the recursion.
 */
function aliasVerdict(
  name: string,
  user: SudoersSubject,
  aliases: UserAliasTable,
  visiting: Set<string>,
): Verdict {
  const members = aliases.get(name);
  if (members === undefined) return "unspec";
  if (visiting.has(name)) return "unspec";
  visiting.add(name);
  const verdict = specListVerdict(members, user, aliases, visiting);
  visiting.delete(name);
  return verdict;
}

/**
 * The verdict of one sudoers subject, ignoring the `!`s that may wrap it: `ALL`,
 * the bare name, a numeric `#<uid>` / `%#<gid>` spec, `%<group>` / `%:<group>`,
 * or an alias — directly or through nesting. `unspec` when it does not match.
 */
function subjectVerdict(
  subject: string,
  user: SudoersSubject,
  aliases: UserAliasTable,
  visiting: Set<string>,
): Verdict {
  // Quotes and backslash escapes are syntax, not part of the name: `"agent"`,
  // `"#1001"` and `ali\ ce` name agent, uid 1001 and `ali ce` respectively.
  const value = unquote(subject.trim());
  if (value === "*" || value.toUpperCase() === "ALL") return "allow";
  if (value === user.name) return "allow";
  // `#<uid>`: a user spec. A `#` is a comment only when no id follows it, which
  // the line-start check already decided; inside a list it is always a spec.
  if (value.startsWith("#")) {
    const uid = numericId(value.slice(1));
    return uid !== null && uid === user.uid ? "allow" : "unspec";
  }
  if (value.startsWith("%%")) return "unspec";
  if (value.startsWith("%#")) {
    const gid = numericId(value.slice(2));
    return gid !== null && user.gids.includes(gid) ? "allow" : "unspec";
  }
  if (value.startsWith("%:")) return user.groups.includes(value.slice(2)) ? "allow" : "unspec";
  if (value.startsWith("%")) return user.groups.includes(value.slice(1)) ? "allow" : "unspec";
  return aliasVerdict(value, user, aliases, visiting);
}

/**
 * The first sudoers rule in `text` that grants something to `user`, or `null`.
 * `aliases` must already hold every `User_Alias` definition that applies — see
 * {@link collectUserAliases}; scan every source (the main file and each
 * drop-in) into one table BEFORE calling this, so an alias defined in one file
 * and used in another still resolves.
 */
export function findSudoersGrant(
  text: string,
  user: SudoersSubject,
  aliases: UserAliasTable,
  where: string,
): string | null {
  for (const line of logicalLines(text)) {
    const subjects = sudoersSubjects(line);
    if (subjects.length === 0) continue;
    if (specListVerdict(subjects, user, aliases, new Set()) === "allow") {
      return `${where}: ${line.trim()}`;
    }
  }
  return null;
}
