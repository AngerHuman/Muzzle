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
 * The parser follows the forms sudoers actually accepts, and fails closed on
 * each one:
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
 * no decorator set describes the colon-separated system format.
 */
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
 * Every gid the account holds: the passwd gid first, then the gid of every
 * `/etc/group` row that lists it as a member. Sudoers `%#<gid>` subjects are
 * matched against exactly this set.
 */
export function groupIdsOf(user: PasswdEntry, groups: GroupEntry[]): number[] {
  const ids = new Set<number>([user.gid]);
  for (const group of groups) {
    if (group.gid === user.gid || group.members.includes(user.name)) ids.add(group.gid);
  }
  return [...ids];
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
  user: AgentUser,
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
  user: AgentUser,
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
  user: AgentUser,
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
 * {@link collectUserAliases}.
 */
export function findSudoersGrant(
  text: string,
  user: AgentUser,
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
