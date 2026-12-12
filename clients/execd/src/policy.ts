import { createHash } from "node:crypto";
import { basename } from "node:path";
import { SUDO_REQUEST_LIMITS } from "@muzzle/protocol/sudo";
import { type ConfigLoadOptions, readRootOwnedConfigFile } from "./config";

/**
 * The local sudo policy (`/etc/muzzle/sudo-policy.json`): the hard ceiling a
 * Hub-signed grant can only narrow, never widen (§2.3 of the Phase 2 plan).
 *
 * Unlike `config.ts` — where a broken file stops the executor — nothing here
 * throws: the executor must boot and serve even with a missing, corrupt or
 * world-writable policy, answering `policy_unavailable` (deny-all) until the
 * operator fixes the file. Every failure degrades to the fail-closed shape
 * `{ policyHash: null, allowedExclaves: [], profiles: [], error }`; a
 * healthy policy loads with its hash and `error: null`. The hash covers the
 * exact bytes on disk (`sha256(rawBytes)`), so the exclave postures attest to
 * the file as written, not to a re-serialisation of it.
 */

/** One positional argv rule: exactly one of `literal`, `enum` or `regex`. */
export interface SudoArgRule {
  literal?: string;
  enum?: string[];
  regex?: string;
}

/** One allowed command: what the runner may execute, and under which bounds. */
export interface SudoProfile {
  name: string;
  execPath: string;
  argv: SudoArgRule[];
  rest?: { regex: string; maxItems: number; allowLeadingDash?: boolean };
  allowedCwd: string[];
  runAsUid: number;
  runAsGid: number;
  /**
   * Extra environment for the command. NOT for secrets (F22): the runner
   * passes them through `--setenv=` on the systemd-run wrapper's
   * world-readable cmdline (ps/journald), and the scope unit rejects
   * `EnvironmentFile=`, so there is no private channel to hide values in.
   */
  env: Record<string, string>;
  maxTimeoutMs: number;
  maxOutputBytes: number;
}

/**
 * The loaded policy. `policyHash: null` together with `profiles: []` and a
 * non-null `error` is the deny-all shape. `allowedExclaves` is always an
 * array: an omitted field loads as `[]` (deny-all); a written list is the
 * only way to permit an exclave.
 */
export interface LoadedPolicy {
  policyHash: string | null;
  /** Always explicit: an omitted field loads as `[]` (deny-all), never "any". */
  allowedExclaves: string[];
  profiles: SudoProfile[];
  error: string | null;
}

const PROFILE_NAME_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const ENV_KEY_RE = /^[A-Z_][A-Z0-9_]*$/;

const MAX_PATH_LENGTH = 1024;
/** Literal/enum rule strings: one argv entry, so no NUL/newline/CR. */
const MAX_RULE_TEXT_LENGTH = 1024;
const MAX_ENV_VALUE_LENGTH = 4096;
// Timeout/output bounds shared with the Hub-side wire limits
// (`SUDO_REQUEST_LIMITS`); the policy file may only narrow them.
const MIN_TIMEOUT_MS = SUDO_REQUEST_LIMITS.minTimeoutMs;
const MAX_TIMEOUT_MS = SUDO_REQUEST_LIMITS.maxTimeoutMs;
/** Policy-only floor, not a wire limit: a profile must allow at least 1 KiB of output. */
const MIN_OUTPUT_BYTES = 1_024;
const MAX_OUTPUT_BYTES = SUDO_REQUEST_LIMITS.maxOutputBytes;
const MAX_REST_ITEMS = 128;

/** Env keys the dynamic loader would otherwise act on (or re-execute through). */
// PATH/HOME/LANG are set by the runner itself; letting a profile override
// them would silently re-point command lookup or the child's home. LD_* is
// banned by prefix below (loader injection).
const FORBIDDEN_ENV_KEYS = new Set([
  "BASH_ENV",
  "ENV",
  "PYTHONPATH",
  "PYTHONHOME",
  "PATH",
  "HOME",
  "LANG",
]);

/**
 * Basenames that can never be a sudo binary: shells and interpreters that
 * turn a fixed argv into an arbitrary program (`-c`), privilege wrappers that
 * re-execute (`env`, `sudo`, `su`, `doas`) and context movers that relocate
 * the whole world (`chroot`, `nsenter`, `unshare`). Compared
 * case-insensitively; `allowUnsafeInterpreter: true` lifts it per profile,
 * but v1 never sets it.
 */
const INTERPRETER_DENYLIST: ReadonlySet<string> = new Set([
  "sh",
  "bash",
  "dash",
  "zsh",
  "ksh",
  "fish",
  "python",
  "python2",
  "python3",
  "perl",
  "ruby",
  "node",
  "nodejs",
  "bun",
  "deno",
  "env",
  "sudo",
  "su",
  "doas",
  "chroot",
  "nsenter",
  "unshare",
]);

/** One violation of the policy schema; `loadSudoPolicy` turns it into deny-all. */
class PolicySchemaError extends Error {}

function fail(message: string): never {
  throw new PolicySchemaError(message);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** An absolute path without a `..` segment — the shape `execPath` must have. */
function isAbsolutePathWithoutDotDot(value: string): boolean {
  return value.startsWith("/") && !value.split("/").includes("..");
}

function requireInt(
  record: Record<string, unknown>,
  where: string,
  field: string,
  min: number,
  max: number,
): number {
  const value = record[field];
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min || value > max) {
    fail(`${where}.${field} must be a whole number between ${min} and ${max}.`);
  }
  return value;
}

function requireNonNegativeInt(
  record: Record<string, unknown>,
  where: string,
  field: string,
): number {
  const value = record[field];
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    fail(`${where}.${field} must be a whole number >= 0.`);
  }
  return value;
}

/** A literal/enum string: single-line, at most 1024 chars. */
function requireRuleText(value: unknown, where: string): string {
  if (
    typeof value !== "string" ||
    value.includes("\0") ||
    value.includes("\n") ||
    value.includes("\r") ||
    value.length > MAX_RULE_TEXT_LENGTH
  ) {
    fail(
      `${where} must be a string of at most ${MAX_RULE_TEXT_LENGTH} chars ` +
        `without NUL, newline or CR.`,
    );
  }
  return value;
}

/**
 * An anchored regex: must start with `^` and end with `$` so a match is a
 * full match (matching is `exec` + `match[0] === arg`, which only means
 * something when the pattern spans the whole string), and must compile.
 */
function requireAnchoredRegex(value: unknown, where: string): string {
  if (
    typeof value !== "string" ||
    !value.startsWith("^") ||
    !value.endsWith("$") ||
    value.includes("\0")
  ) {
    fail(`${where} must be a string starting with "^" and ending with "$" without NUL.`);
  }
  try {
    new RegExp(value);
  } catch {
    fail(`${where} is not a compilable regular expression.`);
  }
  return value;
}

// --- schema parsing -------------------------------------------------------------------

function parseAllowedExclaves(record: Record<string, unknown>, path: string): string[] {
  const value = record.allowedExclaves;
  // Fail closed: a policy that never names its exclaves gates nothing. The
  // Helm/UI examples always write the list, so omission is an operator bug.
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    fail(`${path}: allowedExclaves must be an array of non-empty strings.`);
  }
  const exclaves: string[] = [];
  const seen = new Set<string>();
  for (const entry of value as unknown[]) {
    if (typeof entry !== "string" || entry.length === 0) {
      fail(`${path}: allowedExclaves must be an array of non-empty strings.`);
    }
    if (seen.has(entry)) {
      fail(`${path}: allowedExclaves contains the duplicate "${entry}".`);
    }
    seen.add(entry);
    exclaves.push(entry);
  }
  // `[]` is valid and stays `[]`: an explicit deny-all scope, not a missing one.
  return exclaves;
}

function parseArgvRule(raw: unknown, where: string): SudoArgRule {
  if (!isObject(raw)) fail(`${where} must be an object.`);
  const hasLiteral = raw.literal !== undefined;
  const hasEnum = raw.enum !== undefined;
  const hasRegex = raw.regex !== undefined;
  const kinds = Number(hasLiteral) + Number(hasEnum) + Number(hasRegex);
  if (kinds !== 1) {
    fail(`${where} must carry exactly one of "literal", "enum" or "regex".`);
  }
  if (hasLiteral) return { literal: requireRuleText(raw.literal, `${where}.literal`) };
  if (hasEnum) {
    const value = raw.enum;
    if (!Array.isArray(value) || value.length === 0) {
      fail(`${where}.enum must be a non-empty array of strings.`);
    }
    return { enum: (value as unknown[]).map((entry) => requireRuleText(entry, `${where}.enum`)) };
  }
  return { regex: requireAnchoredRegex(raw.regex, `${where}.regex`) };
}

function parseArgvRules(raw: unknown, where: string): SudoArgRule[] {
  if (!Array.isArray(raw)) fail(`${where}.argv must be an array of rules.`);
  const rules: SudoArgRule[] = [];
  for (const [ruleIndex, entry] of (raw as unknown[]).entries()) {
    rules.push(parseArgvRule(entry, `${where}.argv[${ruleIndex}]`));
  }
  return rules;
}

function parseRest(
  raw: unknown,
  path: string,
  index: number,
): { regex: string; maxItems: number; allowLeadingDash?: boolean } | undefined {
  if (raw === undefined) return undefined;
  const where = `${path}: profiles[${index}].rest`;
  if (!isObject(raw)) fail(`${where} must be an object.`);
  const allowLeadingDash = raw.allowLeadingDash;
  if (allowLeadingDash !== undefined && typeof allowLeadingDash !== "boolean") {
    fail(`${where}.allowLeadingDash must be a boolean.`);
  }
  return {
    regex: requireAnchoredRegex(raw.regex, `${where}.regex`),
    maxItems: requireInt(raw, where, "maxItems", 1, MAX_REST_ITEMS),
    ...(allowLeadingDash === true ? { allowLeadingDash: true } : {}),
  };
}

/**
 * `allowedCwd` defaults to `["/"]`, which — because matching is an exact
 * string membership test — permits exactly `cwd = "/"`, not "anywhere".
 * When present it must be a non-empty array of absolute paths.
 */
function parseAllowedCwd(raw: unknown, path: string, index: number): string[] {
  if (raw === undefined) return ["/"];
  const where = `${path}: profiles[${index}].allowedCwd`;
  if (!Array.isArray(raw) || raw.length === 0) {
    fail(`${where} must be a non-empty array of absolute paths.`);
  }
  const cwds: string[] = [];
  for (const entry of raw as unknown[]) {
    if (typeof entry !== "string" || !isAbsolutePathWithoutDotDot(entry)) {
      fail(`${where} entries must be absolute paths without "..".`);
    }
    cwds.push(entry);
  }
  return cwds;
}

function parseEnv(raw: unknown, path: string, index: number): Record<string, string> {
  const where = `${path}: profiles[${index}].env`;
  if (!isObject(raw)) fail(`${where} must be an object of strings.`);
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (!ENV_KEY_RE.test(key)) {
      fail(`${where} key "${key}" must match ${ENV_KEY_RE.source}.`);
    }
    if (FORBIDDEN_ENV_KEYS.has(key) || key.startsWith("LD_")) {
      fail(`${where} key "${key}" is forbidden (the loader must not be steerable).`);
    }
    if (typeof value !== "string" || value.length > MAX_ENV_VALUE_LENGTH) {
      fail(`${where}["${key}"] must be a string of at most ${MAX_ENV_VALUE_LENGTH} chars.`);
    }
    env[key] = value;
  }
  return env;
}

function parseProfile(raw: unknown, path: string, index: number): SudoProfile {
  const where = `${path}: profiles[${index}]`;
  if (!isObject(raw)) fail(`${where} must be an object.`);

  const name = raw.name;
  if (typeof name !== "string" || !PROFILE_NAME_RE.test(name)) {
    fail(`${where}.name must be 1..64 chars of letters, digits, ".", "_" or "-".`);
  }

  const execPathValue = raw.execPath;
  if (
    typeof execPathValue !== "string" ||
    !isAbsolutePathWithoutDotDot(execPathValue) ||
    execPathValue.length > MAX_PATH_LENGTH
  ) {
    fail(
      `${where}.execPath must be an absolute path without ".." of at most ${MAX_PATH_LENGTH} chars.`,
    );
  }

  const allowUnsafeInterpreter = raw.allowUnsafeInterpreter;
  if (allowUnsafeInterpreter !== undefined && typeof allowUnsafeInterpreter !== "boolean") {
    fail(`${where}.allowUnsafeInterpreter must be a boolean.`);
  }
  if (
    allowUnsafeInterpreter !== true &&
    INTERPRETER_DENYLIST.has(basename(execPathValue).toLowerCase())
  ) {
    fail(
      `${where}.execPath "${execPathValue}" is a denied interpreter/shell ` +
        `(set allowUnsafeInterpreter to lift the denylist; unused in v1).`,
    );
  }

  const argv = parseArgvRules(raw.argv, where);
  const rest = parseRest(raw.rest, path, index);
  const allowedCwd = parseAllowedCwd(raw.allowedCwd, path, index);
  const runAsUid = requireNonNegativeInt(raw, where, "runAsUid");
  const runAsGid = requireNonNegativeInt(raw, where, "runAsGid");
  const env = parseEnv(raw.env, path, index);
  const maxTimeoutMs = requireInt(raw, where, "maxTimeoutMs", MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
  const maxOutputBytes = requireInt(
    raw,
    where,
    "maxOutputBytes",
    MIN_OUTPUT_BYTES,
    MAX_OUTPUT_BYTES,
  );

  return {
    name,
    execPath: execPathValue,
    argv,
    ...(rest !== undefined ? { rest } : {}),
    allowedCwd,
    runAsUid,
    runAsGid,
    env,
    maxTimeoutMs,
    maxOutputBytes,
  };
}

function parseProfiles(record: Record<string, unknown>, path: string): SudoProfile[] {
  const raw = record.profiles;
  if (!Array.isArray(raw)) fail(`${path}: profiles must be an array.`);
  const profiles: SudoProfile[] = [];
  const names = new Set<string>();
  for (const [index, entry] of (raw as unknown[]).entries()) {
    const profile = parseProfile(entry, path, index);
    if (names.has(profile.name)) {
      fail(`${path}: duplicate profile name "${profile.name}".`);
    }
    names.add(profile.name);
    profiles.push(profile);
  }
  return profiles;
}

// --- public API -------------------------------------------------------------------------

/**
 * Loads `/etc/muzzle/sudo-policy.json`. Never throws: a missing file, broken
 * JSON, bad permissions or any schema violation all collapse into the same
 * deny-all shape with a short `error` for journald. A healthy policy returns
 * `policyHash = sha256(rawBytes)` and `error: null`.
 */
export function loadSudoPolicy(path: string, options?: ConfigLoadOptions): LoadedPolicy {
  try {
    // O_NOFOLLOW + fstat on the read descriptor (F09), and the hash must
    // cover the exact bytes on disk, so read the buffer once and parse from
    // it — never re-serialise for hashing.
    const raw = readRootOwnedConfigFile(path, options?.enforcePermissions ?? true);
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw.toString("utf8"));
    } catch {
      fail(`${path} is not valid JSON.`);
    }
    if (!isObject(parsed)) fail(`${path} must contain a JSON object.`);
    if (parsed.v !== 1) fail(`${path}: v must be 1.`);

    const allowedExclaves = parseAllowedExclaves(parsed, path);
    const profiles = parseProfiles(parsed, path);
    return {
      policyHash: createHash("sha256").update(raw).digest("hex"),
      allowedExclaves,
      profiles,
      error: null,
    };
  } catch (error) {
    return {
      policyHash: null,
      allowedExclaves: [],
      profiles: [],
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

/** A full match: `exec` must consume the whole argument, not a fragment. */
/** Compiled once per pattern: matching runs in the root daemon on agent input. */
const REGEX_CACHE = new Map<string, RegExp>();

function compiledRegex(source: string): RegExp {
  const cached = REGEX_CACHE.get(source);
  if (cached !== undefined) return cached;
  const compiled = new RegExp(source);
  REGEX_CACHE.set(source, compiled);
  return compiled;
}

function matchesFullRegex(regex: string, value: string): boolean {
  const match = compiledRegex(regex).exec(value);
  return match !== null && match[0] === value;
}

function matchesArgRule(rule: SudoArgRule, arg: string): boolean {
  if (rule.literal !== undefined) return arg === rule.literal;
  if (rule.enum !== undefined) return rule.enum.includes(arg);
  return matchesFullRegex(rule.regex ?? "", arg);
}

function matchesArgv(profile: SudoProfile, argv: string[]): boolean {
  const rules = profile.argv;
  const rest = profile.rest;
  if (rest === undefined) {
    // Without `rest` the argv must be exactly as long as the rule list: a
    // wildcard tail would let e.g. `apt -o APT::Update::Pre-Invoke=...` smuggle
    // an arbitrary option past a fixed rule.
    if (argv.length !== rules.length) return false;
  } else if (argv.length < rules.length) {
    return false;
  }
  for (const [index, rule] of rules.entries()) {
    const arg = argv[index];
    if (arg === undefined || !matchesArgRule(rule, arg)) return false;
  }
  if (rest === undefined) return true;
  // The tail (possibly empty) is matched entry by entry, fully, within the cap.
  const tail = argv.slice(rules.length);
  if (tail.length > rest.maxItems) return false;
  for (const entry of tail) {
    // Options are where argument-injection lives (`apt -o ...Pre-Invoke=...`):
    // a wildcard tail must not smuggle them unless the profile opts in.
    if (rest.allowLeadingDash !== true && entry.startsWith("-")) return false;
    if (!matchesFullRegex(rest.regex, entry)) return false;
  }
  return true;
}

/**
 * The first profile the request satisfies, in file order — or `null`. When
 * `request.profile` is given, only that named profile is considered: a named
 * profile that fails its checks denies instead of falling through to another
 * match (the grant pinned the name, so the name must hold).
 */
export function selectProfile(
  policy: LoadedPolicy,
  request: { execPath: string; argv: string[]; cwd: string; profile?: string },
): SudoProfile | null {
  for (const profile of policy.profiles) {
    if (request.profile !== undefined && profile.name !== request.profile) continue;
    if (profile.execPath !== request.execPath) continue;
    if (!matchesArgv(profile, request.argv)) continue;
    if (!profile.allowedCwd.includes(request.cwd)) continue;
    return profile;
  }
  return null;
}
