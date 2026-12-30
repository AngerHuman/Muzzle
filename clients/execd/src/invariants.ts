/**
 * The invariants the executor applies to *every* command it is asked to run,
 * regardless of who signed the grant. The allow-all channel has no policy file
 * and no profiles, so these are the only command-shape rules left — and they
 * are **sanity guards, not a security boundary**:
 *
 * - the interpreter denylist stops the obvious "run a shell, then do anything"
 *   foot-gun and keeps a `sudo_exec` call legible in the audit trail. It is
 *   trivially bypassable (`/bin/busybox sh`, a compiled wrapper, `awk`'s
 *   `system()`); it must never be described or reasoned about as a sandbox.
 * - the environment rules keep the dynamic loader from being steerable, which
 *   matters because the runner builds the child env itself (`PATH`/`HOME`/
 *   `LANG` only).
 *
 * The actual boundary is elsewhere and unchanged: a Hub-signed one-shot grant,
 * the pinned grant keys, the caller uid from `SO_PEERCRED`, a root-owned
 * non-writable binary with its whole directory chain root-owned, and a sha256
 * re-check between `prepare` and `exec`. An operator who wants to restrict what
 * can run must say so at the Hub (future risk scoring), not here.
 *
 * Moved out of the deleted `policy.ts` so the guards survive the policy file
 * they used to be parsed from.
 */

import { basename } from "node:path";
import { isAbsolutePath } from "@muzzle/validator";

/** The one PATH the executor resolves through — never `process.env.PATH`. */
export const FIXED_PATH = "/usr/sbin:/usr/bin:/sbin:/bin";

const MAX_PATH_LENGTH = 1024;

/**
 * Basenames the executor refuses to run: shells and interpreters that turn a
 * fixed argv into an arbitrary program (`-c`), privilege wrappers that
 * re-execute (`env`, `sudo`, `su`, `doas`) and context movers that relocate the
 * whole world (`chroot`, `nsenter`, `unshare`).
 *
 * A sanity guard, NOT a security boundary — see the module comment. Compared
 * case-insensitively against the resolved binary's basename, so
 * `/usr/bin/python3.12` and `/bin/DASH` are both caught.
 */
export const INTERPRETER_DENYLIST: ReadonlySet<string> = new Set([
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

/**
 * Env keys that must never reach a privileged child. They either re-execute an
 * arbitrary file (`BASH_ENV`, `ENV`), re-point an interpreter's import path
 * (`PYTHON*`), or steer libc's own resolution (`GCONV_PATH`, `LOCPATH`).
 * `LD_*` is the same hazard and is banned by prefix in `isForbiddenEnvKey`.
 */
export const FORBIDDEN_ENV_KEYS: ReadonlySet<string> = new Set([
  "BASH_ENV",
  "ENV",
  "PYTHONPATH",
  "PYTHONHOME",
  "GCONV_PATH",
  "LOCPATH",
]);

/**
 * The three keys the runner always sets itself. Nothing else may provide them
 * (a caller-supplied `PATH` would re-point command lookup), which is why they
 * are listed here next to — but separate from — the forbidden set: the runner
 * legitimately emits them, an input never may.
 */
export const RUNNER_OWNED_ENV_KEYS: ReadonlySet<string> = new Set(["PATH", "HOME", "LANG"]);

/** One violated invariant; callers map it onto their own error vocabulary. */
export class InvariantError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvariantError";
  }
}

/**
 * A trailing version suffix: `python3.12` -> stem `python`, `node20` ->
 * `node`, `perl5.36` -> `perl`. 0.10.4 T12: versioned interpreters must not
 * bypass the denylist after `realpathSync` (the resolved binary keeps its
 * versioned name), so the stem is checked too.
 */
const VERSIONED_SUFFIX_RE = /^(.+?)[0-9]+(?:\.[0-9]+)*$/;

/** True when `name` is a denied interpreter/systemd-unsafe basename. */
export function isInterpreterBasename(name: string): boolean {
  const lower = name.toLowerCase();
  if (INTERPRETER_DENYLIST.has(lower)) return true;
  const versioned = VERSIONED_SUFFIX_RE.exec(lower);
  return versioned !== null && INTERPRETER_DENYLIST.has(versioned[1] as string);
}

/**
 * Refuses a resolved binary whose basename is on the denylist. `execPath` is
 * expected to be the `realpathSync`'d path, so a symlink cannot smuggle a shell
 * in under a different name.
 */
export function assertNotInterpreter(execPath: string): void {
  if (isInterpreterBasename(basename(execPath))) {
    throw new InvariantError(
      `\`${execPath}\` is on the executor's interpreter/shell denylist ` +
        "(a sanity guard, not a security boundary).",
    );
  }
}

/** An absolute path without a `..` segment, within the executor's path cap. */
export function isAbsolutePathWithoutDotDot(value: string): boolean {
  return value.length <= MAX_PATH_LENGTH && isAbsolutePath(value);
}

/** True when `key` would let the caller steer the loader or the lookup path. */
export function isForbiddenEnvKey(key: string): boolean {
  return FORBIDDEN_ENV_KEYS.has(key) || key.startsWith("LD_");
}

/**
 * Refuses an environment that could steer the dynamic loader or re-execute an
 * arbitrary file. The runner builds the child env itself (`PATH`/`HOME`/`LANG`
 * only), so a violation here is a bug in the runner (or a future feature that
 * forgot this guard), not caller input — which is exactly why it is asserted
 * rather than filtered.
 */
export function assertSafeEnv(env: Record<string, string>): void {
  for (const key of Object.keys(env)) {
    if (isForbiddenEnvKey(key)) {
      throw new InvariantError(
        `Environment key \`${key}\` is reserved: the executor never passes LD_*, ` +
          "BASH_ENV/ENV or an interpreter import path to a privileged child.",
      );
    }
  }
}

/** True when the text carries a NUL, which no argv/path may. */
export function hasNul(value: string): boolean {
  return value.includes("\0");
}
