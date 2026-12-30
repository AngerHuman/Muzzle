import { createHash, timingSafeEqual } from "node:crypto";
import { existsSync, lstatSync, realpathSync, type Stats, statSync } from "node:fs";
import { dirname } from "node:path";
import { sha256File as sha256FileShared } from "@muzzle/node-kit/fs";
import {
  type ExecdExecResult,
  type ExecdPrepareResult,
  MAX_UDS_RESPONSE_BYTES,
} from "@muzzle/protocol/execd";
import {
  SUDO_REQUEST_LIMITS,
  type SudoGrantEnvelope,
  type SudoGrantPayload,
} from "@muzzle/protocol/sudo";
import { isBareCommandName, SUDO_ARGS_LIMITS } from "@muzzle/protocol/sudo-dto";
import {
  type CompileOptions,
  Custom,
  IsArrayOf,
  IsOptional,
  IsString,
  isAbsolutePath,
  MaxLength,
  MinLength,
  Validator,
} from "@muzzle/validator";
import { AttemptRegistry } from "./attempt-registry";
import { type AuditEvent, type AuditSink, type AuditStatus } from "./audit";
import { EXECD_DEFAULTS, type ExecdRuntimeConfig } from "./config";
import { RunnerError } from "./errors";
import { type AttemptEvent, type ExecAttempt } from "./exec-attempt";
import type { HostSnapshot } from "./host-snapshot";
import { assertNotInterpreter, assertSafeEnv, FIXED_PATH, InvariantError } from "./invariants";
import { type JtiStore } from "./jti-store";
import { EXECD_PATHS } from "./paths";
import { verifyGrant } from "./verify";
import { ARGS_SHAPE_MESSAGE, CWD_ABSOLUTE_MESSAGE, CWD_SHAPE_MESSAGE } from "./wire-messages";

/**
 * The execution half of the sudo gate: one HostSnapshot per operation,
 * ExecAttempt's state machine (jti.claim() strictly before spawn), and the
 * AttemptRegistry owning in-flight attempts, kill timers and bounded shutdown.
 */

/**
 * Reserve for the JSON envelope around the output strings (frame keys, jti,
 * request/exclave ids, hashes, exit metadata): the bounded string fields are
 * a few KiB in the worst case, so 8 KiB covers them with slack (F15).
 */
const FRAME_RESERVE_BYTES = 8 * 1024;

/**
 * Worst-case JSON growth of one raw byte: a control character escapes to
 * `\u00XX` — six chars. UTF-8 re-decoding can inflate an invalid byte to
 * U+FFFD (three chars), so six dominates both (F15).
 */
const MAX_JSON_BYTES_PER_RAW_BYTE = 6;

interface CappedOutput {
  /** The retained prefix: at most `budget.limit` bytes, no truncation marker. */
  bytes: Uint8Array;
  /** Every byte the stream produced, kept or drained. */
  totalBytes: number;
  truncated: boolean;
}

/**
 * The retained-bytes budget shared by stdout AND stderr of one exec (F15):
 * the response frame must fit `MAX_UDS_RESPONSE_BYTES` after JSON escaping,
 * so the two streams compete for one pool instead of each getting the full
 * cap (2 × 1 MiB of control characters would inflate to 12 MiB of JSON and
 * answer `too_large` after the root command had already run).
 */
interface OutputBudget {
  /** Total raw bytes the frame may retain across both streams. */
  limit: number;
  /** Bytes retained so far; mutated as each stream fills. */
  kept: number;
}

/**
 * Reads a stream up to the shared `budget`, then DRAINS the remainder instead
 * of cancelling: a cancelled pipe would SIGPIPE the child and turn its exit
 * code into noise (the pattern from `clients/basic/src/tools/inject.ts`).
 * Memory stays bounded either way — past the cap every chunk is discarded,
 * not kept. A stream that finds the budget already spent is `truncated` with
 * nothing retained; the sibling stream that filled it reports its own
 * `totalBytes` unchanged.
 */
async function readCapped(
  stream: ReadableStream<Uint8Array> | undefined,
  budget: OutputBudget,
): Promise<CappedOutput> {
  if (stream === undefined) {
    return { bytes: new Uint8Array(0), totalBytes: 0, truncated: false };
  }

  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let truncated = false;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    totalBytes += value.length;
    if (truncated) continue;
    if (budget.kept + value.length > budget.limit) {
      const keep = budget.limit - budget.kept;
      if (keep > 0) chunks.push(value.subarray(0, keep));
      budget.kept = budget.limit;
      truncated = true;
      continue;
    }
    chunks.push(value);
    budget.kept += value.length;
  }

  return { bytes: Buffer.concat(chunks), totalBytes, truncated };
}

/**
 * Streams one file through sha256 and returns 64 lowercase hex chars. The
 * digest itself is the shared @muzzle/node-kit primitive (DRY-11); the
 * RunnerError wrapping stays here because it is part of the runner's error
 * contract (an unreadable binary is an internal_error frame, not a raw fs
 * exception).
 */
async function sha256File(path: string): Promise<string> {
  try {
    return await sha256FileShared(path);
  } catch (error) {
    throw new RunnerError(
      "internal_error",
      `sha256 of ${path} failed: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

/**
 * The audit digest of one argv (F24): the count and a hash of the NUL-joined
 * args (NUL is validated out of every arg, so the join is unambiguous). The
 * raw args stay out of journald, where a secret-carrying argument would
 * otherwise leak verbatim.
 */
function argvDigest(argv: readonly string[]): { argvCount: number; argvSha256: string } {
  return {
    argvCount: argv.length,
    argvSha256: createHash("sha256").update(argv.join("\u0000"), "utf8").digest("hex"),
  };
}

/**
 * Every directory from `dirname(execPath)` up to `/` must be root-owned and
 * non-writable: a user-writable parent lets the caller swap the binary
 * between the sha256 re-check and the exec (mitigated, not closed).
 * The caller must have `realpathSync`'d `execPath` already, so the chain is
 * walked with `statSync` (never `lstat`): every component is resolved.
 */
export function assertRootOwnedPathChain(execPath: string): void {
  let directory = dirname(execPath);
  for (;;) {
    let stats: Stats;
    try {
      stats = statSync(directory);
    } catch {
      throw new RunnerError(
        "binary_unsafe",
        `\`${directory}\` on the binary path cannot be stat'd.`,
        { path: execPath, directory },
      );
    }
    if (!stats.isDirectory() || stats.uid !== 0 || (stats.mode & 0o022) !== 0) {
      throw new RunnerError("binary_unsafe", "binary path is writable by a non-root user", {
        path: execPath,
        directory,
      });
    }
    if (directory === "/") return;
    directory = dirname(directory);
  }
}

/**
 * The run identity `prepare` verifies the target binary against (T15). The Hub
 * mints every grant with `runAsUid` 0 (server/src/features/sudo/service.ts
 * `mintGrant`), so the binary a prepare pins is verified under the root-run
 * identity; `exec` re-applies {@link verifyTargetBinary} with the grant's
 * ACTUAL `runAsUid` before the spawn, which is where a non-root run's setuid
 * escalation is refused. Refusing setuid/setgid binaries at prepare time would
 * break legitimate root use — mount, passwd, crontab run as root through the
 * gate — so the runAsUid-dependent rule is enforced at exec, where the
 * identity is known, never guessed.
 */
const PREPARE_RUN_AS_UID = 0;

/**
 * The ONE target-binary verification both op paths apply (T15) — `runPrepare`
 * and `runExec` used to carry drifting copies (prepare had no setuid/setgid
 * rule at all while exec's comment claimed parity). The checks, in order:
 *
 * 1. the path still stats (a vanished binary is `binary_not_found`);
 * 2. a root-owned, non-group/world-writable regular file;
 * 3. no setuid/setgid bit when the run identity is non-root — a setuid-root
 *    binary executed as a non-root uid silently becomes root, which is exactly
 *    the unmediated escalation the gate exists to prevent. A ROOT run
 *    (`runAsUid` 0) legitimately executes setuid binaries (mount, passwd,
 *    crontab), so the rule respects `runAsUid` instead of refusing blindly;
 * 4. every directory above the binary is root-owned and non-writable
 *    ({@link assertRootOwnedPathChain}).
 *
 * `details` is spread into every refusal's details (prepare adds `command`,
 * exec adds nothing beyond `execPath`), so the audit trail keeps its locators.
 */
export function verifyTargetBinary(
  execPath: string,
  runAsUid: number,
  details: Record<string, unknown>,
): Stats {
  let stats: Stats;
  try {
    stats = statSync(execPath);
  } catch {
    throw new RunnerError("binary_not_found", `\`${execPath}\` vanished.`, {
      ...details,
      execPath,
    });
  }
  if (!stats.isFile() || stats.uid !== 0 || (stats.mode & 0o022) !== 0) {
    throw new RunnerError(
      "binary_unsafe",
      `\`${execPath}\` is not a root-owned, non-writable regular file.`,
      { ...details, execPath },
    );
  }
  if (runAsUid !== 0 && (stats.mode & 0o6000) !== 0) {
    throw new RunnerError("binary_unsafe", "`execPath` carries a setuid/setgid bit.", {
      ...details,
      execPath,
    });
  }
  assertRootOwnedPathChain(execPath);
  return stats;
}

/**
 * Every ancestor of the working directory must be a real directory, never a
 * symlink (T15). The cwd itself is realpath-resolved and (on the exec path)
 * identity-checked, but an ancestor swapped for a symlink between that check
 * and the spawn would redirect the run — the same swap class
 * {@link assertRootOwnedPathChain} closes for the binary path. Ownership is
 * deliberately NOT required here (legitimate cwds live under operator homes
 * and `/tmp`); only the symlink/non-directory escape is refused, and the
 * lexical `.`/`..` escape is refused by {@link verifyWorkingDir} up front.
 */
export function assertSafeCwdAncestors(cwd: string, details: Record<string, unknown>): void {
  let directory = dirname(cwd);
  for (;;) {
    let stats: Stats;
    try {
      stats = lstatSync(directory);
    } catch {
      throw new RunnerError("bad_request", `\`${directory}\` on the cwd path cannot be stat'd.`, {
        ...details,
        reason: "cwd",
        directory,
      });
    }
    if (!stats.isDirectory() || stats.isSymbolicLink()) {
      throw new RunnerError(
        "bad_request",
        `\`${directory}\` on the cwd path is a symlink or not a directory.`,
        { ...details, reason: "cwd", directory },
      );
    }
    if (directory === "/") return;
    directory = dirname(directory);
  }
}

/**
 * The ONE working-directory verification both op paths apply (T15) — the two
 * copies had drifted (prepare accepted relative and `..` cwds that the grant
 * DTO refuses, exec answered a non-directory with the writable message, and
 * neither validated the ancestors). The checks, in order:
 *
 * 1. lexical shape: absolute and `..`-free — the same `isAbsolutePath` rule
 *    the grant DTO enforces on `exec`, so prepare never accepts what exec
 *    would refuse (the DTO re-checks it too; this is the fail-closed backstop);
 * 2. the path resolves (realpath) to an existing entry;
 * 3. with `requireIdentity` (the exec path): it still resolves to ITSELF — the
 *    grant pinned this exact path at prepare time, so a swapped symlink must
 *    not silently redirect the spawn;
 * 4. a directory, not writable by the caller (owner-write bit when the caller
 *    owns it, or any group/world-write bit — caller groups are unknown);
 * 5. no symlink or non-directory ancestor ({@link assertSafeCwdAncestors}).
 *
 * Returns the canonical (realpath-resolved) cwd. Refusals are `bad_request`
 * with `reason: "cwd"`, the vocabulary both paths already answer.
 */
export function verifyWorkingDir(
  requestedCwd: string,
  callerUid: number,
  options: { requireIdentity: boolean; details?: Record<string, unknown> },
): string {
  const details = options.details ?? {};
  if (!isAbsolutePath(requestedCwd)) {
    throw new RunnerError("bad_request", "`cwd` must be an absolute path without `..` segments.", {
      ...details,
      reason: "cwd",
    });
  }
  let cwd: string;
  try {
    cwd = realpathSync(requestedCwd);
  } catch {
    throw new RunnerError("bad_request", "`cwd` does not resolve to an existing path.", {
      ...details,
      reason: "cwd",
    });
  }
  if (options.requireIdentity && cwd !== requestedCwd) {
    throw new RunnerError("bad_request", "`cwd` now resolves elsewhere.", {
      ...details,
      reason: "cwd",
    });
  }
  let stats: Stats;
  try {
    stats = statSync(cwd);
  } catch {
    throw new RunnerError("bad_request", "`cwd` does not resolve to an existing path.", {
      ...details,
      reason: "cwd",
    });
  }
  if (!stats.isDirectory()) {
    throw new RunnerError("bad_request", "`cwd` is not a directory.", {
      ...details,
      reason: "cwd",
    });
  }
  // Conservative: caller groups are unknown, so any caller-writable bit refuses.
  if ((stats.uid === callerUid && (stats.mode & 0o200) !== 0) || (stats.mode & 0o022) !== 0) {
    throw new RunnerError("bad_request", "`cwd` is writable by the caller.", {
      ...details,
      reason: "cwd",
    });
  }
  assertSafeCwdAncestors(cwd, details);
  return cwd;
}

/**
 * Applies the interpreter denylist and maps the invariant's plain error onto
 * the executor's vocabulary. Kept here (not in `invariants.ts`) so the guard
 * module stays free of `RunnerError` and can be reused by the installer.
 */
function assertDenylisted(execPath: string, details: Record<string, unknown>): void {
  try {
    assertNotInterpreter(execPath);
  } catch (error) {
    if (!(error instanceof InvariantError)) throw error;
    // `binary_unsafe` is the code for "this file may not be executed at all";
    // the message says which rule refused, so an operator can tell the
    // denylist apart from a permissions problem in the audit trail.
    throw new RunnerError("binary_unsafe", error.message, { ...details, reason: "denylist" });
  }
}

/** The pure result of building a `systemd-run --scope` invocation. */
export interface SystemdScopeSpawn {
  /** The unit name `systemd-run` gets; `signalTree` appends `.scope` to it. */
  unitName: string;
  /** The full argv after the `systemd-run` binary: flags, properties, `--`, payload. */
  args: string[];
}

/**
 * Builds the `systemd-run --scope` argv for one exec. Pure and exported so
 * the property set (`KillMode` + the P1 ceilings `TasksMax`/`MemoryMax`) and
 * the unit naming are testable without a spawn; `spawnProcess` is the only
 * caller. Missing config values fall back to the loader defaults, so a
 * hand-built `ExecdRuntimeConfig` literal behaves like the compiled-in one.
 *
 * Why only these properties: on systemd 255+ a scope unit exposes `KillMode`,
 * `Tasks*`, `Memory*` and `OOM*` — `LimitCORE`/`PrivateTmp` are `[Service]`
 * properties and `systemd-run --scope` rejects them with "Unknown assignment"
 * (verified on the pilot host). The transient-service mode that does accept
 * them was measured worse for this runner: after a `systemctl kill` the
 * `--wait` wrapper exits 0 instead of forwarding the payload's 143, which
 * would flatten every cancelled exec to a success in the result and the audit
 * line. Core dumps and `/tmp` privacy therefore stay host-managed for now.
 */
export function systemdScopeArgs(
  payload: SudoGrantPayload,
  env: Record<string, string>,
  config: Partial<Pick<ExecdRuntimeConfig, "maxTasksPerExec" | "maxMemoryBytesPerExec">>,
): SystemdScopeSpawn {
  // The full jti, not a prefix: two concurrent execs must never share a unit
  // name (a shared name makes systemctl kill reach the wrong process).
  const unitName = `muzzle-exec-${payload.jti.replaceAll("-", "")}`;
  return {
    unitName,
    args: [
      // `--scope` already runs the payload in the foreground and
      // forwards its stdio; `--pipe`/`--wait` are rejected as
      // incompatible with `--scope` (verified on systemd 255).
      "--quiet",
      "--collect",
      "--scope",
      `--unit=${unitName}`,
      "--property=KillMode=control-group",
      // P1 resource ceilings: a runaway command is capped by the scope.
      `--property=TasksMax=${config.maxTasksPerExec ?? EXECD_DEFAULTS.maxTasksPerExec}`,
      `--property=MemoryMax=${config.maxMemoryBytesPerExec ?? EXECD_DEFAULTS.maxMemoryBytesPerExec}`,
      `--working-directory=${payload.cwd}`,
      `--uid=${payload.runAsUid}`,
      `--gid=${payload.runAsGid}`,
      // F22: this cmdline is world-readable (`ps`, journald, `systemctl
      // show`), so the env is limited to the non-secret PATH/HOME/LANG the
      // runner owns — see the env construction in `runExec`. The scope unit
      // rejects `EnvironmentFile=` ("Unknown assignment", systemd 259), so
      // there is no 0600 side channel to hide values in.
      ...Object.entries(env).map(([key, value]) => `--setenv=${key}=${value}`),
      "--",
      payload.execPath,
      ...payload.argv,
    ],
  };
}

/**
 * The post-reap liveness state of one transient scope unit, as `systemctl
 * show` reports it. Scope units record NO ExecMain* properties (those are
 * `[Service]` properties — a scope tracks its processes through the cgroup
 * only) and transient units are garbage-collected the moment they go
 * inactive, so this is liveness evidence, not an exit-status record: see
 * `runExec` for how the verdict is derived from it.
 */
export interface ScopeUnitStatus {
  /** `LoadState`: "loaded" while the unit exists, "not-found" once collected. */
  loadState: string | null;
  /** `ActiveState`: "active"/"inactive"/"failed". */
  activeState: string | null;
}

/**
 * The unit-query seam (0.10.7 T18): production runs `systemctl show`;
 * a test swaps it to simulate the post-reap unit state without a real
 * systemd host. `null` means the query itself failed (spawn error, timeout,
 * non-zero exit, unparseable output) — "unknown", never "wrapper failed".
 */
export type ScopeUnitQuery = (unitName: string) => Promise<ScopeUnitStatus | null>;

/** Bounded wait for the best-effort unit query: a hung systemctl must not stall the exec answer. */
const SCOPE_QUERY_TIMEOUT_MS = 2_000;

/**
 * The production unit query (0.10.7 T18): `systemctl show <unit>.scope` for
 * LoadState and ActiveState, best-effort under a short timeout — `null` on
 * any failure. `systemctl show` answers exit 0 with `LoadState=not-found`
 * for a collected or never-created unit, so "not found" is a valid answer,
 * not a query failure.
 *
 * AGENTS.md documented exception: systemctl's key=value output is an
 * OS/external format, not a DTO shape — handwritten parsing is allowed here.
 */
async function queryScopeUnitStatus(unitName: string): Promise<ScopeUnitStatus | null> {
  let proc: Bun.Subprocess<"ignore", "pipe", "ignore">;
  try {
    const systemctl = Bun.which("systemctl", { PATH: FIXED_PATH }) ?? "/usr/bin/systemctl";
    proc = Bun.spawn(
      [
        systemctl,
        "show",
        `${unitName}.scope`,
        "--property=LoadState",
        "--property=ActiveState",
        "--no-pager",
      ],
      { stdin: "ignore", stdout: "pipe", stderr: "ignore", env: { PATH: FIXED_PATH } },
    );
  } catch {
    return null;
  }
  const timer = setTimeout(() => {
    try {
      proc.kill();
    } catch {
      // Already exited — the timeout is a no-op then.
    }
  }, SCOPE_QUERY_TIMEOUT_MS);
  timer.unref?.();
  try {
    const code = await proc.exited;
    if (code !== 0) return null;
    const text = await new Response(proc.stdout).text();
    let loadState: string | null = null;
    let activeState: string | null = null;
    for (const line of text.split("\n")) {
      const eq = line.indexOf("=");
      if (eq <= 0) continue;
      const key = line.slice(0, eq);
      const value = line.slice(eq + 1).trim();
      if (key === "LoadState") loadState = value;
      else if (key === "ActiveState") activeState = value;
    }
    if (loadState === null || activeState === null) return null;
    return { loadState, activeState };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * The spawn seam `spawnProcess` runs through: production is `Bun.spawn`
 * itself; a test swaps it to make `systemd-run` fail to start so the
 * root-run refusal is reachable without a real systemd host. The options
 * type matches the runner's two spawn shapes (piped stdio, detached).
 */
export type ExecdSpawnFn = (
  argv: string[],
  options: Bun.Spawn.SpawnOptions<"ignore", "pipe", "pipe">,
) => Bun.Subprocess<"ignore", "pipe", "pipe">;

export interface RunnerOptions {
  snapshot: () => HostSnapshot;
  jti: JtiStore;
  audit: AuditSink;
}

/**
 * The test-only seams (F05), kept out of `RunnerOptions` so the production
 * options carry no test DI: production constructs `new Executor(options)`,
 * unit tests pass the literals as the second argument.
 */
export interface ExecutorSeams {
  /**
   * Test seam for the spawn itself; defaults to `Bun.spawn`. Lets a test make
   * `systemd-run` fail to start, which is the only way to reach the
   * root-run refusal in `spawnProcess` off a systemd host.
   */
  spawn?: ExecdSpawnFn;
  /** Test seam: a deferred hash parks a pipeline inside the sha256 window. */
  hashFile?: (path: string) => Promise<string>;
  /**
   * Test seam for the post-reap scope-unit query (0.10.7 T18); defaults to
   * the production `systemctl show` probe. Lets a test simulate the unit
   * state that separates a wrapper failure from the payload's exit.
   */
  queryScopeUnit?: ScopeUnitQuery;
  shutdownBoundMs?: number;
}

const COMMAND_MESSAGE = "`command` must be a bare command name.";
const CWD_LENGTH_MESSAGE = `\`cwd\` must be at most ${SUDO_REQUEST_LIMITS.maxCwdLength} characters.`;
const ARG_ITEM_MESSAGE = `Every arg must be a NUL-free string of at most ${SUDO_REQUEST_LIMITS.maxArgLength} chars.`;
const ARGS_COUNT_MESSAGE = `Too many args (max ${SUDO_REQUEST_LIMITS.maxArgs}).`;

/**
 * Staged DTOs mirror the pre-refactor refusal order (command, cwd, args) so
 * cwd/args refusals defer to their old pipeline positions; exact wire
 * messages/details/precedence are pinned by the parity tests in runner.test.ts.
 */
class PrepareCommandDto extends Validator {
  static override readonly validateOptions: CompileOptions = {
    abortEarly: true,
    rootMessage: COMMAND_MESSAGE,
  };

  @Custom(isBareCommandName, { message: COMMAND_MESSAGE })
  @MaxLength(SUDO_REQUEST_LIMITS.maxCommandLength, { message: COMMAND_MESSAGE })
  @MinLength(1, { message: COMMAND_MESSAGE })
  @IsString({ message: COMMAND_MESSAGE })
  command: string;
}

class PrepareCwdDto extends Validator {
  @MaxLength(SUDO_REQUEST_LIMITS.maxCwdLength, { message: CWD_LENGTH_MESSAGE })
  // The same lexical rule the grant DTO enforces on `exec` (T15): prepare must
  // not accept a relative or `..` cwd that exec would refuse — realpathSync
  // would otherwise resolve it against the daemon's own working directory.
  @Custom(isAbsolutePath, { message: CWD_ABSOLUTE_MESSAGE })
  @IsString({ message: CWD_SHAPE_MESSAGE })
  @IsOptional()
  cwd?: string;
}

class PrepareArgsDto extends Validator {
  @IsArrayOf("string", {
    message: ARGS_SHAPE_MESSAGE,
    itemMessage: ARG_ITEM_MESSAGE,
    // 0.10.12 (DRY-15): the limits are the shared @muzzle/protocol/sudo-dto
    // contract; the messages stay here (pinned by the parity tests).
    ...SUDO_ARGS_LIMITS,
    maxSizeMessage: ARGS_COUNT_MESSAGE,
    itemMaxLengthMessage: ARG_ITEM_MESSAGE,
    itemNoNulMessage: ARG_ITEM_MESSAGE,
  })
  @IsOptional()
  args?: string[];
}

interface PreparedRequest {
  command: string;
  cwd: string | undefined;
  args: string[];
  cwdError?: RunnerError;
  argsError?: RunnerError;
}

function parsePrepareRequest(raw: unknown): PreparedRequest {
  const command = PrepareCommandDto.validate(raw);
  if (!command.ok) {
    throw new RunnerError("bad_request", command.issues[0]?.message ?? COMMAND_MESSAGE, {
      reason: "command",
    });
  }
  const cwd = PrepareCwdDto.validate(raw);
  if (!cwd.ok) {
    return {
      command: command.value.command,
      cwd: undefined,
      args: [],
      cwdError: new RunnerError("bad_request", cwd.issues[0]?.message ?? CWD_SHAPE_MESSAGE, {
        reason: "cwd",
      }),
    };
  }
  const args = PrepareArgsDto.validate(raw);
  if (!args.ok) {
    return {
      command: command.value.command,
      cwd: cwd.value.cwd,
      args: [],
      argsError: new RunnerError("bad_request", args.issues[0]?.message ?? ARGS_SHAPE_MESSAGE),
    };
  }
  return {
    command: command.value.command,
    cwd: cwd.value.cwd,
    args: args.value.args ?? [],
  };
}

/** One forward move; an illegal transition is a pipeline bug, never input. */
function advance(attempt: ExecAttempt, event: AttemptEvent): void {
  if (!attempt.transition(event)) {
    throw new RunnerError(
      "internal_error",
      `Illegal attempt transition: ${attempt.currentState} --${event}--> (attempt ${attempt.id}).`,
    );
  }
}

export class Executor {
  private readonly snapshot: () => HostSnapshot;
  private readonly jti: JtiStore;
  private readonly audit: AuditSink;
  private readonly spawnFn: ExecdSpawnFn;
  private readonly hashFile: (path: string) => Promise<string>;
  private readonly queryScopeUnit: ScopeUnitQuery;
  private readonly registry: AttemptRegistry;
  private readonly preparingHashes = new Map<string, Promise<string>>();
  private prepareSeq = 0;

  constructor(options: RunnerOptions, seams: ExecutorSeams = {}) {
    this.snapshot = options.snapshot;
    this.jti = options.jti;
    this.audit = options.audit;
    this.spawnFn = seams.spawn ?? ((argv, spawnOptions) => Bun.spawn(argv, spawnOptions));
    this.hashFile = seams.hashFile ?? sha256File;
    this.queryScopeUnit = seams.queryScopeUnit ?? queryScopeUnitStatus;
    const initial = this.snapshot();
    this.registry = new AttemptRegistry({
      config: initial.config,
      audit: options.audit,
      hostId: initial.host.hostId,
      ...(seams.shutdownBoundMs === undefined ? {} : { shutdownBoundMs: seams.shutdownBoundMs }),
    });
  }

  get inFlight(): number {
    return this.registry.inFlight;
  }

  // --- prepare ---------------------------------------------------------------------

  /**
   * Single-flight sha256 for `prepare` (F03): concurrent prepares of one
   * binary await the same stream; the entry is dropped when the hash
   * settles, so a later prepare always re-hashes a possibly swapped file.
   */
  private hashForPrepare(execPath: string): Promise<string> {
    const inflight = this.preparingHashes.get(execPath);
    if (inflight !== undefined) return inflight;
    const hash = this.hashFile(execPath).finally(() => {
      this.preparingHashes.delete(execPath);
    });
    this.preparingHashes.set(execPath, hash);
    return hash;
  }

  /** Read-only pre-flight; never audits. Whether it is allowed is the Hub's call. */
  async prepare(
    request: { command: string; args?: string[]; cwd?: string },
    callerUid: number,
  ): Promise<ExecdPrepareResult> {
    const snap = this.snapshot();
    const prepared = parsePrepareRequest(request);
    const attempt = this.registry.admit(`prepare:${++this.prepareSeq}`, callerUid, "prepare");
    const run = this.runPrepare(prepared, callerUid, snap, attempt);
    return this.registry.track(run);
  }

  private async runPrepare(
    prepared: PreparedRequest,
    callerUid: number,
    snap: HostSnapshot,
    attempt: ExecAttempt,
  ): Promise<ExecdPrepareResult> {
    try {
      const command = prepared.command;
      const resolved = Bun.which(command, { PATH: FIXED_PATH });
      if (resolved === null) {
        throw new RunnerError("binary_not_found", `\`${command}\` is not on the fixed PATH.`, {
          command,
        });
      }

      let execPath: string;
      try {
        execPath = realpathSync(resolved);
      } catch {
        throw new RunnerError("binary_not_found", `\`${command}\` vanished while resolving.`, {
          command,
        });
      }

      // The one shared target-binary verification (T15): root-owned,
      // non-writable regular file, setuid/setgid rule respecting the run
      // identity, root-owned path chain. `prepare` verifies under the Hub's
      // root-run contract (PREPARE_RUN_AS_UID); `exec` re-checks with the
      // grant's actual runAsUid before the spawn.
      verifyTargetBinary(execPath, PREPARE_RUN_AS_UID, { command });

      if (prepared.cwdError !== undefined) throw prepared.cwdError;
      // The one shared working-directory verification (T15): lexical shape,
      // resolution, directory-ness, caller-writability and symlink-free
      // ancestors — the same rules `exec` re-applies to the pinned cwd.
      const cwd = verifyWorkingDir(prepared.cwd ?? "/", callerUid, { requireIdentity: false });

      if (prepared.argsError !== undefined) throw prepared.argsError;
      const args = prepared.args;

      // Sanity guard, not a security boundary (see `invariants.ts`).
      assertDenylisted(execPath, { command, execPath });

      const binarySha256 = await this.hashForPrepare(execPath);
      if (attempt.isCancelling) {
        advance(attempt, "reap");
      } else {
        advance(attempt, "verify");
        advance(attempt, "finish");
      }

      return {
        hostId: snap.host.hostId,
        callerUid,
        command,
        execPath,
        binarySha256,
        argv: args,
        cwd,
        maxTimeoutMs: snap.config.maxTimeoutMs,
        maxOutputBytes: snap.config.maxOutputBytes,
      };
    } catch (error) {
      if (!attempt.isTerminal) attempt.transition("refuse");
      throw error;
    } finally {
      this.registry.release(attempt);
    }
  }

  // --- exec ------------------------------------------------------------------------

  async exec(
    envelope: SudoGrantEnvelope,
    caller: { uid: number; pid?: number },
  ): Promise<ExecdExecResult> {
    const run = this.runExec(envelope, caller);
    return this.registry.track(run);
  }

  private async runExec(
    envelope: SudoGrantEnvelope,
    caller: { uid: number; pid?: number },
  ): Promise<ExecdExecResult> {
    const snap = this.snapshot();
    const startedAt = Date.now();
    let payload: SudoGrantPayload | undefined;
    let attempt: ExecAttempt | undefined;

    try {
      const outcome = verifyGrant({
        envelope,
        keys: snap.keys,
        host: snap.host,
        limits: snap.config,
        callerUid: caller.uid,
        nowMs: Date.now(),
      });
      if (!outcome.ok) {
        throw new RunnerError(outcome.code, outcome.message, outcome.details);
      }
      payload = outcome.payload;

      attempt = this.registry.admit(payload.jti, caller.uid, "exec");

      let real: string;
      try {
        real = realpathSync(payload.execPath);
      } catch {
        throw new RunnerError("binary_not_found", "`execPath` vanished.", {
          execPath: payload.execPath,
        });
      }
      if (real !== payload.execPath) {
        throw new RunnerError("binary_changed", "`execPath` now resolves elsewhere.", {
          execPath: payload.execPath,
          real,
        });
      }
      // The one shared target-binary verification (T15), with the grant's
      // ACTUAL runAsUid: a non-root run refuses a setuid/setgid binary before
      // the jti is spent, while a root run (the Hub's contract) legitimately
      // executes mount/passwd/crontab. Same root-owned/writable/path-chain
      // rules `prepare` applied.
      verifyTargetBinary(payload.execPath, payload.runAsUid, {});
      // Same denylist rule as `prepare`: a signed grant must not be able to
      // hand the executor a shell it would have refused to prepare.
      assertDenylisted(payload.execPath, { execPath: payload.execPath });
      const actualSha256 = await this.hashFile(payload.execPath);
      const expected = Buffer.from(payload.binarySha256, "hex");
      const actual = Buffer.from(actualSha256, "hex");
      if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
        throw new RunnerError("binary_changed", "The binary differs from the pinned sha256.", {
          execPath: payload.execPath,
          expected: payload.binarySha256,
          actual: actualSha256,
        });
      }

      // Checkpoint: a cancel/shutdown may have landed during the hash (the one
      // await before spawn); settle without spending the jti or spawning.
      if (attempt.isCancelling) {
        return this.settleCancelled(attempt, payload, caller, startedAt, snap);
      }

      // Fail-closed for root: without a scope a root command would run
      // unconflicted — no control-group tree for `systemctl kill`, no
      // TasksMax/MemoryMax ceilings. Checked before `jti.claim` so a host
      // that lost systemd refuses without spending the grant: the jti stays
      // valid for a restart that brings the scope back.
      if (
        payload.runAsUid === 0 &&
        snap.config.requireSystemdScopeForRoot !== false &&
        !this.systemdScopeAvailable(snap.config)
      ) {
        throw new RunnerError("exec_failed", "systemd scope is required for root executions", {
          reason: "scope_required",
        });
      }

      // The cwd passed `prepare`, but the filesystem can change between the
      // two calls: re-apply the one shared working-directory verification
      // (T15) with the identity rule — the grant pinned this exact path, so a
      // swapped symlink must not silently redirect the spawn — plus the
      // symlink-free ancestor walk right before the spawn.
      verifyWorkingDir(payload.cwd, caller.uid, { requireIdentity: true });

      advance(attempt, "verify");

      // Spend the jti strictly before the spawn: a crash must not re-admit the replay.
      if (attempt.isCancelling) {
        return this.settleCancelled(attempt, payload, caller, startedAt, snap);
      }
      const claim = this.jti.claim(payload.jti, payload.exp, Date.now());
      if (!claim.ok) {
        throw new RunnerError("grant_replayed", "Grant jti was already spent.", {
          jti: payload.jti,
        });
      }
      advance(attempt, "claim");

      const env: Record<string, string> = {
        PATH: FIXED_PATH,
        // `/root` is only meaningful for a root run; a non-root run gets the
        // neutral `/` rather than a home it cannot read.
        HOME: payload.runAsUid === 0 ? "/root" : "/",
        LANG: "C.UTF-8",
      };
      assertSafeEnv(env);
      if (attempt.isCancelling) {
        return this.settleCancelled(attempt, payload, caller, startedAt, snap);
      }
      // Guard BEFORE the factory: an illegal spawn fails closed without spawning;
      // a factory throw refuses from `spawned` (legal row) with the same error/audit.
      advance(attempt, "spawn");
      const { proc, unitName } = this.spawnProcess(payload, env, snap.config);
      attempt.recordSpawn(proc.pid, unitName);
      // Deliberately NO post-spawn checkpoint: nothing awaits between the
      // pre-spawn checkpoint and the spawn, so no cancel can land there.

      const timeoutMs = Math.min(payload.timeoutMs, snap.config.maxTimeoutMs);
      this.registry.armTimeout(attempt, timeoutMs);

      const perStreamCap = Math.min(payload.maxOutputBytes, snap.config.maxOutputBytes);
      const frameBudget = Math.floor(
        (MAX_UDS_RESPONSE_BYTES - FRAME_RESERVE_BYTES) / MAX_JSON_BYTES_PER_RAW_BYTE,
      );
      const budget: OutputBudget = { limit: Math.min(perStreamCap, frameBudget), kept: 0 };
      const [stdout, stderr] = await Promise.all([
        readCapped(proc.stdout, budget),
        readCapped(proc.stderr, budget),
        proc.exited,
      ]);

      advance(attempt, "reap");

      const exitCode = proc.exitCode;
      const signal = proc.signalCode === null ? null : String(proc.signalCode);
      const durationMs = Math.max(0, Date.now() - startedAt);
      const outputSha256 = createHash("sha256")
        .update(stdout.bytes)
        .update(Buffer.from([0x00]))
        .update(stderr.bytes)
        .digest("hex");

      const event: AuditEvent = attempt.timedOut
        ? "timeout"
        : attempt.wasCancelRequested
          ? "cancelled"
          : "exec";
      const status: AuditStatus = attempt.timedOut
        ? "timeout"
        : attempt.wasCancelRequested
          ? "cancelled"
          : "ok";

      // 0.10.7 T18 — separate a systemd-run WRAPPER failure from the
      // payload's exit code. `systemd-run --scope` forwards the payload's
      // exit status when the scope ran (verified on systemd 255), so the
      // reaped code is truthful then; but when the wrapper itself fails
      // asynchronously (scope creation rejected, unit failed to start) it
      // exits non-zero WITHOUT the payload ever running, and flattening
      // that into an ordinary payload exit with status "ok" is a fail-open
      // truth bug. Only the plain "ok" path can lie (timeout/cancelled
      // already audit honestly), and only a non-zero reaped code is
      // ambiguous (a wrapper failure never exits 0), so the best-effort
      // unit query runs exactly there.
      //
      // What the query can prove (verified empirically on systemd 255):
      // scope units expose no ExecMain* properties and transient units are
      // garbage-collected at inactivation, so post-reap `systemctl show`
      // usually answers LoadState=not-found — for a genuinely-run payload
      // AND for a wrapper that never created the unit alike. Absence is
      // therefore NOT evidence of wrapper failure (failing closed on it
      // would false-positive every fast non-zero payload exit, e.g.
      // /bin/false, and break the tool contract); it resolves to the
      // wrapper's forwarded code, which is truthful whenever the scope ran.
      // The fail-closed verdict fires only on POSITIVE evidence: the unit
      // still exists (loaded) in failed state — the scope's start job
      // failed, so the payload never ran.
      if (unitName !== null && status === "ok" && (exitCode !== 0 || signal !== null)) {
        const scope = await this.queryScopeUnitBestEffort(unitName);
        if (scope !== null && scope.loadState === "loaded" && scope.activeState === "failed") {
          // The payload never ran: fail closed instead of reporting the
          // wrapper's exit code as a payload result. Root runs answer with
          // the existing scope_required vocabulary (the scope was mandatory
          // and it failed); non-root runs answer an honest exec_failed —
          // the sync-spawn PGID fallback does not apply here (the wrapper
          // started and failed asynchronously, after the jti was spent).
          const reason =
            payload.runAsUid === 0 && snap.config.requireSystemdScopeForRoot !== false
              ? "scope_required"
              : "scope_wrapper_failed";
          throw new RunnerError(
            "exec_failed",
            "the systemd-run wrapper failed before the payload ran",
            { reason, unitName },
          );
        }
      }

      this.audit.write({
        ts: new Date().toISOString(),
        event,
        hostId: snap.host.hostId,
        status,
        exclaveId: payload.exclaveId,
        requestId: payload.requestId,
        jti: payload.jti,
        callerUid: caller.uid,
        ...(caller.pid !== undefined ? { callerPid: caller.pid } : {}),
        execPath: payload.execPath,
        binarySha256: payload.binarySha256,
        ...argvDigest(payload.argv),
        cwd: payload.cwd,
        exitCode,
        signal,
        durationMs,
        stdoutBytes: stdout.totalBytes,
        stderrBytes: stderr.totalBytes,
        outputSha256,
      });

      return {
        jti: payload.jti,
        requestId: payload.requestId,
        exitCode,
        signal,
        durationMs,
        stdout: Buffer.from(stdout.bytes).toString("utf8"),
        stderr: Buffer.from(stderr.bytes).toString("utf8"),
        stdoutBytes: stdout.totalBytes,
        stderrBytes: stderr.totalBytes,
        stdoutTruncated: stdout.truncated,
        stderrTruncated: stderr.truncated,
        outputSha256,
      };
    } catch (error) {
      if (attempt !== undefined) {
        // An error after spawn must not leave the tree unsupervised.
        if (attempt.pid !== null && !attempt.isTerminal) {
          this.registry.signalTree(attempt, "SIGKILL");
        }
        if (!attempt.isTerminal) attempt.transition("refuse");
      }
      if (error instanceof RunnerError) {
        this.auditRefused(caller, payload, error.code, snap);
        throw error;
      }
      const message = error instanceof Error ? error.message : String(error);
      this.auditRefused(caller, payload, `internal_error: ${message}`, snap);
      throw new RunnerError("internal_error", `Unexpected executor failure: ${message}`);
    } finally {
      if (attempt !== undefined) this.registry.release(attempt);
    }
  }

  private settleCancelled(
    attempt: ExecAttempt,
    payload: SudoGrantPayload,
    caller: { uid: number; pid?: number },
    startedAt: number,
    snap: HostSnapshot,
  ): ExecdExecResult {
    advance(attempt, "reap");
    const cancelledDurationMs = Math.max(0, Date.now() - startedAt);
    const cancelledSha256 = createHash("sha256")
      .update(Buffer.from([0x00]))
      .digest("hex");
    this.audit.write({
      ts: new Date().toISOString(),
      event: "cancelled",
      hostId: snap.host.hostId,
      status: "cancelled",
      exclaveId: payload.exclaveId,
      requestId: payload.requestId,
      jti: payload.jti,
      callerUid: caller.uid,
      ...(caller.pid !== undefined ? { callerPid: caller.pid } : {}),
      execPath: payload.execPath,
      binarySha256: payload.binarySha256,
      ...argvDigest(payload.argv),
      cwd: payload.cwd,
      exitCode: null,
      signal: "SIGTERM",
      durationMs: cancelledDurationMs,
      stdoutBytes: 0,
      stderrBytes: 0,
      outputSha256: cancelledSha256,
    });
    return {
      jti: payload.jti,
      requestId: payload.requestId,
      exitCode: null,
      signal: "SIGTERM",
      durationMs: cancelledDurationMs,
      stdout: "",
      stderr: "",
      stdoutBytes: 0,
      stderrBytes: 0,
      stdoutTruncated: false,
      stderrTruncated: false,
      outputSha256: cancelledSha256,
    };
  }

  private auditRefused(
    caller: { uid: number; pid?: number },
    payload: SudoGrantPayload | undefined,
    reason: string,
    snap: HostSnapshot,
  ): void {
    this.audit.write({
      ts: new Date().toISOString(),
      event: "refused",
      hostId: snap.host.hostId,
      status: "error",
      ...(payload !== undefined
        ? {
            exclaveId: payload.exclaveId,
            requestId: payload.requestId,
            jti: payload.jti,
            execPath: payload.execPath,
            binarySha256: payload.binarySha256,
            ...argvDigest(payload.argv),
            cwd: payload.cwd,
          }
        : {}),
      callerUid: caller.uid,
      ...(caller.pid !== undefined ? { callerPid: caller.pid } : {}),
      reason,
    });
  }

  // --- cancel / shutdown ------------------------------------------------------------

  cancel(jti: string, callerUid: number): boolean {
    return this.registry.cancel(jti, callerUid);
  }

  shutdown(): Promise<void> {
    return this.registry.shutdown();
  }

  // --- spawning ----------------------------------------------------------------------

  /**
   * The post-reap unit query, best-effort (0.10.7 T18): a query failure
   * (spawn error, timeout, non-zero exit) reads as `null` — "unknown" — and
   * never breaks the exec answer or turns into a refusal by itself.
   */
  private async queryScopeUnitBestEffort(unitName: string): Promise<ScopeUnitStatus | null> {
    try {
      return await this.queryScopeUnit(unitName);
    } catch {
      return null;
    }
  }

  private systemdScopeAvailable(config: ExecdRuntimeConfig): boolean {
    if (!config.useSystemdScope) return false;
    if (Bun.which("systemd-run", { PATH: FIXED_PATH }) === null) return false;
    return existsSync(EXECD_PATHS.systemdDir);
  }

  /**
   * Spawns one exec. With the systemd scope enabled (option AND config) and a
   * real systemd present it runs through `systemd-run --scope`, so
   * `systemctl kill --kill-who=all` reaches every descendant. A failed start
   * falls back — silently, once, inside the same call — to the plain PGID
   * spawn for non-root runs only; a root run with
   * `requireSystemdScopeForRoot !== false` refuses with `scope_required`
   * instead of silently losing the scope's kill tree and resource ceilings.
   * The fallback is not audited because from the caller's side the exec
   * either ran or refused, and which isolation delivered it is an
   * implementation detail.
   */
  private spawnProcess(
    payload: SudoGrantPayload,
    env: Record<string, string>,
    config: ExecdRuntimeConfig,
  ) {
    const spawnPgid = () =>
      this.spawnFn([payload.execPath, ...payload.argv], {
        cwd: payload.cwd,
        env,
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
        detached: true,
        uid: payload.runAsUid,
        gid: payload.runAsGid,
      });

    if (this.systemdScopeAvailable(config)) {
      const { unitName, args } = systemdScopeArgs(payload, env, config);
      try {
        const systemdRun = Bun.which("systemd-run", { PATH: FIXED_PATH }) ?? "/usr/bin/systemd-run";
        return {
          proc: this.spawnFn([systemdRun, ...args], {
            // `systemd-run` only wraps the payload; the payload's environment
            // is built from `--setenv`. Besides that, `detached: true` makes
            // `-pid` a real process group, so the PGID fallback in
            // `signalTree` can reach the wrapper even if `systemctl kill`
            // fails.
            env: { PATH: FIXED_PATH },
            stdin: "ignore",
            stdout: "pipe",
            stderr: "pipe",
            detached: true,
          }),
          unitName,
        };
      } catch {
        // A root run refuses instead of silently demoting: without the
        // scope there is no control-group tree for `systemctl kill` and no
        // TasksMax/MemoryMax ceilings — exactly what `requireSystemdScopeForRoot`
        // exists to prevent. `spawnProcess` runs after `jti.claim`, so the
        // grant is spent on the root attempt we just rejected; accepted, the
        // retry re-mints a fresh one.
        if (payload.runAsUid === 0 && config.requireSystemdScopeForRoot !== false) {
          throw new RunnerError("exec_failed", "systemd scope is required for root executions", {
            reason: "scope_required",
          });
        }
        // Non-root: silent one-shot fallback to the PGID spawn in the same
        // call (systemd-run did not start, TZ §systemd scope). Not audited.
      }
    }
    try {
      return { proc: spawnPgid(), unitName: null };
    } catch (error) {
      throw new RunnerError(
        "exec_failed",
        `Spawn failed: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }
}
