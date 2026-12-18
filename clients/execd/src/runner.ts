import { createHash, timingSafeEqual } from "node:crypto";
import { createReadStream, existsSync, realpathSync, type Stats, statSync } from "node:fs";
import { dirname } from "node:path";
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
import {
  type CompileOptions,
  Custom,
  IsArrayOf,
  IsOptional,
  IsString,
  MaxLength,
  MinLength,
  Validator,
} from "@muzzle/validator";
import { AttemptRegistry } from "./attempt-registry";
import { type AuditEvent, type AuditSink, type AuditStatus } from "./audit";
import { EXECD_DEFAULTS, type ExecdRuntimeConfig } from "./config";
import { RunnerError } from "./errors";
import { type AttemptEvent, type ExecAttempt } from "./exec-attempt";
import {
  assertShimUsable,
  closePinnedBinary,
  openPinnedBinary,
  type PinnedBinary,
  SHIM_FAILURE_PREFIX,
  shimArgv,
} from "./fdexec";
import type { HostSnapshot } from "./host-snapshot";
import { assertNotInterpreter, assertSafeEnv, FIXED_PATH, InvariantError } from "./invariants";
import { type JtiStore } from "./jti-store";
import { verifyGrant } from "./verify";

/**
 * The v1 execution half of the sudo gate (Phase 2 plan §4.2), restructured
 * around three owners so the operation lifecycle is no longer scattered
 * across mutable flags read at arbitrary points of linear code:
 *
 * - `HostSnapshot` (`host-snapshot.ts`) — the immutable { config, host, keys }
 *   generation every operation reads ONCE, atomically swapped on SIGHUP;
 * - `ExecAttempt` (`exec-attempt.ts`) — the explicit state machine
 *   admitted → verified → claimed → spawned → reaped, with an idempotent
 *   cancelling path from any non-terminal state; spawn is legal only out of
 *   claimed, which is reachable only out of verified, and `jti.claim()`
 *   strictly precedes it;
 * - `AttemptRegistry` (`attempt-registry.ts`) — the single owner of the
 *   in-flight attempts, the unified prepare/exec admission ceilings, the
 *   PGIDs, systemd unit names and every kill/timeout timer, and the bounded
 *   graceful shutdown.
 *
 * `prepare` is the read-only pre-flight (fixed-PATH resolution, root-owned
 * binary + path chain, caller-safe cwd, argv limits, a denylist sanity guard,
 * streaming sha256 — last and single-flighted, so refused requests never
 * hash); `exec` is the verified spawn (re-check the binary and the denylist,
 * spend the jti, clean env, timeout SIGTERM -> SIGKILL, capped reads with
 * draining); `cancel` and `shutdown` kill process trees through the registry.
 *
 * There is no policy and no profile any more: the Hub signs one exact command
 * and the executor runs exactly that command. What is left here is the
 * envelope — which file may be executed at all — not a judgement about which
 * command is acceptable.
 *
 * Isolation is `systemd-run --scope` when the compiled-in config enables it
 * and a real systemd is present; otherwise a detached PGID killed through
 * `process.kill(-pid, ...)` — and a root run refuses outright when no scope
 * is available (`requireSystemdScopeForRoot`). The hash-to-exec TOCTOU window
 * is CLOSED, not just mitigated: the binary is opened once with
 * `O_PATH|O_NOFOLLOW`, every check and the sha256 run against that pinned
 * descriptor (`fdexec.ts`), and the exec goes through `muzzle-execd-shim`
 * with the descriptor as fd 3 — no path is resolved at exec time. The daemon
 * fails closed when the shim is missing or untrustworthy.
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

/** Present only when a real systemd manages the host; otherwise no scopes. */
const SYSTEMD_SYSTEM_DIR = "/run/systemd/system";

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

/** Streams one file through sha256 and returns 64 lowercase hex chars. */
async function sha256File(path: string): Promise<string> {
  const hash = createHash("sha256");
  try {
    for await (const chunk of createReadStream(path)) {
      hash.update(chunk);
    }
  } catch (error) {
    throw new RunnerError(
      "internal_error",
      `sha256 of ${path} failed: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  return hash.digest("hex");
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
 * The root-owned path-chain invariant, re-proved at exec next to the fd-exec
 * pin (fdexec.ts). Every directory from `dirname(execPath)` up to and
 * including `/` must be root-owned and free of the group/world write bits:
 * the grant was minted against a host whose binary stood on root-owned
 * ground, and a parent that became user-writable since lets the caller swap
 * directory entries (or shadow a path component) under the executor's feet.
 * The hash-to-exec window itself is closed by the pinned descriptor — the
 * exec never re-resolves a path — so this check is the prepare/exec parity
 * invariant and defense in depth, not the TOCTOU fix.
 *
 * The caller must have `realpathSync`'d `execPath` already, so the chain is
 * walked with `statSync` (never `lstat`): every component is resolved, and a
 * symlinked directory component must not smuggle in an unresolved target.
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
  /** The payload command after `--` — shim-first under fd-exec (see spawnProcess). */
  command: readonly string[],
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
      ...command,
    ],
  };
}

/**
 * The spawn seam `spawnProcess` runs through: production is `Bun.spawn`
 * itself; a test swaps it to make `systemd-run` fail to start so the
 * root-run refusal is reachable without a real systemd host.
 *
 * Both spawn shapes now carry the pinned binary descriptor as stdio fd 3 —
 * the fd-exec half of the TOCTOU closure (fdexec.ts). Bun's runtime accepts
 * raw descriptor numbers in the `stdio` tuple (verified on the target host,
 * PGID and `systemd-run --scope` alike) while its types only admit
 * `Readable`, so the seam types the tuple openly and the production adapter
 * casts once, here.
 */
export interface ExecdSpawnOptions {
  cwd?: string;
  env?: Record<string, string>;
  detached?: boolean;
  uid?: number;
  gid?: number;
  /**
   * [stdin, stdout, stderr, ...extra fds]. Entry 4 is the pinned binary's
   * O_PATH descriptor, which the shim execs as /proc/self/fd/3.
   */
  stdio: [string | number, string | number, string | number, ...number[]];
}

export type ExecdSpawnFn = (
  argv: string[],
  options: ExecdSpawnOptions,
) => Bun.Subprocess<"ignore", "pipe", "pipe">;

export interface RunnerOptions {
  /**
   * The CURRENT host snapshot. Every operation reads it exactly once, so
   * config, host state and keys always come from the same generation and a
   * SIGHUP swap mid-flight cannot mix them.
   */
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
  /**
   * Test seam for the binary hash; defaults to the streaming `sha256File`.
   * A deferred or never-settling hash is how the race tests place a cancel or
   * a shutdown exactly inside the sha256 window.
   */
  hashFile?: (path: string) => Promise<string>;
  /** Test seam bounding the registry's graceful shutdown wait. */
  shutdownBoundMs?: number;
  /**
   * Test seam for the shim ownership rule (fdexec.ts): unit tests run as a
   * non-root user and cannot produce a root-owned shim. Production never
   * sets it — the default true is the fail-closed rule.
   */
  enforceShimOwnership?: boolean;
}

/** A bare command name: no path, no NUL, not a dot segment. */
function isBareCommandName(value: unknown): boolean {
  return (
    typeof value === "string" &&
    !value.includes("/") &&
    !value.includes("\0") &&
    value !== "." &&
    value !== ".."
  );
}

const COMMAND_MESSAGE = "`command` must be a bare command name.";
const CWD_MESSAGE = "`cwd` must be a string.";
const CWD_LENGTH_MESSAGE = `\`cwd\` must be at most ${SUDO_REQUEST_LIMITS.maxCwdLength} characters.`;
const ARGS_MESSAGE = "`args` must be an array of strings.";
const ARG_ITEM_MESSAGE = `Every arg must be a NUL-free string of at most ${SUDO_REQUEST_LIMITS.maxArgLength} chars.`;
const ARGS_COUNT_MESSAGE = `Too many args (max ${SUDO_REQUEST_LIMITS.maxArgs}).`;

/**
 * The whole prepare request as one DTO (AGENTS.md: op params are validated
 * through `@muzzle/validator`, never handwritten typeof/length checks). Field
 * order is the refusal priority — command, then cwd, then args — and
 * `abortEarly` keeps the first refusal the one that answers, as the old
 * handwritten pipeline did. Notes vs the pre-refactor contract:
 * - every command failure answers the ONE bare-name message (old step 1),
 *   with `details.reason = "command"`;
 * - cwd is shape-checked here INCLUDING `maxCwdLength`: the old executor let
 *   an over-long cwd reach `realpathSync` and fail there, but the cap matches
 *   `SUDO_REQUEST_LIMITS.maxCwdLength` (and the agent-side tool DTO), and the
 *   message now says what actually failed instead of the filesystem verdict;
 * - args refusals keep the old count/item messages and carry NO details.
 */
class PrepareRequestDto extends Validator {
  static override readonly validateOptions: CompileOptions = {
    abortEarly: true,
    rootMessage: COMMAND_MESSAGE,
  };

  @Custom(isBareCommandName, { message: COMMAND_MESSAGE })
  @MaxLength(SUDO_REQUEST_LIMITS.maxCommandLength, { message: COMMAND_MESSAGE })
  @MinLength(1, { message: COMMAND_MESSAGE })
  @IsString({ message: COMMAND_MESSAGE })
  command: string;

  @MaxLength(SUDO_REQUEST_LIMITS.maxCwdLength, { message: CWD_LENGTH_MESSAGE })
  @IsString({ message: CWD_MESSAGE })
  @IsOptional()
  cwd?: string;

  @IsArrayOf("string", {
    message: ARGS_MESSAGE,
    itemMessage: ARG_ITEM_MESSAGE,
    maxSize: SUDO_REQUEST_LIMITS.maxArgs,
    maxSizeMessage: ARGS_COUNT_MESSAGE,
    itemMaxLength: SUDO_REQUEST_LIMITS.maxArgLength,
    itemMaxLengthMessage: ARG_ITEM_MESSAGE,
    itemNoNul: true,
    itemNoNulMessage: ARG_ITEM_MESSAGE,
  })
  @IsOptional()
  args?: string[];
}

/**
 * What {@link parsePrepareRequest} settled on. A cwd or args SHAPE refusal is
 * not thrown here but returned as `cwdError`/`argsError`, so the pipeline can
 * raise it at its pre-refactor position — the cwd shape refusal before the
 * cwd filesystem checks, the args refusal after them, before the denylist —
 * and a request faulty in several ways still answers in the old order
 * (command shape → binary resolution → cwd → args → denylist).
 */
interface PreparedRequest {
  command: string;
  cwd: string | undefined;
  args: string[];
  cwdError?: RunnerError;
  argsError?: RunnerError;
}

/**
 * Validates the request through {@link PrepareRequestDto} and lifts the
 * refusal into the executor's error type with the old contract's details
 * shape: command and cwd refusals carry `details.reason`, args refusals
 * carry NO details object. A command refusal throws immediately (old step 1,
 * before admission); cwd and args refusals are deferred (see
 * {@link PreparedRequest}). Fields the DTO did not refuse were validated
 * clean, so their values are read straight from the raw request.
 */
function parsePrepareRequest(raw: unknown): PreparedRequest {
  const parsed = PrepareRequestDto.validate(raw);
  if (parsed.ok) {
    return {
      command: parsed.value.command,
      cwd: parsed.value.cwd,
      args: parsed.value.args ?? [],
    };
  }
  const issue = parsed.issues[0];
  const path = issue?.path ?? "";
  const message = issue?.message ?? COMMAND_MESSAGE;
  if (path === "" || path === "command") {
    throw new RunnerError("bad_request", message, { reason: "command" });
  }
  const command = (raw as { command: string }).command;
  if (path === "cwd") {
    return {
      command,
      cwd: undefined,
      args: [],
      cwdError: new RunnerError("bad_request", message, { reason: "cwd" }),
    };
  }
  return {
    command,
    cwd: (raw as { cwd?: string }).cwd,
    args: [],
    argsError: new RunnerError("bad_request", message),
  };
}

/**
 * Applies one forward state-machine move, treating an illegal transition as
 * the pipeline bug it is: the table, not the call site, decides what is
 * legal, so a false here means the pipeline forgot a checkpoint.
 */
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
  private readonly enforceShimOwnership: boolean;
  private readonly registry: AttemptRegistry;
  /**
   * In-flight `prepare` hashes keyed by binary (F03): a burst of prepares for
   * the same command shares one sha256 stream instead of fanning out one
   * stream per request. A hash cache, not lifecycle state — the attempts
   * themselves live in the registry.
   */
  private readonly preparingHashes = new Map<string, Promise<string>>();
  private prepareSeq = 0;

  constructor(options: RunnerOptions, seams: ExecutorSeams = {}) {
    this.snapshot = options.snapshot;
    this.jti = options.jti;
    this.audit = options.audit;
    // Bun's runtime accepts raw descriptor numbers in the stdio tuple (the
    // pinned binary fd rides as entry 4) while its types only admit Readable,
    // so the one cast lives here, at the production adapter.
    this.spawnFn =
      seams.spawn ??
      ((argv, spawnOptions) =>
        Bun.spawn(argv, spawnOptions as Bun.Spawn.SpawnOptions<"ignore", "pipe", "pipe">));
    this.hashFile = seams.hashFile ?? sha256File;
    this.enforceShimOwnership = seams.enforceShimOwnership ?? true;
    this.registry = new AttemptRegistry({
      config: () => this.snapshot().config,
      audit: options.audit,
      hostId: () => this.snapshot().host.hostId,
      ...(seams.shutdownBoundMs === undefined ? {} : { shutdownBoundMs: seams.shutdownBoundMs }),
    });
  }

  /** The live number of reserved slots (prepare + exec); tests and the server read it. */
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

  /**
   * Read-only pre-flight: fixed-PATH resolution, the root-owned binary and its
   * path chain, the caller-safe cwd, argv limits, the interpreter denylist and
   * — only for a request that survives every cheap check — the streaming
   * sha256 (single-flighted per binary). Never audits: a refused prepare is
   * not worth a journald line, and a successful one writes nothing.
   *
   * Pure observation means exactly that: the answer is the command as it would
   * run (`execPath`, `binarySha256`, argv, cwd) plus the compiled-in ceilings.
   * Nothing here decides whether the command is *allowed* — the Hub does that,
   * and `exec` re-proves every fact before spawning. A prepare reserves an
   * admission slot like an exec (unified ceiling), but a cancel/shutdown flag
   * never changes the observation — it is read-only — it only routes the
   * attempt's settle through the cancelling row of the transition table.
   */
  async prepare(
    request: { command: string; args?: string[]; cwd?: string },
    callerUid: number,
  ): Promise<ExecdPrepareResult> {
    // One snapshot read for the whole operation (see runExec).
    const snap = this.snapshot();
    // Shape before admission (pre-refactor step 1): a malformed command never
    // takes a slot. cwd and args shape refusals are deferred to their old
    // pipeline positions inside the tracked run (see parsePrepareRequest).
    const prepared = parsePrepareRequest(request);
    const attempt = this.registry.admit(
      `prepare:${++this.prepareSeq}`,
      callerUid,
      "prepare",
      Date.now(),
    );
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

      let binaryStats: Stats;
      try {
        binaryStats = statSync(execPath);
      } catch {
        throw new RunnerError("binary_not_found", `\`${execPath}\` vanished while resolving.`, {
          command,
        });
      }
      if (!binaryStats.isFile() || binaryStats.uid !== 0 || (binaryStats.mode & 0o022) !== 0) {
        throw new RunnerError(
          "binary_unsafe",
          `\`${execPath}\` is not a root-owned, non-writable regular file.`,
          { command, execPath },
        );
      }
      // The file is safe; now the ground it stands on: a user-writable parent
      // directory would let the caller swap the binary before any grant is
      // spent (see `assertRootOwnedPathChain`; exec re-proves the chain next
      // to its pinned-descriptor re-check).
      assertRootOwnedPathChain(execPath);

      let cwd: string;
      let cwdStats: Stats;
      // A cwd SHAPE refusal (wrong type, over maxCwdLength) answers here,
      // before the filesystem checks, with its explicit DTO message and
      // reason "cwd" — the old contract's details shape for cwd errors.
      if (prepared.cwdError !== undefined) throw prepared.cwdError;
      try {
        cwd = realpathSync(prepared.cwd ?? "/");
        cwdStats = statSync(cwd);
      } catch {
        throw new RunnerError("bad_request", "`cwd` does not resolve to an existing path.", {
          reason: "cwd",
        });
      }
      if (!cwdStats.isDirectory()) {
        throw new RunnerError("bad_request", "`cwd` is not a directory.", { reason: "cwd" });
      }
      // Caller groups are unknown here, so the check is conservative: an
      // owner-writable cwd for the caller's own uid, or any group/world-write
      // bit at all, lets the caller steer what root would execute inside it.
      if (
        (cwdStats.uid === callerUid && (cwdStats.mode & 0o200) !== 0) ||
        (cwdStats.mode & 0o022) !== 0
      ) {
        throw new RunnerError("bad_request", "`cwd` is writable by the caller.", {
          reason: "cwd",
        });
      }

      // The argv shape refusal answers at its pre-refactor position (old
      // steps 7-8): after the cwd filesystem checks, before the denylist, so
      // a request with both a bad cwd and bad args still answers the cwd
      // refusal first. Args refusals carry no details object (old contract).
      if (prepared.argsError !== undefined) throw prepared.argsError;
      const args = prepared.args;

      // The denylist is a sanity guard, not a security boundary (see
      // `invariants.ts`): it keeps `sudo_exec("bash", ["-c", …])` from being the
      // obvious first move and keeps the audit trail legible.
      assertDenylisted(execPath, { command, execPath });

      // Every cheap check passed: the attempt is verified. The hash is the
      // most expensive step, so it runs last — a request that fails any check
      // above never streams the binary (F03). An attempt admitted while the
      // registry was ALREADY closing starts life cancelling, where `verify`
      // is an illegal move — and the observation is read-only, so it skips
      // the transition and settles through the cancelling row below, exactly
      // like an attempt a shutdown cancelled mid-hash. (The exec pipeline
      // has the same guarantee from its post-hash checkpoint: no advance is
      // reachable while cancelling.)
      if (!attempt.isCancelling) advance(attempt, "verify");
      const binarySha256 = await this.hashForPrepare(execPath);

      // Read-only completion: a cancel that landed during the hash does not
      // change the observation, it only chooses the legal settle move.
      advance(attempt, attempt.isCancelling ? "reap" : "finish");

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
      // Best-effort terminal move on the error path; the original error wins.
      if (!attempt.isTerminal) attempt.transition("refuse");
      throw error;
    } finally {
      this.registry.release(attempt);
    }
  }

  // --- exec ------------------------------------------------------------------------

  /**
   * Verifies one envelope and runs it. The public wrapper exists so the
   * registry's bounded shutdown can await every in-flight exec; `runExec`
   * carries the pipeline.
   */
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
    // ONE snapshot read per operation: config, host and keys always come from
    // the same generation, so a SIGHUP swap while this exec is in flight
    // cannot leave it verifying against one key set and auditing against
    // another host state.
    const snap = this.snapshot();
    const startedAt = Date.now();
    let payload: SudoGrantPayload | undefined;
    let attempt: ExecAttempt | undefined;

    try {
      // 1. Verify — the only trust anchor; nothing is trusted before it
      //    passes. The whole snapshot is read once and used for the whole call.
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

      // 2. Admission — the registry owns the ceilings and the in-flight replay
      //    guard, checked and reserved synchronously before the first await so
      //    two connections cannot race for the last slot. The attempt starts
      //    in `admitted`.
      attempt = this.registry.admit(payload.jti, caller.uid, "exec", startedAt);
      attempt.jti = payload.jti;

      // 3. admitted -> verified: the binary re-check, now PINNED. The file
      //    must still be exactly what the grant pinned (TOCTOU between
      //    prepare and exec, §4.2) — and from here on the checks run against
      //    the pinned descriptor, not the path, so the hash and the exec can
      //    never diverge (fdexec.ts).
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
      // One O_PATH|O_NOFOLLOW open pins the inode; the file invariants are
      // fstat'd ON THE DESCRIPTOR — the same inode the shim will exec. A
      // final-component symlink swap lands here as binary_unsafe (the
      // descriptor refers to the link, S_ISREG fails), fail-closed.
      const pinned = openPinnedBinary(payload.execPath);
      // The parent's copy of the descriptor is released exactly once: right
      // after the spawn returns (the child holds its own dup from that
      // moment) or on any pre-spawn exit path. The flag makes a second
      // release a no-op, so a descriptor number reused in between is never
      // closed by mistake.
      let pinHeld = true;
      const releasePin = () => {
        if (!pinHeld) return;
        pinHeld = false;
        closePinnedBinary(pinned);
      };
      try {
        // Same setuid/setgid rule as `prepare` (F08): the grant's `runAsUid`
        // is the authority, and a non-root run must not escalate silently.
        if (payload.runAsUid !== 0 && (pinned.stats.mode & 0o6000) !== 0) {
          throw new RunnerError("binary_unsafe", "`execPath` carries a setuid/setgid bit.", {
            execPath: payload.execPath,
          });
        }
        // Same path-chain check as `prepare`: the directories above the binary
        // must still be root-owned and non-writable — the grant was minted
        // against a snapshot of the host, and a user-writable parent could have
        // been made writable (or the file swapped) since.
        assertRootOwnedPathChain(payload.execPath);
        // Same denylist rule as `prepare`: a signed grant must not be able to
        // hand the executor a shell it would have refused to prepare.
        assertDenylisted(payload.execPath, { execPath: payload.execPath });
        // The hash streams the PINNED inode through its /proc/self/fd magic
        // link — the same dentry the descriptor (and the later exec) holds,
        // never a re-resolved path.
        const actualSha256 = await this.hashFile(pinned.hashPath);
        const expected = Buffer.from(payload.binarySha256, "hex");
        const actual = Buffer.from(actualSha256, "hex");
        if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
          throw new RunnerError("binary_changed", "The binary differs from the pinned sha256.", {
            execPath: payload.execPath,
            expected: payload.binarySha256,
            actual: actualSha256,
          });
        }

        // Checkpoint (F02): cancel/shutdown may have landed while the re-check
        // and the sha256 streamed above — the hash is the one await before the
        // spawn. Settle without spending the jti and without spawning: the grant
        // stays valid for a retry, and the bounded shutdown cannot hang on a
        // command that never started.
        if (attempt.isCancelling) {
          return this.settleCancelled(attempt, payload, caller, startedAt, snap);
        }

        // Fail-closed without a trustworthy fd-exec shim: falling back to a
        // path exec would reopen the hash-to-exec window this pipeline just
        // closed. Checked before `jti.claim` so the grant stays valid for a
        // retry once the shim is installed.
        assertShimUsable(snap.config.shimPath, this.enforceShimOwnership);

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
        // two calls: re-apply the same conservative "not writable by the caller"
        // predicate so root never runs inside a directory the caller just made
        // writable. Realpath identity matters too — a swapped symlink must not
        // silently redirect the spawn.
        let cwdReal: string;
        try {
          cwdReal = realpathSync(payload.cwd);
        } catch {
          throw new RunnerError("bad_request", "`cwd` vanished.", { reason: "cwd" });
        }
        if (cwdReal !== payload.cwd) {
          throw new RunnerError("bad_request", "`cwd` now resolves elsewhere.", {
            reason: "cwd",
          });
        }
        let cwdStats: Stats;
        try {
          cwdStats = statSync(payload.cwd);
        } catch {
          throw new RunnerError("bad_request", "`cwd` vanished.", { reason: "cwd" });
        }
        if (
          !cwdStats.isDirectory() ||
          (cwdStats.uid === caller.uid && (cwdStats.mode & 0o200) !== 0) ||
          (cwdStats.mode & 0o022) !== 0
        ) {
          throw new RunnerError("bad_request", "`cwd` is writable by the caller.", {
            reason: "cwd",
          });
        }

        // Every pre-spawn check passed: verified. From here the table allows
        // only claim (or cancel/refuse) — spawn is not reachable yet.
        advance(attempt, "verify");

        // 4. verified -> claimed: spend the jti strictly before the spawn. A
        //    crash between here and the exit must not re-admit the replay. The
        //    guard is defensive — no await separates the checkpoint above from
        //    here — but the table itself refuses claim out of cancelling.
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

        // 5. claimed -> spawned. The child env is built here and nowhere else:
        //    the caller's environment never reaches a privileged run, and
        //    `assertSafeEnv` fails loudly if a future change tries to smuggle
        //    `PATH`/`HOME`/`LANG`/`LD_*` in (the same three keys the executor
        //    owns). On the systemd path these values ride `--setenv=` on a
        //    world-readable cmdline (ps, journald, `systemctl show`), so they
        //    must stay non-secret anyway.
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
        const { proc, unitName } = this.spawnProcess(payload, env, snap.config, pinned);
        // The child holds its own dup of the pinned descriptor from the
        // moment the spawn returns (stdio[3]), so the parent's copy is
        // released NOW — not when the process exits — and a long-running
        // payload never coexists with a daemon-held pin on its inode.
        releasePin();
        attempt.pid = proc.pid;
        attempt.unitName = unitName;
        advance(attempt, "spawn");
        // Deliberately NO post-spawn cancelling checkpoint: nothing awaits
        // between the pre-spawn checkpoint above and `advance("spawn")`, so
        // a cancel cannot land in that window (and a cancel already pending
        // would have made the transition illegal). A cancel that lands
        // during the capped reads below is signalled by the registry's own
        // cancel path.

        // The grant may ask for less than the host ceiling; it can never buy
        // more (the TTL check bounds the claim, the config bounds the run). The
        // registry owns the timer and the SIGTERM -> SIGKILL escalation.
        const timeoutMs = Math.min(payload.timeoutMs, snap.config.maxTimeoutMs);
        this.registry.armTimeout(attempt, timeoutMs);

        // 6. Capped reads on the one shared output budget (F15): the retained
        //    pool is sized so the worst-case JSON inflation of the output still
        //    fits `MAX_UDS_RESPONSE_BYTES` — `too_large` can no longer fire
        //    after the root command already ran.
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

        // 7. spawned (or cancelling) -> reaped: the one legal settle move.
        advance(attempt, "reap");

        const exitCode = proc.exitCode;
        const signal = proc.signalCode === null ? null : String(proc.signalCode);
        const durationMs = Math.max(0, Date.now() - startedAt);
        const outputSha256 = createHash("sha256")
          .update(stdout.bytes)
          .update(Buffer.from([0x00]))
          .update(stderr.bytes)
          .digest("hex");

        // The shim's own failure signature: exit 127 with its stderr marker
        // means the execve of the pinned descriptor failed and the payload
        // NEVER ran. That is a failed exec, not a payload exit code — it is
        // refused fail-closed as exec_failed (audited as a refusal, like every
        // other RunnerError) instead of a normal result. A payload that itself
        // exits 127 without the marker is an ordinary result; the marker is
        // written only by the shim, only when the payload never started, so it
        // always heads the otherwise empty stderr stream (fdexec.ts
        // SHIM_FAILURE_PREFIX).
        const stderrText = Buffer.from(stderr.bytes).toString("utf8");
        if (exitCode === 127 && stderrText.startsWith(SHIM_FAILURE_PREFIX)) {
          // Never fall back to a path exec (that would reopen the TOCTOU
          // window the shim exists to close) and never report the shim's own
          // 127 as if the payload had run.
          throw new RunnerError(
            "exec_failed",
            `the fd-exec shim could not exec the pinned binary (${stderrText.trim()})`,
          );
        }

        // 8. One audit line per finished exec; raw output stays out of it. The
        //    event comes from the attempt's recorded facts, not from scattered
        //    flags: timedOut, then cancel-requested, then a plain exec.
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
          // Bytes the process actually produced (the retained prefix is what
          // `stdout` carries; `*Truncated` says the cap cut it).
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
      } finally {
        // Every exit path releases the parent's pin exactly once — already
        // released after a successful spawn (see releasePin above), so this
        // is a no-op there and the real release on every pre-spawn path.
        releasePin();
      }
    } catch (error) {
      if (attempt !== undefined) {
        // An error after the spawn must not leave the tree running
        // unsupervised now that its slot is about to be released.
        if (attempt.pid !== null && !attempt.isTerminal) {
          this.registry.signalTree(attempt, "SIGKILL");
        }
        // Best-effort terminal move on the error path; the original error wins.
        if (!attempt.isTerminal) attempt.transition("refuse");
      }
      // 9. Every refusal is audited with whatever the pipeline knew; anything
      //    that is not a typed refusal becomes `internal_error`.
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

  /**
   * The cancel-settle path (F02): the attempt is `cancelling`, so reaping it
   * here is the legal terminal move for a cancel that landed before the
   * spawn. The jti is NOT spent and nothing was spawned — the grant stays
   * valid for a retry. Audited as `cancelled`, answered with the same result
   * shape a killed run would produce.
   */
  private settleCancelled(
    attempt: ExecAttempt,
    payload: SudoGrantPayload,
    caller: { uid: number; pid?: number },
    startedAt: number,
    snap: HostSnapshot,
  ): ExecdExecResult {
    attempt.transition("reap");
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

  /**
   * Interrupts one running exec through the registry, which owns the tree
   * signalling and the SIGKILL escalation. Only the owning uid may kill its
   * own tree; never throws on an already-dead process.
   */
  cancel(jti: string, callerUid: number): boolean {
    return this.registry.cancel(jti, callerUid);
  }

  /** Bounded graceful shutdown: the registry flags, signals and waits. */
  shutdown(): Promise<void> {
    return this.registry.shutdown();
  }

  // --- spawning ----------------------------------------------------------------------

  private systemdScopeAvailable(config: ExecdRuntimeConfig): boolean {
    // The one source of the switch (F06): `config.useSystemdScope`.
    if (!config.useSystemdScope) return false;
    if (Bun.which("systemd-run", { PATH: FIXED_PATH }) === null) return false;
    return existsSync(SYSTEMD_SYSTEM_DIR);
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
   *
   * This seam IS the fd-exec spawn: the pinned descriptor rides as stdio
   * fd 3 in both branches and the shim execs it, so no path is resolved at
   * exec time; everything around it (the claimed → spawned transition, the
   * registry's kill path) is unchanged by that.
   */
  private spawnProcess(
    payload: SudoGrantPayload,
    env: Record<string, string>,
    config: ExecdRuntimeConfig,
    pinned: PinnedBinary,
  ) {
    // The payload argv rides behind the shim: [shim, execPath, ...argv], and
    // the pinned descriptor goes out-of-band as stdio fd 3. The shim execs
    // /proc/self/fd/3 — the same inode that was checked and hashed — so no
    // path is resolved at exec time (fdexec.ts, shim/execveat-shim.c).
    const command = shimArgv(config.shimPath, payload.execPath, payload.argv);
    const spawnPgid = () =>
      this.spawnFn(command, {
        cwd: payload.cwd,
        env,
        detached: true,
        uid: payload.runAsUid,
        gid: payload.runAsGid,
        stdio: ["ignore", "pipe", "pipe", pinned.fd],
      });

    if (this.systemdScopeAvailable(config)) {
      const { unitName, args } = systemdScopeArgs(payload, env, config, command);
      try {
        const systemdRun = Bun.which("systemd-run", { PATH: FIXED_PATH }) ?? "/usr/bin/systemd-run";
        return {
          proc: this.spawnFn([systemdRun, ...args], {
            // `systemd-run` only wraps the payload; the payload's environment
            // is built from `--setenv`. Besides that, `detached: true` makes
            // `-pid` a real process group, so the PGID fallback in
            // `signalTree` can reach the wrapper even if `systemctl kill`
            // fails. The pinned descriptor rides as fd 3 through
            // `systemd-run --scope` to the shim (verified on the target host).
            env: { PATH: FIXED_PATH },
            detached: true,
            stdio: ["ignore", "pipe", "pipe", pinned.fd],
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

export { RunnerError } from "./errors";
