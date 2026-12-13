import { createHash, timingSafeEqual } from "node:crypto";
import {
  createReadStream,
  existsSync,
  lstatSync,
  realpathSync,
  type Stats,
  statSync,
} from "node:fs";
import { dirname } from "node:path";
import {
  type ExecdErrorCode,
  type ExecdExecResult,
  type ExecdPrepareResult,
  MAX_UDS_RESPONSE_BYTES,
} from "@muzzle/protocol/execd";
import type { HostState } from "@muzzle/protocol/host-state";
import {
  SUDO_REQUEST_LIMITS,
  type SudoGrantEnvelope,
  type SudoGrantPayload,
} from "@muzzle/protocol/sudo";
import { type AuditEvent, type AuditSink, type AuditStatus } from "./audit";
import { EXECD_DEFAULTS, type ExecdRuntimeConfig, type GrantKeySet } from "./config";
import { assertNotInterpreter, assertSafeEnv, InvariantError } from "./invariants";
import { type JtiStore } from "./jti-store";
import { verifyGrant } from "./verify";

/**
 * The v1 execution half of the sudo gate (Phase 2 plan §4.2). `prepare` is
 * the read-only pre-flight (fixed-PATH resolution, root-owned binary + path
 * chain, caller-safe cwd, argv limits, a denylist sanity guard, streaming
 * sha256 — last and single-flighted, so refused requests never hash); `exec`
 * is the verified spawn (re-check the binary and the denylist, spend the jti,
 * clean env, timeout SIGTERM -> SIGKILL, capped reads with draining); `cancel`
 * and `shutdown` kill process trees.
 *
 * There is no policy and no profile any more: the Hub signs one exact command
 * and the executor runs exactly that command. What is left here is the
 * envelope — which file may be executed at all — not a judgement about which
 * command is acceptable.
 *
 * Isolation is `systemd-run --scope` when the compiled-in config enables it
 * and a real systemd is present; otherwise a detached PGID killed through
 * `process.kill(-pid, ...)` — and a root run refuses outright when no scope
 * is available (`requireSystemdScopeForRoot`). The TOCTOU window
 * between the sha256 re-check and `execve` is mitigated, not closed: the
 * binary's whole directory chain must be root-owned and non-writable
 * (`assertRootOwnedPathChain`), so only a root writer inside the chain can
 * still swap the file; the full fd-exec fix is TODO v2
 * (`docs/design/spike-fexecve-result.md`).
 */

/** The one PATH the executor resolves commands through — never `process.env.PATH`. */
const FIXED_PATH = "/usr/sbin:/usr/bin:/sbin:/bin";

/** SIGTERM -> SIGKILL grace window shared by timeout, cancel and shutdown. */
const KILL_GRACE_MS = 3_000;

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

/** A typed refusal: the server maps `code` onto the UDS error vocabulary. */
export class RunnerError extends Error {
  readonly code: ExecdErrorCode;
  readonly details?: Record<string, unknown>;

  constructor(code: ExecdErrorCode, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = "RunnerError";
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}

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
 * TOCTOU mitigation without fd-exec (the spike in
 * `docs/design/spike-fexecve-result.md` §1 specced the full `open(O_PATH)` +
 * `execveat` fix; this is the cheap half that ships now). Every directory
 * from `dirname(execPath)` up to and including `/` must be root-owned and
 * free of the group/world write bits: a user-writable parent would let the
 * caller swap the binary (or shadow a path component) between the sha256
 * re-check and `execve`, which is the practical vector for an unprivileged
 * agent. What remains is only a root writer inside the chain — the residual
 * window the fd-exec TODO v2 would close completely.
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

/** One reserved exec slot: who owns it and how to kill its tree. */
interface InFlightEntry {
  uid: number;
  /** PGID of the spawned process; `null` until the spawn lands. */
  pid: number | null;
  /** systemd scope unit, when the spawn went through `systemd-run`. */
  unitName: string | null;
  /** Set by `cancel()`; the audit maps it to the `cancelled` event. */
  cancelled: boolean;
  /** The cancel path's delayed SIGKILL; cleared when the exec settles. */
  killTimer?: ReturnType<typeof setTimeout>;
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
  /** The compiled-in ceilings (no file, no override path on a real host). */
  config: ExecdRuntimeConfig;
  /**
   * The current `host.json`: SIGHUP re-reads `allowedUids`/`allowedExclaves`
   * under the running executor, and `hostId` is immutable across reloads.
   */
  host: () => HostState;
  /** The current grant keys: SIGHUP re-reads `grant-keys.json`. */
  keys: () => GrantKeySet;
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
}

export class Executor {
  private readonly config: ExecdRuntimeConfig;
  private readonly host: () => HostState;
  private readonly keys: () => GrantKeySet;
  private readonly jti: JtiStore;
  private readonly audit: AuditSink;
  private readonly spawnFn: ExecdSpawnFn;

  private readonly active = new Map<string, InFlightEntry>();
  private readonly pending = new Set<Promise<unknown>>();
  private shutdownPromise: Promise<void> | null = null;
  /**
   * In-flight `prepare` hashes keyed by binary (F03): a burst of prepares for
   * the same command shares one sha256 stream instead of fanning out one
   * stream per request.
   */
  private readonly preparingHashes = new Map<string, Promise<string>>();

  constructor(options: RunnerOptions, seams: ExecutorSeams = {}) {
    this.config = options.config;
    this.host = options.host;
    this.keys = options.keys;
    this.jti = options.jti;
    this.audit = options.audit;
    this.spawnFn = seams.spawn ?? ((argv, spawnOptions) => Bun.spawn(argv, spawnOptions));
  }

  /** The live number of reserved exec slots (tests, server-side ceiling). */
  get inFlight(): number {
    return this.active.size;
  }

  /**
   * `hostId` for every result and audit line. Read through the getter, so a
   * SIGHUP reload cannot leave the executor and the server naming different
   * hosts; `index.ts` refuses a reload that would change it.
   */
  private hostId(): string {
    return this.host().hostId;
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
    const hash = sha256File(execPath).finally(() => {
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
   * and `exec` re-proves every fact before spawning.
   */
  async prepare(
    request: { command: string; args?: string[]; cwd?: string },
    callerUid: number,
  ): Promise<ExecdPrepareResult> {
    const command = request.command;
    if (
      typeof command !== "string" ||
      command.length === 0 ||
      command.length > SUDO_REQUEST_LIMITS.maxCommandLength ||
      command.includes("/") ||
      command.includes("\0") ||
      command === "." ||
      command === ".."
    ) {
      throw new RunnerError("bad_request", "`command` must be a bare command name.", {
        reason: "command",
      });
    }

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
    // spent (residual root-writer TOCTOU and the fd-exec TODO: see
    // `assertRootOwnedPathChain`).
    assertRootOwnedPathChain(execPath);

    let cwd: string;
    let cwdStats: Stats;
    try {
      cwd = realpathSync(request.cwd ?? "/");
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

    const args = request.args ?? [];
    if (args.length > SUDO_REQUEST_LIMITS.maxArgs) {
      throw new RunnerError("bad_request", `Too many args (max ${SUDO_REQUEST_LIMITS.maxArgs}).`);
    }
    for (const arg of args) {
      if (
        typeof arg !== "string" ||
        arg.length > SUDO_REQUEST_LIMITS.maxArgLength ||
        arg.includes("\0")
      ) {
        throw new RunnerError(
          "bad_request",
          `Every arg must be a NUL-free string of at most ${SUDO_REQUEST_LIMITS.maxArgLength} chars.`,
        );
      }
    }

    // The denylist is a sanity guard, not a security boundary (see
    // `invariants.ts`): it keeps `sudo_exec("bash", ["-c", …])` from being the
    // obvious first move and keeps the audit trail legible.
    assertDenylisted(execPath, { command, execPath });

    // The hash is the most expensive step, so it runs last: a request that
    // fails any cheap check above never streams the binary (F03). Concurrent
    // prepares of the same command share one hash (see `hashForPrepare`).
    const binarySha256 = await this.hashForPrepare(execPath);

    return {
      hostId: this.hostId(),
      callerUid,
      command,
      execPath,
      binarySha256,
      argv: args,
      cwd,
      maxTimeoutMs: this.config.maxTimeoutMs,
      maxOutputBytes: this.config.maxOutputBytes,
    };
  }

  // --- exec ------------------------------------------------------------------------

  /**
   * Verifies one envelope and runs it. The public wrapper exists so
   * `shutdown` can await every in-flight exec; `runExec` carries the pipeline.
   */
  async exec(
    envelope: SudoGrantEnvelope,
    caller: { uid: number; pid?: number },
  ): Promise<ExecdExecResult> {
    const run = this.runExec(envelope, caller);
    this.pending.add(run);
    try {
      return await run;
    } finally {
      this.pending.delete(run);
    }
  }

  private async runExec(
    envelope: SudoGrantEnvelope,
    caller: { uid: number; pid?: number },
  ): Promise<ExecdExecResult> {
    const startedAt = Date.now();
    let payload: SudoGrantPayload | undefined;
    // Only the call that actually inserted the slot may delete it in
    // `finally`: a concurrent replay of an in-flight jti throws before
    // `active.set`, and must not erase the legitimate running entry.
    let slotOwned = false;
    let inFlight: InFlightEntry | undefined;

    try {
      // 1. Verify — the only trust anchor; nothing is trusted before it
      //    passes. The key set is read once and used for the whole call.
      const outcome = verifyGrant({
        envelope,
        keys: this.keys(),
        host: this.host(),
        limits: this.config,
        callerUid: caller.uid,
        nowMs: Date.now(),
      });
      if (!outcome.ok) {
        throw new RunnerError(outcome.code, outcome.message, outcome.details);
      }
      payload = outcome.payload;

      // 2. Concurrency ceilings — checked and reserved synchronously, before
      //    the first await, so two connections cannot race for the last slot.
      if (this.active.size >= this.config.maxConcurrentExecs) {
        throw new RunnerError(
          "executor_busy",
          `All ${this.config.maxConcurrentExecs} exec slots are busy.`,
        );
      }
      let perUid = 0;
      for (const inFlight of this.active.values()) {
        if (inFlight.uid === caller.uid) perUid += 1;
      }
      if (perUid >= this.config.maxConcurrentPerUid) {
        throw new RunnerError(
          "executor_busy",
          `Uid ${caller.uid} already runs ${this.config.maxConcurrentPerUid} command(s).`,
        );
      }
      if (this.active.has(payload.jti)) {
        // The same jti is still in flight: a second spend of it is a replay
        // even before the SQLite store sees it, and the slot map stays 1:1.
        throw new RunnerError("grant_replayed", "Grant jti is already in flight.", {
          jti: payload.jti,
        });
      }
      const activeEntry: InFlightEntry = {
        uid: caller.uid,
        pid: null,
        unitName: null,
        cancelled: false,
      };
      inFlight = activeEntry;
      this.active.set(payload.jti, activeEntry);
      slotOwned = true;

      // 3. Binary re-check: the file must still be exactly what the grant
      //    pinned (TOCTOU between prepare and exec, §4.2).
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
      let binaryStats: Stats;
      try {
        binaryStats = lstatSync(payload.execPath);
      } catch {
        throw new RunnerError("binary_not_found", "`execPath` vanished.", {
          execPath: payload.execPath,
        });
      }
      if (!binaryStats.isFile() || binaryStats.uid !== 0 || (binaryStats.mode & 0o022) !== 0) {
        throw new RunnerError("binary_unsafe", "`execPath` is no longer a safe binary.", {
          execPath: payload.execPath,
        });
      }
      // Same setuid/setgid rule as `prepare` (F08): the grant's `runAsUid`
      // is the authority, and a non-root run must not escalate silently.
      if (payload.runAsUid !== 0 && (binaryStats.mode & 0o6000) !== 0) {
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
      const actualSha256 = await sha256File(payload.execPath);
      const expected = Buffer.from(payload.binarySha256, "hex");
      const actual = Buffer.from(actualSha256, "hex");
      if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
        throw new RunnerError("binary_changed", "The binary differs from the pinned sha256.", {
          execPath: payload.execPath,
          expected: payload.binarySha256,
          actual: actualSha256,
        });
      }

      // Cancel/shutdown may have landed while the re-check and the sha256
      // streamed above: the slot exists from the reservation on, so
      // `cancel()` (or `drain()`) can flag the entry even before the spawn.
      // Settle without spending the jti and without spawning — the grant
      // stays valid for a retry, and `drain()` cannot hang on a command that
      // never started (F02).
      if (activeEntry.cancelled || this.shutdownPromise !== null) {
        const cancelledDurationMs = Math.max(0, Date.now() - startedAt);
        const cancelledSha256 = createHash("sha256")
          .update(Buffer.from([0x00]))
          .digest("hex");
        this.audit.write({
          ts: new Date().toISOString(),
          event: "cancelled",
          hostId: this.hostId(),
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

      // Fail-closed for root: without a scope a root command would run
      // unconflicted — no control-group tree for `systemctl kill`, no
      // TasksMax/MemoryMax ceilings. Checked before `jti.claim` so a host
      // that lost systemd refuses without spending the grant: the jti stays
      // valid for a restart that brings the scope back.
      if (
        payload.runAsUid === 0 &&
        this.config.requireSystemdScopeForRoot !== false &&
        !this.systemdScopeAvailable()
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

      // 4. Spend the jti before the spawn: a crash between here and the exit
      //    must not re-admit the replay.
      const claim = this.jti.claim(payload.jti, payload.exp, Date.now());
      if (!claim.ok) {
        throw new RunnerError("grant_replayed", "Grant jti was already spent.", {
          jti: payload.jti,
        });
      }

      // 5-7. Clean env, spawn, timeout and capped reads.
      // The child env is built here and nowhere else: the caller's environment
      // never reaches a privileged run, and `assertSafeEnv` fails loudly if a
      // future change tries to smuggle `PATH`/`HOME`/`LANG`/`LD_*` in (the
      // same three keys the executor owns). On the systemd path these values
      // ride `--setenv=` on a world-readable cmdline (ps, journald,
      // `systemctl show`), so they must stay non-secret anyway.
      const env: Record<string, string> = {
        PATH: FIXED_PATH,
        // `/root` is only meaningful for a root run; a non-root run gets the
        // neutral `/` rather than a home it cannot read.
        HOME: payload.runAsUid === 0 ? "/root" : "/",
        LANG: "C.UTF-8",
      };
      assertSafeEnv(env);
      const { proc, unitName } = this.spawnProcess(payload, env);
      activeEntry.pid = proc.pid;
      activeEntry.unitName = unitName;
      if (activeEntry.cancelled) {
        // `cancel` landed while the re-check/hashing ran: finish the kill.
        this.signalTree(activeEntry, "SIGTERM");
      }

      // The grant may ask for less than the host ceiling; it can never buy
      // more (the TTL check bounds the claim, the config bounds the run).
      const timeoutMs = Math.min(payload.timeoutMs, this.config.maxTimeoutMs);
      let timedOut = false;
      let killTimer: ReturnType<typeof setTimeout> | undefined;
      const timeoutTimer = setTimeout(() => {
        timedOut = true;
        this.signalTree(activeEntry, "SIGTERM");
        killTimer = setTimeout(() => this.signalTree(activeEntry, "SIGKILL"), KILL_GRACE_MS);
        killTimer.unref();
      }, timeoutMs);
      timeoutTimer.unref();

      try {
        const perStreamCap = Math.min(payload.maxOutputBytes, this.config.maxOutputBytes);
        // The retained pool is shared by both streams and sized so the
        // worst-case JSON inflation of the output still fits
        // `MAX_UDS_RESPONSE_BYTES` — `too_large` can no longer fire after
        // the root command already ran (F15).
        const frameBudget = Math.floor(
          (MAX_UDS_RESPONSE_BYTES - FRAME_RESERVE_BYTES) / MAX_JSON_BYTES_PER_RAW_BYTE,
        );
        const budget: OutputBudget = { limit: Math.min(perStreamCap, frameBudget), kept: 0 };
        const [stdout, stderr] = await Promise.all([
          readCapped(proc.stdout, budget),
          readCapped(proc.stderr, budget),
          proc.exited,
        ]);

        const exitCode = proc.exitCode;
        const signal = proc.signalCode === null ? null : String(proc.signalCode);
        const durationMs = Math.max(0, Date.now() - startedAt);
        const outputSha256 = createHash("sha256")
          .update(stdout.bytes)
          .update(Buffer.from([0x00]))
          .update(stderr.bytes)
          .digest("hex");

        // 10. One audit line per finished exec; raw output stays out of it.
        const event: AuditEvent = timedOut
          ? "timeout"
          : activeEntry.cancelled
            ? "cancelled"
            : "exec";
        const status: AuditStatus = timedOut
          ? "timeout"
          : activeEntry.cancelled
            ? "cancelled"
            : "ok";
        this.audit.write({
          ts: new Date().toISOString(),
          event,
          hostId: this.hostId(),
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
        clearTimeout(timeoutTimer);
        if (killTimer !== undefined) clearTimeout(killTimer);
      }
    } catch (error) {
      // 11. Every refusal is audited with whatever the pipeline knew; anything
      //     that is not a typed refusal becomes `internal_error`.
      if (error instanceof RunnerError) {
        this.auditRefused(caller, payload, error.code);
        throw error;
      }
      const message = error instanceof Error ? error.message : String(error);
      this.auditRefused(caller, payload, `internal_error: ${message}`);
      throw new RunnerError("internal_error", `Unexpected executor failure: ${message}`);
    } finally {
      if (inFlight?.killTimer !== undefined) clearTimeout(inFlight.killTimer);
      if (slotOwned && payload !== undefined) this.active.delete(payload.jti);
    }
  }

  private auditRefused(
    caller: { uid: number; pid?: number },
    payload: SudoGrantPayload | undefined,
    reason: string,
  ): void {
    this.audit.write({
      ts: new Date().toISOString(),
      event: "refused",
      hostId: this.hostId(),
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
   * Interrupts one running exec. Only the owning uid may kill its own tree;
   * SIGTERM goes to the whole group (or the scope unit), SIGKILL follows
   * after the grace window. Never throws on an already-dead process.
   */
  cancel(jti: string, callerUid: number): boolean {
    const entry = this.active.get(jti);
    if (entry === undefined || entry.uid !== callerUid) return false;
    entry.cancelled = true;
    this.signalTree(entry, "SIGTERM");
    // A second `cancel` must not orphan the first timer.
    if (entry.killTimer === undefined) {
      entry.killTimer = setTimeout(() => this.signalTree(entry, "SIGKILL"), KILL_GRACE_MS);
      entry.killTimer.unref();
    }
    return true;
  }

  /** SIGTERM every live tree, SIGKILL after the grace window, await all execs. */
  shutdown(): Promise<void> {
    this.shutdownPromise ??= this.drain();
    return this.shutdownPromise;
  }

  private async drain(): Promise<void> {
    for (const entry of this.active.values()) {
      // Flag BEFORE signalling: an exec still in the re-check/sha256 phase
      // has no tree to signal, and this flag is what its pre-spawn check
      // reads to settle without spawning (F02).
      entry.cancelled = true;
      this.signalTree(entry, "SIGTERM");
    }
    const killer = setTimeout(() => {
      for (const entry of this.active.values()) this.signalTree(entry, "SIGKILL");
    }, KILL_GRACE_MS);
    killer.unref();
    await Promise.allSettled([...this.pending]);
    clearTimeout(killer);
  }

  /**
   * Signals the whole tree: `systemctl kill --kill-who=all` for a scope unit,
   * the process group for a detached spawn. An already-gone tree (ESRCH) is
   * success, not failure.
   */
  private signalTree(entry: InFlightEntry, signal: "SIGTERM" | "SIGKILL"): void {
    // Belt and braces: the scope unit is the authoritative tree, but the
    // payload also lives in the spawned process's process group. Killing both
    // means a transient `systemctl` failure (or a systemd-run that fell back
    // to a plain spawn mid-flight) can never leave a command running.
    if (entry.unitName !== null) {
      try {
        const systemctl = Bun.which("systemctl", { PATH: FIXED_PATH }) ?? "/usr/bin/systemctl";
        const proc = Bun.spawn(
          // `systemctl` defaults a bare name to `.service`; the scope suffix is
          // mandatory or every kill silently misses the unit.
          [systemctl, "kill", "--kill-who=all", `--signal=${signal}`, `${entry.unitName}.scope`],
          { stdin: "ignore", stdout: "ignore", stderr: "pipe", env: { PATH: FIXED_PATH } },
        );
        void proc.exited
          .then(async (code) => {
            if (code === 0) return;
            const stderr = await new Response(proc.stderr).text();
            this.audit.write({
              ts: new Date().toISOString(),
              event: "refused",
              hostId: this.hostId(),
              status: "error",
              reason: `systemctl kill ${signal} ${entry.unitName} exited ${code}: ${stderr.trim()}`,
            });
          })
          .catch(() => {});
      } catch (error) {
        this.audit.write({
          ts: new Date().toISOString(),
          event: "refused",
          hostId: this.hostId(),
          status: "error",
          reason: `systemctl kill ${signal} failed to start: ${error instanceof Error ? error.message : String(error)}`,
        });
      }
    }
    if (entry.pid === null) return;
    try {
      process.kill(-entry.pid, signal);
    } catch {
      // ESRCH: the group is already gone — cancel/shutdown must not throw.
    }
  }

  // --- spawning ----------------------------------------------------------------------

  private systemdScopeAvailable(): boolean {
    // The one source of the switch (F06): `config.useSystemdScope`. The old
    // `RunnerOptions.useSystemdScope` duplicate could only ever narrow it,
    // and `index.ts` passed the config value through verbatim anyway.
    if (!this.config.useSystemdScope) return false;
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
   */
  private spawnProcess(payload: SudoGrantPayload, env: Record<string, string>) {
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

    if (this.systemdScopeAvailable()) {
      const { unitName, args } = systemdScopeArgs(payload, env, this.config);
      try {
        const systemdRun = Bun.which("systemd-run", { PATH: FIXED_PATH }) ?? "/usr/bin/systemd-run";
        return {
          proc: this.spawnFn([systemdRun, ...args], {
            stdin: "ignore",
            stdout: "pipe",
            stderr: "pipe",
            // `systemd-run` only wraps the payload; the payload's environment
            // is built from `--setenv`. Besides that, `detached: true` makes
            // `-pid` a real process group, so the PGID fallback in
            // `signalTree` can reach the wrapper even if `systemctl kill`
            // fails.
            env: { PATH: FIXED_PATH },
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
        if (payload.runAsUid === 0 && this.config.requireSystemdScopeForRoot !== false) {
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
