/**
 * `sudo_exec` — the only MCP tool of the Sudo Gate (Phase 3, see
 * `docs/design/sudo-gate.md`). An adapted port of the pre-tunnel tool
 * with the spawn moved out: `clients/basic` stays an unprivileged process and
 * every privileged run goes through `muzzle-execd` over the UDS.
 *
 * The pipeline is fail-closed end to end:
 *
 * 1. **prepare (UDS)** — the executor observes the request (fixed-PATH
 *   resolution, root-owned binary, hash, argv/cwd) and returns the exec path,
 *   the binary hash, the normalized argv/cwd and the host's ceilings. Nothing
 *   here decides what may run; the Hub does, and the executor re-proves the
 *   facts before it spawns.
 * 2. **sudo.request (Hub)** — the one-shot grant rides the `OpResult` on the
 *    sync `always` policy; the `approve` policy answers `waiting_human` and
 *    the grant is minted only at `operations.claim` (0.10.0 PR 2). A fresh
 *    per-call `idempotencyKey` dedupes retries; a transport failure on the
 *    request fails closed with `sudo_transport_lost` (the grant is one-shot
 *    and there is no recovery read any more).
 * 3. **Final gate** — the revoke epoch is captured before the Hub round-trip
 *    and re-checked right before the exec: a `sudo.revoke` processed while the
 *    request was in flight still refuses the run (H1, Race B).
 * 4. **exec (UDS)** — the grant is handed to `muzzle-execd`; an in-flight
 *   `sudo.revoke { killInFlight: true }` cancels it by `jti`.
 * 5. **sudo.report (Hub)** — fire-and-forget audit row; a broken report never
 *   breaks the command answer.
 *
 * No shell anywhere: args go to the process directly, so a command string
 * cannot smuggle a pipeline past the policy check.
 */

import type { ExecdExecResult } from "@muzzle/protocol/execd";
import {
  readGrantJti,
  SUDO_REQUEST_LIMITS,
  type SudoGrantEnvelope,
  type SudoReportParams,
  type SudoRequestParams,
  type SudoRequestResult,
  type SudoRevokeEventPayload,
} from "@muzzle/protocol/sudo";
import { SUDO_ARGS_LIMITS } from "@muzzle/protocol/sudo-dto";
import {
  type CompileOptions,
  IsArrayOf,
  IsInt,
  IsOptional,
  IsString,
  JsonSchema,
  Matches,
  Max,
  MaxLength,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Validator,
} from "@muzzle/validator";
import { type Api, ApiOpError, ApiTransportError } from "../api";
import type { ExecdClient } from "../execd/client";
import { Tool } from ".";
import {
  claimOperationOnce,
  INLINE_APPROVAL_WAIT_MS,
  type InlineWaitOptions,
  type OperationContinuation,
  OperationContinuationError,
  operationConsumedResult,
  operationTerminalResult,
  readSudoExecClaim,
  waitInlineForOperation,
} from "./operations";

interface SudoExecInput {
  command: string;
  args?: string[];
  cwd?: string;
  reason: string;
  timeoutMs?: number;
}

// --- input DTO (AGENTS.md: tool input validation goes through @muzzle/validator) --

const {
  maxCommandLength: MAX_COMMAND_LENGTH,
  maxCwdLength: MAX_CWD_LENGTH,
  maxReasonLength: MAX_REASON_LENGTH,
  minTimeoutMs: MIN_TIMEOUT_MS,
  maxTimeoutMs: MAX_TIMEOUT_MS,
} = SUDO_REQUEST_LIMITS;

const COMMAND_REQUIRED_MESSAGE = "command is required";
const COMMAND_MAX_MESSAGE = `command must be at most ${MAX_COMMAND_LENGTH} characters`;
const REASON_REQUIRED_MESSAGE = "reason is required";
const REASON_MAX_MESSAGE = `reason must be at most ${MAX_REASON_LENGTH} characters`;
const CWD_STRING_MESSAGE = "cwd must be a string";
const CWD_MAX_MESSAGE = `cwd must be at most ${MAX_CWD_LENGTH} characters`;
const TIMEOUT_INT_MESSAGE = "timeoutMs must be an integer";
const TIMEOUT_RANGE_MESSAGE = `timeoutMs must be between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}`;

/**
 * The `sudo_exec` tool input. Field order is the historical check order
 * (command, reason, args, cwd, timeoutMs); the messages are the contract the
 * tests assert. `@Matches(/\S/)` runs before `@MaxLength` so a whitespace-only
 * oversized value answers "required", not "too long". The `args` item messages
 * render `$property` as the item path (`args[1]`), keeping the exact per-index
 * texts the tests assert. Exported for the catalog parity tests
 * (catalog.test.ts).
 */
@JsonSchema({
  fields: {
    command: {
      description: "Executable or command name to run (no shell, no path traversal)",
    },
    args: { description: "Arguments passed to the command directly (no shell)" },
    cwd: { description: "Optional working directory" },
    reason: {
      description: "Why this command must run; recorded in the audit log",
    },
    timeoutMs: {
      description: `Execution budget in ms; values outside ${SUDO_REQUEST_LIMITS.minTimeoutMs}..${SUDO_REQUEST_LIMITS.maxTimeoutMs} are rejected, the grant is clamped to the host's budget`,
    },
  },
  note: "Two-stage timeout policy: timeoutMs outside the wire SUDO_REQUEST_LIMITS is rejected at the DTO; an in-range value above the host's budget is clamped to the host budget in tools/sudo.ts execute(). Unknown keys are rejected. 0.10.0 PR 2: the approve policy answers waiting_human with an operationId — the tool waits briefly inline (abortable, ~5 s) and either claims seamlessly via operations.claim or returns the structured waiting_human result (poll wait_for_operation); a transport failure on sudo.request fails closed with sudo_transport_lost (the grant is one-shot, never re-minted).",
})
export class SudoExecInputDto extends Validator implements SudoExecInput {
  @MaxLength(MAX_COMMAND_LENGTH, COMMAND_MAX_MESSAGE)
  @Matches(/\S/, COMMAND_REQUIRED_MESSAGE)
  @IsString(COMMAND_REQUIRED_MESSAGE)
  command: string;

  @MaxLength(MAX_REASON_LENGTH, REASON_MAX_MESSAGE)
  @Matches(/\S/, REASON_REQUIRED_MESSAGE)
  @IsString(REASON_REQUIRED_MESSAGE)
  reason: string;

  @IsArrayOf("string", {
    message: "$property must be an array of strings",
    // 0.10.12 (DRY-15): the limits are the shared @muzzle/protocol/sudo-dto
    // contract (same values as before); the messages stay here.
    ...SUDO_ARGS_LIMITS,
    maxSizeMessage: "$property must be at most $constraint1 entries",
    itemMessage: "$property must be a string",
    itemMaxLengthMessage: "$property must be at most $constraint1 characters",
    itemNoNulMessage: "$property must not contain NUL",
  })
  @IsOptional()
  args?: string[];

  @MaxLength(MAX_CWD_LENGTH, CWD_MAX_MESSAGE)
  @IsString(CWD_STRING_MESSAGE)
  @IsOptional()
  cwd?: string;

  @Max(MAX_TIMEOUT_MS, TIMEOUT_RANGE_MESSAGE)
  @Min(MIN_TIMEOUT_MS, TIMEOUT_RANGE_MESSAGE)
  @IsInt(TIMEOUT_INT_MESSAGE)
  @IsOptional()
  timeoutMs?: number;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: "arguments must be an object",
  };
}

function messageOnly(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * The shared stdout+stderr output budget of one sudo_exec answer (T15): the
 * same `SUDO_REQUEST_LIMITS.maxOutputBytes` (1 MiB) the Hub mints into every
 * grant and `muzzle-execd` enforces as ONE pool across both streams (its
 * readCapped budget). The client copies that shared-budget behavior, so the
 * agent never receives more than 1 MiB combined even from an executor that
 * would cap each stream separately.
 */
const SHARED_OUTPUT_BUDGET_BYTES = SUDO_REQUEST_LIMITS.maxOutputBytes;

/** Utf8-safe prefix of `text` within `maxBytes` (same rule as tools/inject.ts). */
function truncateUtf8(text: string, maxBytes: number): string {
  const buffer = Buffer.from(text, "utf8");
  if (buffer.length <= maxBytes) return text;
  return buffer.subarray(0, maxBytes).toString("utf8");
}

interface CappedAnswer {
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
}

/**
 * Applies the shared budget to an executor result: stdout keeps its prefix
 * first, stderr gets whatever budget remains, and the truncated flags honestly
 * report the client-side cut on top of the executor's own flags.
 */
function capSharedOutput(result: ExecdExecResult): CappedAnswer {
  const stdoutBytes = Buffer.byteLength(result.stdout, "utf8");
  const stderrBytes = Buffer.byteLength(result.stderr, "utf8");
  if (stdoutBytes + stderrBytes <= SHARED_OUTPUT_BUDGET_BYTES) {
    return {
      stdout: result.stdout,
      stderr: result.stderr,
      stdoutTruncated: false,
      stderrTruncated: false,
    };
  }
  const stdoutKeep = Math.min(stdoutBytes, SHARED_OUTPUT_BUDGET_BYTES);
  const stderrKeep = Math.max(0, SHARED_OUTPUT_BUDGET_BYTES - stdoutKeep);
  return {
    stdout: truncateUtf8(result.stdout, stdoutKeep),
    stderr: truncateUtf8(result.stderr, stderrKeep),
    stdoutTruncated: stdoutKeep < stdoutBytes,
    stderrTruncated: stderrKeep < stderrBytes,
  };
}

function badRequest(message: string): Error {
  return new Error(`muzzle: bad_request: ${message}`);
}

/**
 * Reads the one-shot `jti` out of the grant payload through the shared
 * `readGrantJti`. The jti only feeds the cancel side channel, but an
 * unreadable payload means the grant is not what the Hub signed — fail
 * closed rather than exec blind.
 */
function grantJti(grant: SudoGrantEnvelope): string {
  const jti = readGrantJti(grant);
  if (jti === null) throw new Error("muzzle: sudo_denied: grant is malformed");
  return jti;
}

/**
 * Local validation only pre-checks the shared wire limits
 * (`SUDO_REQUEST_LIMITS`) so a bad call fails before any round-trip. The
 * authoritative check (posture, gate state, risk) is the Hub's — nothing here
 * can approve anything, and there is no profile to steer.
 */
function validateInput(input: unknown): SudoExecInput {
  const result = SudoExecInputDto.validate(input);
  if (!result.ok) throw badRequest(result.issues[0]?.message ?? "Invalid input.");
  return result.value;
}

export class SudoExecTool extends Tool {
  name = "sudo_exec";
  override readonly annotations = {
    title: "Run privileged command",
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: false,
    openWorldHint: true,
  } as const;
  description =
    "Run a command on this host through the Muzzle sudo gate (Linux only). " +
    "The Hub decides: the request is audited and may be denied or held for human approval. " +
    "No shell — args go to the process directly, so pipes/;/$VAR do not expand. " +
    "Explain why in `reason` (it is audited). " +
    "Output is capped at 1 MiB shared across stdout and stderr. " +
    "When approval is required the tool waits briefly for a decision; if none arrives it " +
    "returns a structured waiting_human result with the operationId — poll wait_for_operation " +
    "with it to claim the grant and run the command once approved.";
  // The advertised schema is DERIVED from the DTO above (CR16-12:
  // Dto.toJsonSchema); the DTO remains the validation boundary. The
  // two-stage timeout policy (wire bounds rejected at the DTO, host budget
  // clamped here in execute()) is documented in the @JsonSchema note on
  // SudoExecInputDto.
  inputSchema = SudoExecInputDto.toJsonSchema();

  /**
   * Monotonic epoch bumped by every `sudo.revoke`. Captured before the Hub
   * round-trip leaves and re-checked right before the exec: a revoke processed
   * while the grant was in flight must still refuse the run (H1, Race B) —
   * fail-closed, never "approve won".
   */
  private revokeEpoch = 0;

  /** Active grant `jti`s, cancelled by a `sudo.revoke { killInFlight: true }`. */
  private readonly activeExecs = new Set<string>();

  /**
   * In-flight `sudo.report` promises (F29). The reports are fire-and-forget
   * during the run — a broken report never breaks the answer — but they
   * outlive the `tools/call` task that spawned them: the stdin-EOF shutdown
   * in `index.ts` drains this set inside its grace window, before
   * `session.stop()` would close the session under an in-flight report and
   * lose the audit row.
   */
  private readonly pendingReports = new Set<Promise<void>>();

  /** `sudo.report` calls still on the wire (the shutdown drain, F29). */
  get pendingReportCount(): number {
    return this.pendingReports.size;
  }

  constructor(
    api: Api,
    private readonly execd: ExecdClient,
    options: InlineWaitOptions = {},
  ) {
    super(api);
    this.inlineWaitMs = options.inlineWaitMs ?? INLINE_APPROVAL_WAIT_MS;
    this.api.onSudoRevoke((event) => this.handleRevoke(event));
  }

  /** The inline approval-wait budget (default ~5 s; test seam overrides it). */
  private readonly inlineWaitMs: number;

  /**
   * The `sudo.exec` continuation registered in the OperationContinuationRegistry
   * (0.10.0 PR 2): the `wait_for_operation` ready path claims the operation and
   * runs the command through this adapter. `beforeClaim` fails closed when the
   * gate is closed (the one-shot operation is NOT burned) and captures the
   * revoke epoch for THIS operation; `afterClaim` re-checks that epoch before
   * the exec — a `sudo.revoke` processed while the claim was in flight still
   * refuses the run (H1, Race B) — then execs via execd with the freshly
   * minted grant and reports the outcome. The grant itself never rides an MCP
   * tool result (review B1).
   */
  readonly continuation: OperationContinuation = {
    kind: "sudo.exec",
    beforeClaim: async (ctx) => {
      if (!this.api.sudoEnabled()) {
        throw new OperationContinuationError(
          "sudo_disabled",
          "muzzle: sudo_disabled: sudo is not enabled for this exclave",
        );
      }
      // Capture the revoke epoch keyed by operationId: the re-check in
      // afterClaim refuses the exec when a revoke landed in between.
      this.rememberClaimEpoch(ctx.operationId);
    },
    afterClaim: async (ctx) => {
      const epochBefore = this.forgetClaimEpoch(ctx.operationId);
      const claim = readSudoExecClaim(ctx.claim);
      // The final fail-closed gate (H1, Race B): the approval is only as good
      // as the revoke epoch it was claimed in. A revoke (or an MCP cancel)
      // that landed during the claim refuses the exec; the grant never
      // reaches the executor.
      if (epochBefore === undefined || this.revokeEpoch !== epochBefore) {
        // The grant was minted but never executed: report the terminal
        // outcome so the Hub row does not keep a live-looking grant, then
        // fail closed.
        this.reportNeverExecuted(claim.requestId, claim.grant);
        throw new OperationContinuationError(
          "sudo_revoked",
          "muzzle: sudo_denied: access revoked before the command started",
        );
      }
      if (ctx.signal?.aborted === true) {
        // The claim minted the grant and the MCP cancel landed before the
        // exec: report the terminal outcome (0.10.7 T18) so the Hub row does
        // not keep a live-looking grant, then fail closed.
        this.reportNeverExecuted(claim.requestId, claim.grant);
        throw new OperationContinuationError(
          "sudo_aborted",
          "muzzle: sudo_denied: cancelled before execution",
        );
      }
      return await this.execGrantedAndReport(
        claim.requestId,
        claim.grant,
        claim.timeoutMs,
        ctx.signal,
      );
    },
  };

  /**
   * The revoke epochs captured by `beforeClaim`, keyed by operationId
   * (bounded, FIFO eviction: an evicted operation fails closed in
   * `afterClaim` rather than exec'ing on a stale epoch).
   */
  private readonly claimEpochs = new Map<string, number>();

  /** Caps the in-flight claim epochs so abandoned claims cannot grow it. */
  private static readonly MAX_CLAIM_EPOCHS = 100;

  private rememberClaimEpoch(operationId: string): void {
    if (this.claimEpochs.size >= SudoExecTool.MAX_CLAIM_EPOCHS) {
      const oldest = this.claimEpochs.keys().next().value;
      if (oldest !== undefined) this.claimEpochs.delete(oldest);
    }
    this.claimEpochs.set(operationId, this.revokeEpoch);
  }

  /** Reads and drops one operation's captured epoch (undefined when absent). */
  private forgetClaimEpoch(operationId: string): number | undefined {
    const epoch = this.claimEpochs.get(operationId);
    this.claimEpochs.delete(operationId);
    return epoch;
  }

  /** Fires one `sudo.report` and tracks it until it settles (F29). */
  private trackReport(params: SudoReportParams): void {
    const report: Promise<void> = this.api.sudoReport(params).catch((error: unknown) => {
      console.error(`[muzzle-mcp] sudo.report failed: ${messageOnly(error)}`);
    });
    this.pendingReports.add(report);
    // Self-removing: the drain only ever waits on promises still on the wire.
    void report.finally(() => this.pendingReports.delete(report));
  }

  /**
   * The terminal report for a MINTED-BUT-NEVER-EXECUTED grant (0.10.7 T18):
   * the pre-exec gates refuse the run AFTER the Hub minted the grant, so
   * without this report the Hub row would keep a live-looking grant until
   * exp. exitCode and signal are honestly null and the duration 0 — the
   * payload never ran, so there is no outcome to report. Tracked like every
   * report (the shutdown drain waits on it); a broken report never breaks
   * the refusal. A malformed grant yields no readable jti, so there is
   * nothing to report against — the refusal itself still propagates.
   */
  private reportNeverExecuted(requestId: string, grant: SudoGrantEnvelope): void {
    let jti: string;
    try {
      jti = grantJti(grant);
    } catch {
      return;
    }
    this.trackReport({
      requestId,
      jti,
      exitCode: null,
      signal: null,
      durationMs: 0,
      stdoutBytes: 0,
      stderrBytes: 0,
      truncated: false,
      outputSha256: null,
    });
  }

  /**
   * Waits until every in-flight `sudo.report` has settled (F29). Reports
   * spawned while draining are waited on too; a report that never settles is
   * cut off by the caller's grace window, not by this loop.
   */
  async drainPendingReports(): Promise<void> {
    for (;;) {
      const inFlight = Array.from(this.pendingReports);
      if (inFlight.length === 0) return;
      await Promise.allSettled(inFlight);
    }
  }

  async execute(input: unknown, signal?: AbortSignal): Promise<unknown> {
    const request = validateInput(input);
    // Truthy reads, never `=== true`: the first check narrows the readonly
    // `aborted` flag for the rest of the call, so a later `=== true` would
    // compare against `false | undefined` and never fire.
    if (signal?.aborted) {
      throw new Error("muzzle: sudo_denied: cancelled before execution");
    }
    if (!this.api.sudoEnabled()) {
      throw new Error("muzzle: sudo_disabled: sudo is not enabled for this exclave");
    }

    // Captured before ANY round-trip: a revoke during prepare, the Hub call or
    // the recovery wait must still refuse the exec (H1, Race B).
    const epochBefore = this.revokeEpoch;

    // Step 1 — local fail-closed prepare: the executor observes the request
    // and pins execPath/hash/argv/cwd. No profile rides it any more.
    const prepared = await this.execd.prepare(
      {
        command: request.command,
        ...(request.args !== undefined ? { args: request.args } : {}),
        ...(request.cwd !== undefined ? { cwd: request.cwd } : {}),
      },
      signal,
    );

    // A fresh per-call idempotency key (0.10.0 PR 2): the Hub dedupes a
    // retry on it. The deprecated params.requestId keeps the same value for
    // old servers that still used it as the row key; new servers read only
    // the frame idempotencyKey and generate the operationId themselves.
    const idempotencyKey = `sr_${crypto.randomUUID()}`;

    // The grant always stays within the host's budget (`prepared.maxTimeoutMs`,
    // the executor's compiled-in ceiling): a Hub default must not outlive what
    // the host is willing to run. The host budget itself is clamped to the
    // shared wire bounds, so a bad (or future) executor cannot push an
    // out-of-range default into the Hub.
    const hostBudget = Math.min(
      Math.max(prepared.maxTimeoutMs, SUDO_REQUEST_LIMITS.minTimeoutMs),
      SUDO_REQUEST_LIMITS.maxTimeoutMs,
    );
    const timeoutMs =
      request.timeoutMs === undefined
        ? hostBudget
        : Math.min(Math.max(request.timeoutMs, SUDO_REQUEST_LIMITS.minTimeoutMs), hostBudget);

    const params: SudoRequestParams = {
      requestId: idempotencyKey,
      command: prepared.command,
      execPath: prepared.execPath,
      binarySha256: prepared.binarySha256,
      hostId: prepared.hostId,
      callerUid: prepared.callerUid,
      args: prepared.argv,
      cwd: prepared.cwd,
      reason: request.reason,
      timeoutMs,
    };

    // Step 2 — the Hub decision (0.10.0 PR 2). The sync `always` policy
    // answers `approved` with the one-shot grant; the `approve` policy answers
    // `waiting_human` and the grant is minted only at operations.claim. A
    // transport failure on the request fails closed: the grant is one-shot
    // and there is no recovery read any more.
    let operationRequestId: string;
    let grant: SudoGrantEnvelope;
    let grantTimeoutMs: number;
    let result: SudoRequestResult;
    try {
      result = await this.api.sudoRequest(params, idempotencyKey, signal);
    } catch (error) {
      if (error instanceof ApiOpError && error.code === "operation_already_consumed") {
        // Same-key replay after the operation was consumed: the one-shot
        // grant is never re-minted — answer a clear structured error.
        return {
          status: "error",
          code: "operation_already_consumed",
          message:
            "This sudo request was already consumed (the grant is one-shot and never " +
            "re-minted). Call sudo_exec again to create a fresh request.",
        };
      }
      if (error instanceof ApiTransportError) {
        throw new Error(
          "muzzle: sudo_transport_lost: the sudo.request answer was lost " +
            `(${messageOnly(error)}); the grant is one-shot and cannot be recovered — ` +
            "call sudo_exec again with a fresh request",
        );
      }
      throw error;
    }
    if (result.status === "approved") {
      operationRequestId = result.requestId;
      grant = result.grant;
      grantTimeoutMs = result.timeoutMs;
    } else {
      // waiting_human: a short abortable inline wait (~5 s) over
      // operations.wait slices, respecting the tool AbortSignal. A decision
      // inside the window continues seamlessly through operations.claim.
      const waited = await waitInlineForOperation(this.api, result.operationId, {
        totalMs: this.inlineWaitMs,
        signal,
      });
      if (waited.outcome === "still_waiting") {
        return {
          status: "waiting_human",
          operationId: result.operationId,
          expiresAt: result.expiresAt,
          summary: result.summary,
        };
      }
      if (waited.outcome === "consumed") return operationConsumedResult(waited.snapshot);
      if (waited.outcome === "terminal") return operationTerminalResult(waited.snapshot);
      const claimed = await claimOperationOnce(this.api, result.operationId, signal);
      if (claimed.outcome === "error") return claimed.result;
      const claim = readSudoExecClaim(claimed.claim);
      operationRequestId = claim.requestId;
      grant = claim.grant;
      grantTimeoutMs = claim.timeoutMs;
    }

    // Step 3 — the final fail-closed gate: the approval is only as good as
    // the revoke epoch it was granted in. A revoke (or an MCP cancel) that
    // landed during the round-trip refuses the exec; the grant never reaches
    // the executor. The grant WAS minted by the Hub, so both refusals first
    // report the terminal outcome (0.10.7 T18) — otherwise the Hub row would
    // keep a live-looking grant until exp.
    if (this.revokeEpoch !== epochBefore) {
      this.reportNeverExecuted(operationRequestId, grant);
      throw new Error("muzzle: sudo_denied: access revoked before the command started");
    }
    if (signal?.aborted) {
      this.reportNeverExecuted(operationRequestId, grant);
      throw new Error("muzzle: sudo_denied: cancelled before execution");
    }

    // Steps 4-5 — the privileged run and the fire-and-forget audit report.
    // `sudo.report` requestId carries the Hub-generated operationId.
    return await this.execGrantedAndReport(operationRequestId, grant, grantTimeoutMs, signal);
  }

  /**
   * Steps 4-5 — the privileged run under a granted envelope plus the
   * fire-and-forget audit report. Shared by the inline approval path and the
   * registered `sudo.exec` continuation (the wait_for_operation ready path).
   * The jti stays in `activeExecs` while the child lives, so a
   * `killInFlight` revoke can cancel it by id; a broken report never breaks
   * the command answer.
   */
  private async execGrantedAndReport(
    requestId: string,
    grant: SudoGrantEnvelope,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<unknown> {
    const jti = grantJti(grant);
    this.activeExecs.add(jti);
    let result: ExecdExecResult;
    try {
      result = await this.execd.exec(grant, timeoutMs, signal);
    } catch (error) {
      // The grant was approved but never produced a result (execd refused,
      // the binary changed, the run was abandoned). Report the terminal
      // outcome so the Hub row does not keep a live-looking grant until exp;
      // duration/bytes are unknown, exit/signal are honestly null. The report
      // is tracked, not lost: the shutdown drains it before the session goes.
      this.trackReport({
        requestId,
        jti,
        exitCode: null,
        signal: null,
        durationMs: 0,
        stdoutBytes: 0,
        stderrBytes: 0,
        truncated: false,
        outputSha256: null,
      });
      throw error;
    } finally {
      this.activeExecs.delete(jti);
    }

    // Fire-and-forget audit: the server records the real outcome against the
    // row the request created. Tracked for the shutdown drain (F29), so a
    // stdin EOF right after the answer cannot drop the row while its op is
    // still waiting for the Hub.
    this.trackReport({
      requestId,
      jti,
      exitCode: result.exitCode,
      signal: result.signal,
      durationMs: result.durationMs,
      stdoutBytes: result.stdoutBytes,
      stderrBytes: result.stderrBytes,
      truncated: result.stdoutTruncated || result.stderrTruncated,
      outputSha256: result.outputSha256,
    });

    // The agent-facing answer carries the SHARED 1 MiB budget (T15): stdout
    // and stderr compete for one pool, exactly like the executor's own budget.
    const capped = capSharedOutput(result);
    return {
      exitCode: result.exitCode,
      signal: result.signal,
      durationMs: result.durationMs,
      stdout: capped.stdout,
      stderr: capped.stderr,
      stdoutTruncated: result.stdoutTruncated || capped.stdoutTruncated,
      stderrTruncated: result.stderrTruncated || capped.stderrTruncated,
    };
  }

  /**
   * Every revoke invalidates the epoch (a future exec fails closed); only a
   * `killInFlight` revoke kills the children that already started. Never
   * throws: a cancel side-channel failure costs the child its cancel, not the
   * tool call.
   */
  private handleRevoke(event: SudoRevokeEventPayload): void {
    this.revokeEpoch += 1;
    if (!event.killInFlight) return;
    // Snapshot the set: a cancel rejection is swallowed per-jti anyway, but
    // walking a copy keeps a re-entrant mutation inert.
    for (const jti of Array.from(this.activeExecs)) {
      void this.execd.cancel(jti, event.reason).catch(() => {});
    }
  }
}
