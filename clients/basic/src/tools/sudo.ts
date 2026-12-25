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
 * 2. **sudo.request (Hub)** — the one-shot grant rides the `OpResult`; the
 *   client-generated `requestId` doubles as the idempotency key, so a lost
 *   session recovers through `sudo.status` with the **same** grant (no re-mint
 *   of the `jti`).
 * 3. **Final gate** — the revoke epoch is captured before the Hub round-trip
 *   and re-checked right before the exec: a `sudo.revoke` processed while the
 *   request was in flight still refuses the run (H1, Race B).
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
  type SudoRevokeEventPayload,
} from "@muzzle/protocol/sudo";
import {
  type CompileOptions,
  IsArrayOf,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Validator,
} from "@muzzle/validator";
import { type Api, ApiTransportError } from "../api";
import type { ExecdClient } from "../execd/client";
import { Tool } from ".";

/** How long the recovery path waits for the session to come back. */
const RECOVERY_WAIT_MS = 10_000;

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
  maxArgs: MAX_ARGS,
  maxArgLength: MAX_ARG_LENGTH,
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
 * texts the tests assert.
 */
class SudoExecInputDto extends Validator implements SudoExecInput {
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
    maxSize: MAX_ARGS,
    maxSizeMessage: "$property must be at most $constraint1 entries",
    itemMessage: "$property must be a string",
    itemMaxLength: MAX_ARG_LENGTH,
    itemMaxLengthMessage: "$property must be at most $constraint1 characters",
    itemNoNul: true,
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

function badRequest(message: string): Error {
  return new Error(`muzzle: bad_request: ${message}`);
}

/**
 * Only the two transport classes of failures are recoverable: a lost session
 * and an op deadline. `sudo_disabled` / `grant_expired` and every
 * verdict-shaped error are terminal — a recovery read cannot change them.
 */
function isRecoverable(error: unknown): boolean {
  // Terminal transport verdicts carry recoverable=false — the channel state
  // machine sets that from the one shared close-code policy (channel/close.ts:
  // 4401/4402/4403, a pin mismatch, or the third consecutive 4409): waiting
  // for a session that will never return only delays the real cause.
  return error instanceof ApiTransportError && error.recoverable !== false;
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
    "The Hub decides: the request is audited and may be denied. " +
    "No shell — args go to the process directly, so pipes/;/$VAR do not expand. " +
    "Explain why in `reason` (it is audited). " +
    "Output is capped at 1 MiB per stream.";
  inputSchema = {
    type: "object",
    properties: {
      command: {
        type: "string",
        description: "Executable or command name to run (no shell, no path traversal)",
      },
      args: {
        type: "array",
        items: { type: "string" },
        description: "Arguments passed to the command directly (no shell)",
      },
      cwd: {
        type: "string",
        description: "Optional working directory",
      },
      reason: {
        type: "string",
        description: "Why this command must run; recorded in the audit log",
      },
      timeoutMs: {
        type: "integer",
        minimum: SUDO_REQUEST_LIMITS.minTimeoutMs,
        maximum: SUDO_REQUEST_LIMITS.maxTimeoutMs,
        // F16 wording: input validation REJECTS values outside the wire
        // bounds (the DTO's @Min/@Max); inside them the grant is clamped to
        // the host's budget in execute().
        description: `Execution budget in ms; values outside ${SUDO_REQUEST_LIMITS.minTimeoutMs}..${SUDO_REQUEST_LIMITS.maxTimeoutMs} are rejected, the grant is clamped to the host's budget`,
      },
    },
    required: ["command", "reason"],
    additionalProperties: false,
  };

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
  ) {
    super(api);
    this.api.onSudoRevoke((event) => this.handleRevoke(event));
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

    // The client-generated requestId doubles as the idempotency key: without
    // it the server would mint a different primary key and `sudoStatus` would
    // answer `not_found` after a lost session.
    const requestId = `sr_${crypto.randomUUID()}`;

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
      requestId,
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

    // Step 2 — the Hub decision, with recovery through `sudo.status` when the
    // session drops (or the op deadline fires) after the OP left: the same
    // grant comes back, no new jti is minted.
    let granted: { grant: SudoGrantEnvelope; timeoutMs: number };
    try {
      const result = await this.api.sudoRequest(params, requestId);
      if (result.status === "approved") {
        granted = { grant: result.grant, timeoutMs: result.timeoutMs };
      } else {
        // The TODO `approve` policy: auto-approve is the only open policy, so
        // a pending row is unreachable today and refuses rather than waits silently.
        throw new Error(
          `muzzle: sudo_pending: request ${requestId} is awaiting approval (not available yet)`,
        );
      }
    } catch (error) {
      if (!isRecoverable(error)) throw error;
      const ready = await this.api.waitForReady(RECOVERY_WAIT_MS, signal);
      if (!ready) {
        throw new Error(`muzzle: sudo_recovery_failed: session did not come back for ${requestId}`);
      }
      const status = await this.api.sudoStatus(requestId);
      if (status.status !== "approved" || status.grant === null || status.timeoutMs === null) {
        throw new Error(`muzzle: sudo_recovery_failed: request ${requestId} is ${status.status}`);
      }
      granted = { grant: status.grant, timeoutMs: status.timeoutMs };
    }

    // Step 3 — the final fail-closed gate: the approval is only as good as
    // the revoke epoch it was granted in. A revoke (or an MCP cancel) that
    // landed during the round-trip refuses the exec; the grant never reaches
    // the executor.
    if (this.revokeEpoch !== epochBefore) {
      throw new Error("muzzle: sudo_denied: access revoked before the command started");
    }
    if (signal?.aborted) {
      throw new Error("muzzle: sudo_denied: cancelled before execution");
    }

    const jti = grantJti(granted.grant);

    // Step 4 — the privileged run. The jti stays in `activeExecs` while the
    // child lives, so a `killInFlight` revoke can cancel it by id.
    this.activeExecs.add(jti);
    let result: ExecdExecResult;
    try {
      result = await this.execd.exec(granted.grant, granted.timeoutMs, signal);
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

    // Step 5 — fire-and-forget audit: the server records the real outcome
    // against the row the request created. A broken report never changes
    // what the agent sees, and the command's output never rides the log.
    // Tracked for the shutdown drain (F29), so a stdin EOF right after the
    // answer cannot drop the row while its op is still waiting for the Hub.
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

    return {
      exitCode: result.exitCode,
      signal: result.signal,
      durationMs: result.durationMs,
      stdout: result.stdout,
      stderr: result.stderr,
      stdoutTruncated: result.stdoutTruncated,
      stderrTruncated: result.stderrTruncated,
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
