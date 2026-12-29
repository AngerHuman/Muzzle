import {
  OPERATION_ID_RE,
  OPERATION_LIMITS,
  type OperationClaimResult,
  type OperationSnapshot,
} from "@muzzle/protocol/operations";
import {
  type CompileOptions,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Validator,
} from "@muzzle/validator";
import { type Api, ApiOpError } from "../api";
import { Tool } from ".";
import { TOOL_SCHEMA_CONTRACTS } from "./schema-contract";

/**
 * The unified-operations MCP tools (0.10.0 PR 1): `wait_for_operation` and
 * `cancel_operation`. An operation is created Hub-side by a capability
 * adapter (PR 2/3: sudo, secrets, browser) and lives on the Hub; these tools
 * let the agent wait for its result or cancel it. Input validation goes
 * through @muzzle/validator DTOs (AGENTS.md) with strict unknown-key
 * rejection; the advertised schemas are owned by TOOL_SCHEMA_CONTRACTS (F16).
 */

export const OPERATION_ID_MESSAGE =
  "muzzle: operationId must match op_<48 lowercase hex chars> (from the tool that created the operation)";
const TIMEOUT_MESSAGE = `muzzle: timeoutMs must be a whole number of milliseconds between ${OPERATION_LIMITS.minWaitMs} and ${OPERATION_LIMITS.maxWaitMs}`;

/** The default overall wait budget of `wait_for_operation` (25 s). */
export const DEFAULT_WAIT_TIMEOUT_MS = 25_000;
/** One bounded long-poll slice per wire call (the Hub caps waits at 25 s). */
const WAIT_SLICE_MS = 25_000;
/** The suggested re-poll delay in a structured still-waiting answer. */
const DEFAULT_RETRY_AFTER_MS = 5_000;

/**
 * The `wait_for_operation` tool input (AGENTS.md: tool input validation goes
 * through @muzzle/validator, not handwritten `"operationId" in input` casts).
 * STRICT options: unknown keys are rejected — a typo must fail loudly.
 * `timeoutMs` absent reads as the caller default (DEFAULT_WAIT_TIMEOUT_MS) —
 * handled in execute(), not via @Default (AGENTS.md: prefer the caller).
 */
export class WaitForOperationInputDto extends Validator {
  @Matches(OPERATION_ID_RE, OPERATION_ID_MESSAGE)
  @IsString(OPERATION_ID_MESSAGE)
  operationId: string;

  @Max(OPERATION_LIMITS.maxWaitMs, TIMEOUT_MESSAGE)
  @Min(OPERATION_LIMITS.minWaitMs, TIMEOUT_MESSAGE)
  @IsInt(TIMEOUT_MESSAGE)
  @IsOptional()
  timeoutMs?: number;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: "arguments must be an object",
  };
}

/** The `cancel_operation` tool input: one operation id, nothing else. */
export class CancelOperationInputDto extends Validator {
  @Matches(OPERATION_ID_RE, OPERATION_ID_MESSAGE)
  @IsString(OPERATION_ID_MESSAGE)
  operationId: string;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: "arguments must be an object",
  };
}

// --- the local continuation seam (PR 2/3 adapters plug in here) -------------------

/** What a continuation sees before the claim. */
export interface OperationContinuationContext {
  operationId: string;
  snapshot: OperationSnapshot;
}

/** What a continuation sees after the claim. */
export interface OperationClaimContext {
  operationId: string;
  claim: OperationClaimResult;
}

/**
 * The client-local continuation of one operation kind — the seam PR 2/3
 * adapters register (e.g. `secret.inject`'s PendingContinuationMap check and
 * local spawn). PR 1 registers none: a ready operation whose kind has no
 * registered continuation fails closed WITHOUT claiming (the one-shot
 * operation is not burned) and never invents a result.
 *
 * - `beforeClaim` runs BEFORE `operations.claim`; throwing fails the tool
 *   call closed pre-claim (e.g. `continuation_lost` when the local
 *   continuation state is gone after a client restart).
 * - `afterClaim` runs AFTER the successful claim; its result rides in the
 *   tool answer next to the claim.
 */
export interface OperationContinuation {
  readonly kind: string;
  beforeClaim?(ctx: OperationContinuationContext): Promise<void>;
  afterClaim?(ctx: OperationClaimContext): Promise<unknown> | unknown;
}

/** A continuation refusal with a stable machine code (e.g. continuation_lost). */
export class OperationContinuationError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "OperationContinuationError";
  }
}

/** The per-kind continuation registry (test seam: register a fake). */
export class OperationContinuationRegistry {
  private readonly byKind = new Map<string, OperationContinuation>();

  register(continuation: OperationContinuation): void {
    this.byKind.set(continuation.kind, continuation);
  }

  resolve(kind: string): OperationContinuation | undefined {
    return this.byKind.get(kind);
  }
}

// --- structured tool results -------------------------------------------------------

/** A still-waiting answer: NOT an error — the agent re-polls with the hint. */
export interface WaitingOperationResult {
  status: "pending" | "waiting_human";
  operationId: string;
  retryAfterMs: number;
  expiresAt?: string | null;
  hint: string;
}

/** A structured terminal/fail-closed answer (never throws for domain states). */
export interface OperationErrorResult {
  status: "error";
  code: string;
  operationId: string;
  message: string;
  kind?: string;
  operationStatus?: string;
  decisionNote?: string;
  errorCode?: string;
  details?: unknown;
}

/** The claimed answer: the claim result plus the continuation's outcome. */
export interface ClaimedOperationResult {
  status: "consumed";
  operationId: string;
  kind: string;
  claim: OperationClaimResult;
  continuation?: unknown;
}

const WAIT_HINT = "Call wait_for_operation again with the same operationId to keep waiting.";

/** The suggested re-poll delay, bounded by the operation's own expiry. */
function retryAfterMs(snapshot: OperationSnapshot, now: number): number {
  if (snapshot.expiresAt === null) return DEFAULT_RETRY_AFTER_MS;
  const remaining = Date.parse(snapshot.expiresAt) - now;
  if (!Number.isFinite(remaining)) return DEFAULT_RETRY_AFTER_MS;
  return Math.min(DEFAULT_RETRY_AFTER_MS, Math.max(1_000, remaining));
}

/** The structured still-waiting answer of a timed-out wait. */
function waitingResult(snapshot: OperationSnapshot): WaitingOperationResult {
  return {
    status: snapshot.status === "pending" ? "pending" : "waiting_human",
    operationId: snapshot.operationId,
    retryAfterMs: retryAfterMs(snapshot, Date.now()),
    expiresAt: snapshot.expiresAt,
    hint: WAIT_HINT,
  };
}

/** The structured terminal answer (denied/expired/cancelled/revoked/failed). */
function terminalResult(snapshot: OperationSnapshot): OperationErrorResult {
  return {
    status: "error",
    code: "operation_terminal",
    operationId: snapshot.operationId,
    kind: snapshot.kind,
    operationStatus: snapshot.status,
    message: `Operation ${snapshot.operationId} is terminal (${snapshot.status}).`,
    ...(snapshot.decisionNote !== undefined ? { decisionNote: snapshot.decisionNote } : {}),
    ...(snapshot.errorCode !== undefined ? { errorCode: snapshot.errorCode } : {}),
  };
}

/** The structured already-consumed answer — NO artifact is ever re-revealed. */
function consumedResult(snapshot: OperationSnapshot): OperationErrorResult {
  return {
    status: "error",
    code: "operation_already_consumed",
    operationId: snapshot.operationId,
    kind: snapshot.kind,
    operationStatus: "consumed",
    message: "Operation was already consumed; the artifact is one-shot and is never re-revealed.",
  };
}

/** Maps a claim/cancel wire error to a structured answer, or rethrows transport failures. */
function mapOpError(error: unknown, operationId: string): OperationErrorResult {
  if (error instanceof ApiOpError) {
    const details = error.details;
    const record =
      typeof details === "object" && details !== null ? (details as Record<string, unknown>) : {};
    return {
      status: "error",
      code: error.code,
      operationId,
      message: error.message,
      ...(typeof record.kind === "string" ? { kind: record.kind } : {}),
      ...(typeof record.status === "string" ? { operationStatus: record.status } : {}),
      ...(typeof record.decisionNote === "string" ? { decisionNote: record.decisionNote } : {}),
      ...(typeof record.errorCode === "string" ? { errorCode: record.errorCode } : {}),
      details,
    };
  }
  throw error;
}

// --- the tools ------------------------------------------------------------------------------

/**
 * `wait_for_operation(operationId, timeoutMs?)`: bounded long-poll over
 * `operations.wait` slices until the overall `timeoutMs` budget (default
 * 25 s, 1..60 s) elapses or the operation leaves the active states.
 *
 * - still active at the budget → a structured `waiting_human`/`pending`
 *   answer with retryAfterMs/expiresAt/hint — NOT an error;
 * - `ready` → the registered local continuation runs `beforeClaim`, then
 *   `operations.claim` (one-shot, never auto-retried), then `afterClaim`;
 *   no continuation registered for the kind → fail closed WITHOUT claiming;
 * - `consumed` → structured `operation_already_consumed`, no artifact;
 * - terminal → structured error with the code + decisionNote.
 *
 * The AbortSignal (MCP cancellation) stops the loop between slices.
 */
export class WaitForOperationTool extends Tool {
  name = "wait_for_operation";
  override readonly annotations = {
    title: "Wait for operation",
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: true,
  } as const;
  description =
    "Wait for an async operation (returned by tools that create Hub-side operations) to " +
    "complete. Polls in bounded slices up to timeoutMs (default 25000, max 60000). Returns a " +
    "structured waiting state with a hint when the budget elapses — call again with the same " +
    "operationId. When the operation is ready, claims it once (one-shot, never retried) and runs " +
    "the registered local continuation; terminal states return a structured error with the " +
    "decision note.";
  inputSchema = TOOL_SCHEMA_CONTRACTS.wait_for_operation.inputSchema;

  constructor(
    api: Api,
    private readonly continuations: OperationContinuationRegistry = new OperationContinuationRegistry(),
  ) {
    super(api);
  }

  async execute(input: unknown, signal?: AbortSignal): Promise<unknown> {
    const validated = WaitForOperationInputDto.validate(input);
    if (!validated.ok) throw new Error(validated.issues[0]?.message ?? "Invalid input.");
    const { operationId } = validated.value;
    const timeoutMs = validated.value.timeoutMs ?? DEFAULT_WAIT_TIMEOUT_MS;
    const deadline = Date.now() + timeoutMs;

    let lastSnapshot: OperationSnapshot | undefined;
    for (;;) {
      if (signal?.aborted === true) {
        throw new Error("muzzle: wait_for_operation aborted");
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;

      // One bounded long-poll slice; the Hub caps each wait at 25 s and
      // answers the current structured snapshot on timeout — never an error.
      // The slice races the AbortSignal so an MCP cancellation interrupts an
      // active long-poll promptly instead of waiting out the slice.
      let snapshot: OperationSnapshot;
      try {
        snapshot = await this.waitSlice(operationId, Math.min(remaining, WAIT_SLICE_MS), signal);
      } catch (error) {
        // Domain errors (not_found, terminal races) answer structured;
        // transport failures still propagate.
        return mapOpError(error, operationId);
      }
      lastSnapshot = snapshot;

      if (snapshot.status === "pending" || snapshot.status === "waiting_human") {
        continue; // still active: loop until the budget elapses
      }
      if (snapshot.status === "ready") {
        return await this.claimReady(snapshot);
      }
      if (snapshot.status === "consumed") {
        return consumedResult(snapshot);
      }
      return terminalResult(snapshot);
    }

    // The budget elapsed while the operation was still active. Answer the
    // structured waiting state from the last slice (or one fresh read when
    // the very first slice already exhausted the budget).
    let snapshot: OperationSnapshot;
    if (lastSnapshot !== undefined) {
      snapshot = lastSnapshot;
    } else {
      try {
        snapshot = await this.api.operationGet(operationId);
      } catch (error) {
        return mapOpError(error, operationId);
      }
    }
    if (snapshot.status === "pending" || snapshot.status === "waiting_human") {
      return waitingResult(snapshot);
    }
    if (snapshot.status === "ready") return await this.claimReady(snapshot);
    if (snapshot.status === "consumed") return consumedResult(snapshot);
    return terminalResult(snapshot);
  }

  /**
   * One bounded wait slice, raced against the AbortSignal: an abort resolves
   * the race immediately (the in-flight wire op is abandoned, exactly like a
   * transport-level cancellation) and the loop's next iteration throws the
   * abort error. The listener is always removed in `finally`.
   */
  private async waitSlice(
    operationId: string,
    waitMs: number,
    signal?: AbortSignal,
  ): Promise<OperationSnapshot> {
    if (signal === undefined) {
      return this.api.operationWait(operationId, waitMs);
    }
    if (signal.aborted) {
      throw new Error("muzzle: wait_for_operation aborted");
    }
    let onAbort: (() => void) | undefined;
    const aborted = new Promise<never>((_, reject) => {
      onAbort = () => reject(new Error("muzzle: wait_for_operation aborted"));
      signal.addEventListener("abort", onAbort, { once: true });
    });
    try {
      return await Promise.race([this.api.operationWait(operationId, waitMs), aborted]);
    } finally {
      if (onAbort !== undefined) {
        signal.removeEventListener("abort", onAbort);
      }
    }
  }

  /**
   * The ready branch: continuation gate (fail closed pre-claim), the one-shot
   * claim (never auto-retried), then the continuation's afterClaim.
   */
  private async claimReady(snapshot: OperationSnapshot): Promise<unknown> {
    const continuation = this.continuations.resolve(snapshot.kind);
    if (continuation === undefined) {
      // Fail closed WITHOUT claiming: the one-shot operation is not burned,
      // and no result is ever invented for an unregistered kind.
      return {
        status: "error",
        code: "operation_unsupported",
        operationId: snapshot.operationId,
        kind: snapshot.kind,
        operationStatus: snapshot.status,
        message:
          `No local continuation is registered for operation kind "${snapshot.kind}"; ` +
          "the operation was NOT claimed. Register an adapter or cancel the operation.",
      } satisfies OperationErrorResult;
    }

    if (continuation.beforeClaim !== undefined) {
      try {
        await continuation.beforeClaim({ operationId: snapshot.operationId, snapshot });
      } catch (error) {
        // Pre-claim failure (e.g. continuation_lost after a client restart):
        // fail closed WITHOUT calling operations.claim.
        if (error instanceof OperationContinuationError) {
          return {
            status: "error",
            code: error.code,
            operationId: snapshot.operationId,
            kind: snapshot.kind,
            operationStatus: snapshot.status,
            message: error.message,
          } satisfies OperationErrorResult;
        }
        throw error;
      }
    }

    let claim: OperationClaimResult;
    try {
      // One-shot and NOT retried: a transport failure propagates, a domain
      // error maps to its structured answer.
      claim = await this.api.operationClaim(snapshot.operationId);
    } catch (error) {
      return mapOpError(error, snapshot.operationId);
    }

    const continuationResult =
      continuation.afterClaim !== undefined
        ? await continuation.afterClaim({ operationId: snapshot.operationId, claim })
        : undefined;
    return {
      status: "consumed",
      operationId: snapshot.operationId,
      kind: claim.kind,
      claim,
      ...(continuationResult !== undefined ? { continuation: continuationResult } : {}),
    } satisfies ClaimedOperationResult;
  }
}

/**
 * `cancel_operation(operationId)`: cancels this exclave's own active
 * operation. Domain outcomes (unknown/foreign id, already terminal) return a
 * structured answer; transport failures propagate.
 */
export class CancelOperationTool extends Tool {
  name = "cancel_operation";
  override readonly annotations = {
    title: "Cancel operation",
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: false,
  } as const;
  description =
    "Cancel an active async operation owned by this exclave. Returns the cancelled operation's " +
    "structured snapshot, or a structured error when the operation is unknown, foreign, or " +
    "already terminal.";
  inputSchema = TOOL_SCHEMA_CONTRACTS.cancel_operation.inputSchema;

  async execute(input: unknown): Promise<unknown> {
    const validated = CancelOperationInputDto.validate(input);
    if (!validated.ok) throw new Error(validated.issues[0]?.message ?? "Invalid input.");
    const { operationId } = validated.value;
    try {
      return await this.api.operationCancel(operationId);
    } catch (error) {
      return mapOpError(error, operationId);
    }
  }
}
