import { BROWSER_CHALLENGE_KINDS, BROWSER_FILL_STATUSES } from "@muzzle/protocol/browser-dto";
import { isRecord } from "@muzzle/protocol/guards";
import {
  type BrowserTakeoverClaimResult,
  OPERATION_LIMITS,
  type OperationClaimResult,
  type OperationSnapshot,
  type SecretBrowserClaimResult,
  type SecretInjectClaimResult,
  type SecretPlainClaimResult,
  type SudoExecClaimResult,
} from "@muzzle/protocol/operations";
import { OperationIdBaseDto, operationWaitMessage } from "@muzzle/protocol/operations-dto";
import type { SudoGrantEnvelope } from "@muzzle/protocol/sudo";
import {
  type CompileOptions,
  Custom,
  IsArrayOf,
  IsBoolean,
  IsIn,
  IsInt,
  IsNullable,
  IsOptional,
  IsString,
  JsonSchema,
  Max,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Type,
  ValidateNested,
  Validator,
} from "@muzzle/validator";
import { type Api, ApiOpError, type BrowserFillStatus } from "../api";
import { Tool } from ".";

/**
 * The unified-operations MCP tools (0.10.0 PR 1): `wait_for_operation` and
 * `cancel_operation`. An operation is created Hub-side by a capability
 * adapter (PR 2/3: sudo, secrets, browser) and lives on the Hub; these tools
 * let the agent wait for its result or cancel it. Input validation goes
 * through @muzzle/validator DTOs (AGENTS.md) with strict unknown-key
 * rejection; the advertised schemas are DERIVED from these DTOs (CR16-12:
 * Dto.toJsonSchema, with the agent-facing descriptions in `@JsonSchema`
 * metadata).
 *
 * The operation-id and wait-bounds rules are NOT redeclared here: the DTOs
 * subclass the shared `@muzzle/protocol/operations-dto` bases (DRY-14), which
 * own the regex, the bounds and the refusal texts. The MCP-specific parts
 * stay on the subclasses: the `timeoutMs` field name (the wire name is
 * `waitMs`) and the MCP root message. The field refusal texts are therefore
 * the shared canonical ones, not MCP-prefixed copies.
 */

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
 * `timeoutMs` keeps the MCP field name; its bounds and refusal text come
 * from the shared wait-field rule under that name.
 */
@JsonSchema({
  fields: {
    operationId: {
      description:
        "Operation id (op_<48 lowercase hex>) from the tool that created the async operation",
    },
    timeoutMs: {
      description:
        "Overall wait budget in ms (default 25000); the tool polls in bounded slices and returns a structured waiting state — not an error — when the budget elapses",
    },
  },
  note: "Strict DTO: unknown keys and malformed operationId/timeoutMs are rejected before any round-trip. The still-waiting outcome is a structured result with a re-poll hint, not an error; the ready branch claims once (never retried) through the registered local continuation, and fails closed without claiming when no continuation is registered for the kind.",
})
export class WaitForOperationInputDto extends OperationIdBaseDto {
  @Max(OPERATION_LIMITS.maxWaitMs, operationWaitMessage("timeoutMs"))
  @Min(OPERATION_LIMITS.minWaitMs, operationWaitMessage("timeoutMs"))
  @IsInt(operationWaitMessage("timeoutMs"))
  @IsOptional()
  timeoutMs?: number;

  static override readonly validateOptions: CompileOptions = {
    ...STRICT_VALIDATE_OPTIONS,
    rootMessage: "arguments must be an object",
  };
}

/** The `cancel_operation` tool input: one operation id, nothing else. */
@JsonSchema({
  fields: {
    operationId: {
      description: "Operation id (op_<48 lowercase hex>) of this exclave's own active operation",
    },
  },
  note: "Strict DTO: unknown keys and malformed operationId are rejected. Domain outcomes (unknown/foreign id, already terminal) return a structured answer; transport failures propagate.",
})
export class CancelOperationInputDto extends OperationIdBaseDto {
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
  /** The tool call's AbortSignal (MCP cancellation), when one was provided. */
  signal?: AbortSignal;
}

/** What a continuation sees after the claim. */
export interface OperationClaimContext {
  operationId: string;
  claim: OperationClaimResult;
  /** The tool call's AbortSignal (MCP cancellation), when one was provided. */
  signal?: AbortSignal;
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
 * - `afterClaim` runs AFTER the successful claim and MUST produce the
 *   sanitized tool answer. The raw claim NEVER rides an MCP tool result
 *   (0.10.0 PR 2 review B1): it carries secret values / the signed grant
 *   envelope for the capability kinds, so a continuation without
 *   `afterClaim` fails closed WITHOUT claiming — the one-shot operation is
 *   not burned and no raw artifact can leak to the agent.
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
  errorMessage?: string;
  details?: unknown;
}

/**
 * The defined entries of a record (undefined values dropped) — replaces the
 * repeated `...(x !== undefined ? { x } : {})` optional-field spreads so the
 * structured answers cannot drift apart (CR16-04).
 */
function pickDefined(record: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(record).filter(([, value]) => value !== undefined));
}

/**
 * One structured OperationErrorResult literal (CR16-04): the repeated
 * status/code/operationId/message shape plus the defined optional fields.
 * Every caller keeps its exact fields — undefined optionals are dropped,
 * exactly like the conditional spreads this replaces. (mapOpError keeps its
 * own literal: its `details` key rides always, even when undefined.)
 */
function operationError(fields: {
  code: string;
  operationId: string;
  message: string;
  kind?: string;
  operationStatus?: string;
  decisionNote?: string;
  errorCode?: string;
  errorMessage?: string;
}): OperationErrorResult {
  return {
    status: "error",
    code: fields.code,
    operationId: fields.operationId,
    message: fields.message,
    ...pickDefined({
      kind: fields.kind,
      operationStatus: fields.operationStatus,
      decisionNote: fields.decisionNote,
      errorCode: fields.errorCode,
      errorMessage: fields.errorMessage,
    }),
  };
}

/**
 * The claimed answer: the continuation's SANITIZED outcome only. The raw
 * claim (secret values, the signed grant envelope) never rides an MCP tool
 * result (0.10.0 PR 2 review B1) — the continuation consumes it internally.
 */
export interface ClaimedOperationResult {
  status: "consumed";
  operationId: string;
  kind: string;
  continuation: unknown;
}

const WAIT_HINT = "Call wait_for_operation again with the same operationId to keep waiting.";

/** Races one wire call against the AbortSignal; the listener is always removed. */
async function raceSignal<T>(
  call: Promise<T>,
  signal: AbortSignal | undefined,
  abortMessage: string,
): Promise<T> {
  if (signal === undefined) return call;
  if (signal.aborted) throw new Error(abortMessage);
  let onAbort: (() => void) | undefined;
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => reject(new Error(abortMessage));
    signal.addEventListener("abort", onAbort, { once: true });
  });
  try {
    return await Promise.race([call, aborted]);
  } finally {
    if (onAbort !== undefined) {
      signal.removeEventListener("abort", onAbort);
    }
  }
}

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

/**
 * The agent-facing message of a terminal snapshot. A missed claim names the
 * window that elapsed and the remediation — the claim is one-shot and the
 * artifact was never minted, so a bare "terminal" would strand the agent.
 * Approved-then-unclaimed rows lost the 60 s claim window; never-approved
 * rows lost the wait window (distinguished by `decidedAt`).
 */
function terminalMessage(snapshot: OperationSnapshot): string {
  if (snapshot.status === "expired") {
    // HITP Phase 1 PR 3: a browser.takeover row that was already DECIDED
    // (the operator released control, transitioning the row to ready) and
    // then expired lost the 60 s claim window. The session is NOT wedged —
    // the takeover already ended — so the message directs the agent to
    // observe the page directly instead of retrying the original request.
    if (snapshot.kind === "browser.takeover" && snapshot.decidedAt !== undefined) {
      return `Operation ${snapshot.operationId} expired before it was claimed — the operator already released control, but the 60 s claim window elapsed. Call browser_snapshot to observe the current page state.`;
    }
    return snapshot.decidedAt !== undefined
      ? `Operation ${snapshot.operationId} expired before it was claimed — the 60 s claim window after approval elapsed; no grant or value was minted. Retry the original request to create a fresh operation.`
      : `Operation ${snapshot.operationId} expired while waiting for a human decision; no grant or value was minted. Retry the original request to create a fresh operation.`;
  }
  return `Operation ${snapshot.operationId} is terminal (${snapshot.status}).`;
}

/** The structured terminal answer (denied/expired/cancelled/revoked/failed). */
export function operationTerminalResult(snapshot: OperationSnapshot): OperationErrorResult {
  // A consumed snapshot never answers through the generic terminal path:
  // `operationConsumedResult` owns the consumed vocabulary — the clean
  // one-shot guard or a surfaced materialization failure (0.10.7 T4).
  if (snapshot.status === "consumed") return operationConsumedResult(snapshot);
  return operationError({
    code: "operation_terminal",
    operationId: snapshot.operationId,
    kind: snapshot.kind,
    operationStatus: snapshot.status,
    message: terminalMessage(snapshot),
    decisionNote: snapshot.decisionNote,
    errorCode: snapshot.errorCode,
    errorMessage: snapshot.errorMessage,
  });
}

/**
 * The structured already-consumed answer — NO artifact is ever re-revealed.
 * A consumed snapshot that carries an `errorCode` is a post-consume
 * materialization failure (0.10.7 T4): the consume happened but the run
 * never did, so the answer reports the failure truthfully (an error code,
 * the surfaced errorCode/errorMessage and the remediation) instead of a
 * clean "already consumed" that would read as success.
 */
export function operationConsumedResult(snapshot: OperationSnapshot): OperationErrorResult {
  if (snapshot.errorCode !== undefined) {
    return operationError({
      code: "operation_failed",
      operationId: snapshot.operationId,
      kind: snapshot.kind,
      operationStatus: "consumed",
      message:
        `Operation ${snapshot.operationId} was consumed, but its materialization failed ` +
        `(${snapshot.errorCode})${snapshot.errorMessage !== undefined ? `: ${snapshot.errorMessage}` : ""}. ` +
        "No grant or value was minted; retry the original request to create a fresh operation.",
      errorCode: snapshot.errorCode,
      errorMessage: snapshot.errorMessage,
    });
  }
  return operationError({
    code: "operation_already_consumed",
    operationId: snapshot.operationId,
    kind: snapshot.kind,
    operationStatus: "consumed",
    message: "Operation was already consumed; the artifact is one-shot and is never re-revealed.",
  });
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
      ...pickDefined({
        kind: typeof record.kind === "string" ? record.kind : undefined,
        operationStatus: typeof record.status === "string" ? record.status : undefined,
        decisionNote: typeof record.decisionNote === "string" ? record.decisionNote : undefined,
        errorCode: typeof record.errorCode === "string" ? record.errorCode : undefined,
        errorMessage: typeof record.errorMessage === "string" ? record.errorMessage : undefined,
      }),
      // details rides ALWAYS (even undefined) — the raw wire details are the
      // diagnostic payload and are never dropped silently.
      details,
    };
  }
  throw error;
}

// --- the short inline approval wait (0.10.0 PR 2 tools) ---------------------------

/** The default total budget of the inline approval wait (about 5 s). */
export const INLINE_APPROVAL_WAIT_MS = 5_000;

/**
 * The inline-wait budget override shared by the approval-gated tools.
 * Production tools use the default; tests pass a short budget (test seam).
 */
export interface InlineWaitOptions {
  inlineWaitMs?: number;
}
/** One bounded long-poll slice of the inline wait (aligned to the wire minimum). */
const INLINE_WAIT_SLICE_MS = 1_000;

/** The classified outcome of a short inline approval wait. */
export type InlineWaitOutcome =
  | { outcome: "ready"; snapshot: OperationSnapshot }
  | { outcome: "still_waiting"; snapshot: OperationSnapshot }
  | { outcome: "consumed"; snapshot: OperationSnapshot }
  | { outcome: "terminal"; snapshot: OperationSnapshot };

/** Classifies one snapshot into the inline-wait outcome vocabulary. */
function classifySnapshot(snapshot: OperationSnapshot): InlineWaitOutcome {
  if (snapshot.status === "ready") return { outcome: "ready", snapshot };
  if (snapshot.status === "consumed") {
    // 0.10.7 T4: a consumed snapshot that carries an errorCode is a
    // post-consume materialization failure, NOT a clean consumption — it
    // classifies as "terminal" so no caller mistakes it for the one-shot
    // "already consumed" case. The terminal answer routes through
    // operationTerminalResult, which delegates consumed snapshots back to
    // operationConsumedResult, so the failure (errorCode/errorMessage) is
    // surfaced truthfully on every path.
    return snapshot.errorCode !== undefined
      ? { outcome: "terminal", snapshot }
      : { outcome: "consumed", snapshot };
  }
  if (snapshot.status === "pending" || snapshot.status === "waiting_human") {
    return { outcome: "still_waiting", snapshot };
  }
  return { outcome: "terminal", snapshot };
}

/** The result of one bounded poll: the snapshot to answer from. */
export interface PollOperationResult {
  /** The first non-active snapshot, or the last active one at the budget. */
  snapshot: OperationSnapshot;
  /** True when the budget elapsed while the operation was still active. */
  exhausted: boolean;
}

export interface PollOperationOptions {
  /** The overall wait budget ms. */
  budgetMs: number;
  /** The per-slice cap ms (one wire call never exceeds this). */
  sliceMs: number;
  signal?: AbortSignal;
  /** The abort error message — distinct per caller, frozen by tests. */
  abortMessage: string;
  /**
   * Clamp every slice UP to the wire minimum before capping (the inline
   * wait: a last partial slice rounds up to OPERATION_LIMITS.minWaitMs) or
   * send the remaining budget as-is (the tool wait).
   */
  clampToWireMinimum?: boolean;
}

/**
 * The shared bounded long-poll primitive (CR16-04): `operations.wait` slices
 * over an overall budget, each slice raced against the AbortSignal, answering
 * the first non-active snapshot — or, when the budget elapsed while the
 * operation was still active, the last slice's snapshot (or one fresh
 * `operationGet` when no slice ever ran). The primitive never claims, never
 * maps domain errors and never invents a result: callers classify and answer
 * the snapshot themselves (the inline wait classifies; the tool maps
 * ApiOpError structured and claims ready operations).
 */
async function pollOperation(
  api: Pick<Api, "operationWait" | "operationGet">,
  operationId: string,
  options: PollOperationOptions,
): Promise<PollOperationResult> {
  const { signal, abortMessage } = options;
  const deadline = Date.now() + options.budgetMs;
  let lastSnapshot: OperationSnapshot | undefined;
  for (;;) {
    if (signal?.aborted === true) {
      throw new Error(abortMessage);
    }
    const remaining = deadline - Date.now();
    if (remaining <= 0) break;
    const sliceMs =
      options.clampToWireMinimum === true
        ? // Never send a waitMs below the wire minimum: the last partial
          // slice rounds up to it (the total budget overshoots by under one
          // slice).
          Math.min(Math.max(remaining, OPERATION_LIMITS.minWaitMs), options.sliceMs)
        : Math.min(remaining, options.sliceMs);
    const snapshot = await raceSignal(
      // T21: the signal rides into the wire op too, so an abort also sends
      // OP_CANCEL to a capable Hub instead of only abandoning the local wait.
      api.operationWait(operationId, sliceMs, signal),
      signal,
      abortMessage,
    );
    lastSnapshot = snapshot;
    if (snapshot.status !== "pending" && snapshot.status !== "waiting_human") {
      return { snapshot, exhausted: false };
    }
  }
  // The budget elapsed while the operation was still active: answer the last
  // slice (or one fresh read when no slice ever ran).
  const snapshot = lastSnapshot ?? (await api.operationGet(operationId, signal));
  return { snapshot, exhausted: true };
}

/**
 * The short abortable inline wait of the approval-gated tools (0.10.0 PR 2):
 * bounded `operations.wait` slices over a total budget (default ~5 s), each
 * slice raced against the AbortSignal so an MCP cancellation interrupts an
 * active long-poll promptly. Answers the classified last snapshot — it never
 * claims (the caller decides) and never invents a result. Domain and
 * transport errors propagate verbatim.
 */
export async function waitInlineForOperation(
  api: Pick<Api, "operationWait" | "operationGet">,
  operationId: string,
  options: { totalMs?: number; signal?: AbortSignal } = {},
): Promise<InlineWaitOutcome> {
  const { snapshot } = await pollOperation(api, operationId, {
    budgetMs: options.totalMs ?? INLINE_APPROVAL_WAIT_MS,
    sliceMs: INLINE_WAIT_SLICE_MS,
    signal: options.signal,
    abortMessage: "muzzle: operation wait aborted",
    clampToWireMinimum: true,
  });
  return classifySnapshot(snapshot);
}

/** The outcome of a single one-shot claim attempt. */
export type ClaimOutcome =
  | { outcome: "claimed"; claim: OperationClaimResult }
  | { outcome: "error"; result: OperationErrorResult };

/**
 * One `operations.claim` attempt for the approval-gated tools (0.10.0 PR 2).
 * The claim is one-shot and NEVER retried: a domain error maps to its
 * structured answer, a transport failure propagates (fail closed — the
 * consume may already have applied server-side).
 */
export async function claimOperationOnce(
  api: Pick<Api, "operationClaim">,
  operationId: string,
  signal?: AbortSignal,
): Promise<ClaimOutcome> {
  try {
    return { outcome: "claimed", claim: await api.operationClaim(operationId, signal) };
  } catch (error) {
    if (error instanceof ApiOpError) {
      return { outcome: "error", result: mapOpError(error, operationId) };
    }
    throw error;
  }
}

// --- claim-result readers (fail-closed on a malformed shape) ------------------------
//
// The wire guard (isOperationClaimResult) proves only operationId/kind — the
// claim union's open member leaves every payload field `unknown`, so each
// known kind gets a strict reader here instead of a cast.
//
// The payload checks are @muzzle/validator DTOs (AGENTS.md) with the DEFAULT
// tolerant options — the claim union is open, so extra fields from a newer Hub
// are stripped, never rejected. Every failure throws the exact malformedClaim
// error, so issue precedence inside a reader is not observable.

function malformedClaim(): Error {
  return new Error("muzzle: operations.claim returned a malformed result");
}

/** The grant envelope shape (payloadB64/sigB64) — validated for shape only. */
class SudoGrantEnvelopeDto extends Validator {
  @IsString()
  payloadB64: string;

  @IsString()
  sigB64: string;
}

/** The `sudo.exec` claim payload (the freshly minted one-shot grant). */
class SudoExecClaimDto extends Validator {
  @IsString()
  requestId: string;

  // The exact wire rule: a number strictly greater than 0.
  @Custom((value) => typeof value === "number" && value > 0)
  timeoutMs: number;

  @IsString()
  grantExpiresAt: string;
}

/**
 * Reads the `sudo.exec` claim payload (the freshly minted one-shot grant).
 * The grant envelope is validated for SHAPE only and returned by REFERENCE
 * (no copy): the claimed grant must reach execd by identity (sudo.test.ts
 * pins the exec grant with toBe), so the DTO's parsed copy is deliberately
 * discarded.
 */
export function readSudoExecClaim(claim: OperationClaimResult): SudoExecClaimResult {
  if (claim.kind !== "sudo.exec") throw malformedClaim();
  const record = claim as unknown as Record<string, unknown>;
  const parsed = SudoExecClaimDto.validateOrThrow(record, () => malformedClaim());
  SudoGrantEnvelopeDto.validateOrThrow(record.grant, () => malformedClaim());
  return {
    operationId: claim.operationId,
    kind: "sudo.exec",
    requestId: parsed.requestId,
    grant: record.grant as unknown as SudoGrantEnvelope,
    timeoutMs: parsed.timeoutMs,
    grantExpiresAt: parsed.grantExpiresAt,
  };
}

/** The `secret.plain` claim payload (the revealed value). */
class SecretPlainClaimDto extends Validator {
  @IsString()
  value: string;
}

/** Reads the `secret.plain` claim payload (the revealed value). */
export function readSecretPlainClaim(claim: OperationClaimResult): SecretPlainClaimResult {
  if (claim.kind !== "secret.plain") throw malformedClaim();
  const parsed = SecretPlainClaimDto.validateOrThrow(claim, () => malformedClaim());
  return { operationId: claim.operationId, kind: "secret.plain", value: parsed.value };
}

/** The `secret.inject` claim payload (the revealed field values). */
class SecretInjectClaimDto extends Validator {
  // The field set is data (dynamic secret field names), so the
  // record-of-strings rule is a @Custom predicate, not a fixed-field shape.
  @Custom((value) => isRecord(value) && Object.values(value).every((v) => typeof v === "string"))
  values: Record<string, string>;

  @IsArrayOf("string")
  sensitiveFields: string[];
}

/** Reads the `secret.inject` claim payload (the revealed field values). */
export function readSecretInjectClaim(claim: OperationClaimResult): SecretInjectClaimResult {
  if (claim.kind !== "secret.inject") throw malformedClaim();
  const parsed = SecretInjectClaimDto.validateOrThrow(claim, () => malformedClaim());
  // Copies ride the result — the raw claim record never does.
  return {
    operationId: claim.operationId,
    kind: "secret.inject",
    values: { ...parsed.values },
    sensitiveFields: [...parsed.sensitiveFields],
  };
}

/** The challenge shape nested in a `secret.browser` claim. */
class ClaimChallengeDto extends Validator {
  @IsBoolean()
  detected: boolean;

  @IsIn(BROWSER_CHALLENGE_KINDS)
  @IsNullable()
  kind: string | null;
}

/** The `secret.browser` claim payload (value-free fill outcome). */
class SecretBrowserClaimDto extends Validator {
  @IsArrayOf("string")
  filled: string[];

  @IsIn(BROWSER_FILL_STATUSES)
  @IsString()
  status: BrowserFillStatus;

  @ValidateNested()
  @Type(() => ClaimChallengeDto)
  @IsOptional()
  challenge?: ClaimChallengeDto;
}

/**
 * Reads the `secret.browser` claim payload (0.10.0 PR 3). The claim is
 * VALUE-FREE by construction — the Hub executed the fill itself and returns
 * field names and the fill status only — so this reader sanitizes shape,
 * not secrets: no value material can ride it. The status is validated
 * against the fill-status vocabulary and the challenge against its
 * {detected, kind} shape (the same contract the wire DTOs enforce) rather
 * than forwarded as unknown. `filled` is deduplicated on the way out.
 */
export function readSecretBrowserClaim(claim: OperationClaimResult): SecretBrowserClaimResult {
  if (claim.kind !== "secret.browser") throw malformedClaim();
  const parsed = SecretBrowserClaimDto.validateOrThrow(claim, () => malformedClaim());
  return {
    operationId: claim.operationId,
    kind: "secret.browser",
    filled: [...new Set<string>(parsed.filled)],
    status: parsed.status,
    ...(parsed.challenge !== undefined ? { challenge: parsed.challenge } : {}),
  };
}

/**
 * The `browser.takeover` claim payload (HITP Phase 1 PR 3): VALUE-FREE
 * release metadata — the session id plus who/when released control. No
 * input, pixels or page content can ride it by construction.
 */
class BrowserTakeoverClaimDto extends Validator {
  @IsString()
  @IsNullable()
  sessionId: string | null;

  @IsString()
  @IsNullable()
  releasedBy: string | null;

  @IsString()
  @IsNullable()
  releasedAt: string | null;
}

/** Reads the `browser.takeover` claim payload (value-free release metadata). */
export function readBrowserTakeoverClaim(claim: OperationClaimResult): BrowserTakeoverClaimResult {
  if (claim.kind !== "browser.takeover") throw malformedClaim();
  const parsed = BrowserTakeoverClaimDto.validateOrThrow(claim, () => malformedClaim());
  return {
    operationId: claim.operationId,
    kind: "browser.takeover",
    sessionId: parsed.sessionId,
    releasedBy: parsed.releasedBy,
    releasedAt: parsed.releasedAt,
  };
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
 * - `consumed` → structured `operation_already_consumed`, no artifact — or,
 *   when the snapshot carries an `errorCode`, the surfaced materialization
 *   failure (0.10.7 T4), never a clean consumed answer;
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
  inputSchema = WaitForOperationInputDto.toJsonSchema();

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

    let polled: PollOperationResult;
    try {
      // The shared bounded long-poll primitive: slices capped at WAIT_SLICE_MS
      // over the overall timeoutMs budget, the remaining budget sent as-is
      // (no wire-minimum clamp — unlike the inline wait).
      polled = await pollOperation(this.api, operationId, {
        budgetMs: timeoutMs,
        sliceMs: WAIT_SLICE_MS,
        signal,
        abortMessage: "muzzle: wait_for_operation aborted",
      });
    } catch (error) {
      // Domain errors (not_found, terminal races) answer structured;
      // transport failures still propagate. The abort error is a plain
      // Error, so mapOpError rethrows it verbatim.
      return mapOpError(error, operationId);
    }
    return await this.settleSnapshot(polled.snapshot, signal);
  }

  /**
   * Dispatches one polled snapshot to its structured answer: still active →
   * the waiting result (budget elapsed); ready → the continuation-gated
   * one-shot claim; consumed → the consumed answer; terminal → the terminal
   * answer. Identical for a mid-poll snapshot and the at-budget fallback.
   */
  private async settleSnapshot(
    snapshot: OperationSnapshot,
    signal?: AbortSignal,
  ): Promise<unknown> {
    if (snapshot.status === "pending" || snapshot.status === "waiting_human") {
      return waitingResult(snapshot);
    }
    if (snapshot.status === "ready") return await this.claimReady(snapshot, signal);
    if (snapshot.status === "consumed") return operationConsumedResult(snapshot);
    return operationTerminalResult(snapshot);
  }

  /**
   * The ready branch: continuation gate (fail closed pre-claim), the one-shot
   * claim (never auto-retried), then the continuation's afterClaim. The raw
   * claim NEVER rides the tool result (review B1): the continuation consumes
   * it and its sanitized outcome is the answer. A continuation without
   * `afterClaim` cannot sanitize the claim, so it fails closed WITHOUT
   * claiming — no secret value or signed grant can ever reach the agent
   * through this tool.
   */
  private async claimReady(snapshot: OperationSnapshot, signal?: AbortSignal): Promise<unknown> {
    // T21: an aborted call fails closed BEFORE any claim side effect — no
    // continuation hook runs, no op frame is sent and the one-shot operation
    // is not burned.
    if (signal?.aborted === true) {
      throw new Error("muzzle: wait_for_operation aborted");
    }
    const continuation = this.continuations.resolve(snapshot.kind);
    if (continuation === undefined) {
      // Fail closed WITHOUT claiming: the one-shot operation is not burned,
      // and no result is ever invented for an unregistered kind.
      return operationError({
        code: "operation_unsupported",
        operationId: snapshot.operationId,
        kind: snapshot.kind,
        operationStatus: snapshot.status,
        message:
          `No local continuation is registered for operation kind "${snapshot.kind}"; ` +
          "the operation was NOT claimed. Register an adapter or cancel the operation.",
      });
    }
    if (continuation.afterClaim === undefined) {
      // Fail closed WITHOUT claiming: the raw claim carries secret values or
      // the signed grant envelope for the capability kinds, and a
      // continuation that cannot produce a sanitized answer must not burn
      // the one-shot operation or hand the raw artifact to the agent.
      return operationError({
        code: "operation_unsupported",
        operationId: snapshot.operationId,
        kind: snapshot.kind,
        operationStatus: snapshot.status,
        message:
          `The continuation for operation kind "${snapshot.kind}" has no afterClaim hook; ` +
          "the operation was NOT claimed (the raw claim never rides a tool result).",
      });
    }

    if (continuation.beforeClaim !== undefined) {
      try {
        await continuation.beforeClaim({
          operationId: snapshot.operationId,
          snapshot,
          ...(signal !== undefined ? { signal } : {}),
        });
      } catch (error) {
        // Pre-claim failure (e.g. continuation_lost after a client restart):
        // fail closed WITHOUT calling operations.claim.
        if (error instanceof OperationContinuationError) {
          return operationError({
            code: error.code,
            operationId: snapshot.operationId,
            kind: snapshot.kind,
            operationStatus: snapshot.status,
            message: error.message,
          });
        }
        throw error;
      }
    }

    // One-shot and NOT retried: a transport failure propagates, a domain
    // error maps to its structured answer (claimOperationOnce owns that
    // mapping). T21: the signal rides into the claim op — an abort rejects
    // before the frame is sent.
    const claimed = await claimOperationOnce(this.api, snapshot.operationId, signal);
    if (claimed.outcome === "error") return claimed.result;
    const claim = claimed.claim;

    // The continuation consumes the raw claim internally; only its sanitized
    // outcome rides the tool result (review B1).
    const continuationResult = await continuation.afterClaim({
      operationId: snapshot.operationId,
      claim,
      ...(signal !== undefined ? { signal } : {}),
    });
    return {
      status: "consumed",
      operationId: snapshot.operationId,
      kind: claim.kind,
      continuation: continuationResult,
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
  inputSchema = CancelOperationInputDto.toJsonSchema();

  async execute(input: unknown, signal?: AbortSignal): Promise<unknown> {
    const validated = CancelOperationInputDto.validate(input);
    if (!validated.ok) throw new Error(validated.issues[0]?.message ?? "Invalid input.");
    const { operationId } = validated.value;
    try {
      return await this.api.operationCancel(operationId, signal);
    } catch (error) {
      return mapOpError(error, operationId);
    }
  }
}
