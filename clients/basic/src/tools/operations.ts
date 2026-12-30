import { isRecord } from "@muzzle/protocol/guards";
import {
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
  IsInt,
  IsOptional,
  Max,
  Min,
  STRICT_VALIDATE_OPTIONS,
} from "@muzzle/validator";
import { type Api, ApiOpError, type BrowserFillStatus } from "../api";
import { Tool } from ".";
import { TOOL_SCHEMA_CONTRACTS } from "./schema-contract";

/**
 * The unified-operations MCP tools (0.10.0 PR 1): `wait_for_operation` and
 * `cancel_operation`. An operation is created Hub-side by a capability
 * adapter (PR 2/3: sudo, secrets, browser) and lives on the Hub; these tools
 * let the agent wait for its result or cancel it. Input validation goes
 * through @muzzle/validator DTOs (AGENTS.md) with strict unknown-key
 * rejection; the advertised schemas are owned by TOOL_SCHEMA_CONTRACTS (F16).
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
  return {
    status: "error",
    code: "operation_terminal",
    operationId: snapshot.operationId,
    kind: snapshot.kind,
    operationStatus: snapshot.status,
    message: terminalMessage(snapshot),
    ...(snapshot.decisionNote !== undefined ? { decisionNote: snapshot.decisionNote } : {}),
    ...(snapshot.errorCode !== undefined ? { errorCode: snapshot.errorCode } : {}),
    ...(snapshot.errorMessage !== undefined ? { errorMessage: snapshot.errorMessage } : {}),
  };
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
    return {
      status: "error",
      code: "operation_failed",
      operationId: snapshot.operationId,
      kind: snapshot.kind,
      operationStatus: "consumed",
      message:
        `Operation ${snapshot.operationId} was consumed, but its materialization failed ` +
        `(${snapshot.errorCode})${snapshot.errorMessage !== undefined ? `: ${snapshot.errorMessage}` : ""}. ` +
        "No grant or value was minted; retry the original request to create a fresh operation.",
      errorCode: snapshot.errorCode,
      ...(snapshot.errorMessage !== undefined ? { errorMessage: snapshot.errorMessage } : {}),
    };
  }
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
      ...(typeof record.errorMessage === "string" ? { errorMessage: record.errorMessage } : {}),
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
  const signal = options.signal;
  const deadline = Date.now() + (options.totalMs ?? INLINE_APPROVAL_WAIT_MS);
  let lastSnapshot: OperationSnapshot | undefined;
  for (;;) {
    if (signal?.aborted === true) {
      throw new Error("muzzle: operation wait aborted");
    }
    const remaining = deadline - Date.now();
    if (remaining <= 0) break;
    // Never send a waitMs below the wire minimum: the last partial slice
    // rounds up to it (the total budget overshoots by under one slice).
    const sliceMs = Math.min(Math.max(remaining, OPERATION_LIMITS.minWaitMs), INLINE_WAIT_SLICE_MS);
    const snapshot = await raceSignal(
      // T21: the signal rides into the wire op too, so an abort also sends
      // OP_CANCEL to a capable Hub instead of only abandoning the local wait.
      api.operationWait(operationId, sliceMs, signal),
      signal,
      "muzzle: operation wait aborted",
    );
    lastSnapshot = snapshot;
    if (snapshot.status !== "pending" && snapshot.status !== "waiting_human") {
      return classifySnapshot(snapshot);
    }
  }
  // The budget elapsed while the operation was still active: classify the
  // last slice (or one fresh read when no slice ever ran).
  const snapshot = lastSnapshot ?? (await api.operationGet(operationId, signal));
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

function malformedClaim(): Error {
  return new Error("muzzle: operations.claim returned a malformed result");
}

/** The fill-status vocabulary of a browser fill answer (mirrors the wire DTOs). */
const BROWSER_FILL_STATUSES: readonly string[] = ["filled", "no_form", "challenge"];

/** The known anti-bot interstitial kinds of a browser challenge state. */
const BROWSER_CHALLENGE_KINDS: readonly string[] = ["cloudflare", "anubis", "generic"];

/** Reads the `sudo.exec` claim payload (the freshly minted one-shot grant). */
export function readSudoExecClaim(claim: OperationClaimResult): SudoExecClaimResult {
  if (claim.kind !== "sudo.exec") throw malformedClaim();
  const record = claim as unknown as Record<string, unknown>;
  const grant = record.grant;
  if (
    typeof record.requestId !== "string" ||
    !isRecord(grant) ||
    typeof grant.payloadB64 !== "string" ||
    typeof grant.sigB64 !== "string" ||
    !(typeof record.timeoutMs === "number" && record.timeoutMs > 0) ||
    typeof record.grantExpiresAt !== "string"
  ) {
    throw malformedClaim();
  }
  // The shape is validated above: pass the original envelope through (no
  // copy), so callers can compare grants by reference.
  const envelope = grant as unknown as SudoGrantEnvelope;
  return {
    operationId: claim.operationId,
    kind: "sudo.exec",
    requestId: record.requestId,
    grant: envelope,
    timeoutMs: record.timeoutMs,
    grantExpiresAt: record.grantExpiresAt,
  };
}

/** Reads the `secret.plain` claim payload (the revealed value). */
export function readSecretPlainClaim(claim: OperationClaimResult): SecretPlainClaimResult {
  if (claim.kind !== "secret.plain") throw malformedClaim();
  const value = (claim as unknown as Record<string, unknown>).value;
  if (typeof value !== "string") throw malformedClaim();
  return { operationId: claim.operationId, kind: "secret.plain", value };
}

/** Reads the `secret.inject` claim payload (the revealed field values). */
export function readSecretInjectClaim(claim: OperationClaimResult): SecretInjectClaimResult {
  if (claim.kind !== "secret.inject") throw malformedClaim();
  const record = claim as unknown as Record<string, unknown>;
  const values = record.values;
  const sensitiveFields = record.sensitiveFields;
  if (
    !isRecord(values) ||
    !Object.values(values).every((value) => typeof value === "string") ||
    !Array.isArray(sensitiveFields) ||
    !sensitiveFields.every((field) => typeof field === "string")
  ) {
    throw malformedClaim();
  }
  return {
    operationId: claim.operationId,
    kind: "secret.inject",
    values: { ...values } as Record<string, string>,
    sensitiveFields: [...sensitiveFields],
  };
}

/**
 * Reads the `secret.browser` claim payload (0.10.0 PR 3). The claim is
 * VALUE-FREE by construction — the Hub executed the fill itself and returns
 * field names and the fill status only — so this reader sanitizes shape,
 * not secrets: no value material can ride it. The status is validated
 * against the fill-status vocabulary and the challenge against its
 * {detected, kind} shape (the same contract the wire DTOs enforce) rather
 * than forwarded as unknown.
 */
export function readSecretBrowserClaim(claim: OperationClaimResult): SecretBrowserClaimResult {
  if (claim.kind !== "secret.browser") throw malformedClaim();
  const record = claim as unknown as Record<string, unknown>;
  const filled = record.filled;
  const status = record.status;
  if (
    !Array.isArray(filled) ||
    !filled.every((field) => typeof field === "string") ||
    typeof status !== "string" ||
    !BROWSER_FILL_STATUSES.includes(status as BrowserFillStatus)
  ) {
    throw malformedClaim();
  }
  let challenge: unknown;
  if (record.challenge !== undefined) {
    const candidate = record.challenge;
    // The challenge shape contract: {detected: boolean, kind: one of the
    // known interstitial kinds or null} — anything else is malformed.
    if (
      !isRecord(candidate) ||
      typeof candidate.detected !== "boolean" ||
      !(
        candidate.kind === null ||
        (typeof candidate.kind === "string" && BROWSER_CHALLENGE_KINDS.includes(candidate.kind))
      )
    ) {
      throw malformedClaim();
    }
    challenge = { detected: candidate.detected, kind: candidate.kind };
  }
  return {
    operationId: claim.operationId,
    kind: "secret.browser",
    filled: [...new Set<string>(filled)],
    status: status as BrowserFillStatus,
    ...(challenge !== undefined ? { challenge } : {}),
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
        return await this.claimReady(snapshot, signal);
      }
      if (snapshot.status === "consumed") {
        return operationConsumedResult(snapshot);
      }
      return operationTerminalResult(snapshot);
    }

    // The budget elapsed while the operation was still active. Answer the
    // structured waiting state from the last slice (or one fresh read when
    // the very first slice already exhausted the budget).
    let snapshot: OperationSnapshot;
    if (lastSnapshot !== undefined) {
      snapshot = lastSnapshot;
    } else {
      try {
        snapshot = await this.api.operationGet(operationId, signal);
      } catch (error) {
        return mapOpError(error, operationId);
      }
    }
    if (snapshot.status === "pending" || snapshot.status === "waiting_human") {
      return waitingResult(snapshot);
    }
    if (snapshot.status === "ready") return await this.claimReady(snapshot, signal);
    if (snapshot.status === "consumed") return operationConsumedResult(snapshot);
    return operationTerminalResult(snapshot);
  }

  /**
   * One bounded wait slice, raced against the AbortSignal: an abort resolves
   * the race immediately (the in-flight wire op is abandoned, exactly like a
   * transport-level cancellation) and the loop's next iteration throws the
   * abort error.
   */
  private async waitSlice(
    operationId: string,
    waitMs: number,
    signal?: AbortSignal,
  ): Promise<OperationSnapshot> {
    return raceSignal(
      // T21: the signal rides into the wire op too (OP_CANCEL on capable
      // Hubs), not only into the local race.
      this.api.operationWait(operationId, waitMs, signal),
      signal,
      "muzzle: wait_for_operation aborted",
    );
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
    if (continuation.afterClaim === undefined) {
      // Fail closed WITHOUT claiming: the raw claim carries secret values or
      // the signed grant envelope for the capability kinds, and a
      // continuation that cannot produce a sanitized answer must not burn
      // the one-shot operation or hand the raw artifact to the agent.
      return {
        status: "error",
        code: "operation_unsupported",
        operationId: snapshot.operationId,
        kind: snapshot.kind,
        operationStatus: snapshot.status,
        message:
          `The continuation for operation kind "${snapshot.kind}" has no afterClaim hook; ` +
          "the operation was NOT claimed (the raw claim never rides a tool result).",
      } satisfies OperationErrorResult;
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
      // error maps to its structured answer. T21: the signal rides into the
      // claim op — an abort rejects before the frame is sent.
      claim = await this.api.operationClaim(snapshot.operationId, signal);
    } catch (error) {
      return mapOpError(error, snapshot.operationId);
    }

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
  inputSchema = TOOL_SCHEMA_CONTRACTS.cancel_operation.inputSchema;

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
