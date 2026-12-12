/**
 * Thin UDS client for `muzzle-execd` (Phase 2 contract:
 * `docs/design/sudo-phase-2.md` §3; the normative frames, caps and error
 * vocabulary live in `@muzzle/protocol/execd` — no local copies).
 *
 * Transport is NDJSON over the Unix domain socket, **one short-lived
 * connection per call**: that is what lets `exec`'s `cancel` run in parallel
 * on a side connection without any multiplexing, and it keeps the trust
 * boundary simple — every exchange is connect → write one frame → read one
 * frame → destroy.
 *
 * Error vocabulary (all prefixed `muzzle: ` so they read like the Hub-side
 * errors):
 * - `ExecdUnavailableError` — the socket is missing/unwritable/refused, or
 *   the executor did not answer within the deadline. `probe()` maps every
 *   failure to `null` instead of throwing.
 * - `ExecdError` — an error frame from the server (carrying its `code`,
 *   `retryable` and `details`), or a frame the client cannot make sense of
 *   (`malformed_response`, rendered with `code: "internal_error"`,
 *   `retryable: false`).
 * - Plain `Error`s for the two abort outcomes (`cancelled: aborted before
 *   start` / `cancelled: no response after abort`): an abort is a
 *   caller-side cancellation, not an executor verdict, so it deliberately
 *   carries no `ExecdErrorCode` and is not retryable.
 */

import { connect } from "node:net";
import {
  EXECD_ERROR_CODES,
  EXECD_PROTOCOL_VERSION,
  type ExecdErrorCode,
  type ExecdExecResult,
  type ExecdOp,
  type ExecdPrepareParams,
  type ExecdPrepareResult,
  type ExecdProbeResult,
  MAX_UDS_RESPONSE_BYTES,
} from "@muzzle/protocol/execd";
import type { SudoGrantEnvelope } from "@muzzle/protocol/sudo";
import { readLines } from "../framing";

/** Deadline for `probe`/`prepare`/`cancel` when the caller does not override it. */
const DEFAULT_TIMEOUT_MS = 5_000;

/**
 * Margin `exec` adds on top of the command's own `timeoutMs`: the executor
 * spends up to `KILL_GRACE_MS` (SIGTERM → 3 s → SIGKILL) on a cancelled run
 * plus the frame delivery, so the socket must outlive the command budget.
 */
const EXEC_TIMEOUT_MARGIN_MS = 15_000;

/** Default `abortGraceMs`; see `ExecdClientOptions.abortGraceMs`. */
const DEFAULT_ABORT_GRACE_MS = 5_000;

export interface ExecdClientOptions {
  socketPath: string;
  /** Deadline for probe/prepare/cancel; default 5_000. */
  timeoutMs?: number;
  /**
   * How long `exec` keeps waiting for the final answer after the caller
   * aborts: the client fires `cancel(jti)` on a side connection, then
   * destroys the exec socket if `muzzle-execd` has not answered by then, so
   * an MCP `tools/call`/shutdown can never hang on the EOF of a killed run.
   * Default 5_000 (`KILL_GRACE_MS + 2_000`); tests shrink it to keep the
   * abort cases fast.
   */
  abortGraceMs?: number;
}

/** An error frame from `muzzle-execd`, or a frame the client could not parse. */
export class ExecdError extends Error {
  readonly code: ExecdErrorCode;
  readonly retryable: boolean;
  readonly details?: Record<string, unknown>;

  constructor(
    code: ExecdErrorCode,
    message: string,
    retryable: boolean,
    details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "ExecdError";
    this.code = code;
    this.retryable = retryable;
    if (details !== undefined) this.details = details;
  }
}

/** The executor is not reachable at the socket, or did not answer in time. */
export class ExecdUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ExecdUnavailableError";
  }
}

export interface ExecdClient {
  /** null on ENOENT/EACCES/ECONNREFUSED/timeout — never throws. */
  probe(): Promise<ExecdProbeResult | null>;
  prepare(input: ExecdPrepareParams, signal?: AbortSignal): Promise<ExecdPrepareResult>;
  /** Ops timeout is `timeoutMs + 15_000`; abort sends cancel(jti) on a side connection. */
  exec(grant: SudoGrantEnvelope, timeoutMs: number, signal?: AbortSignal): Promise<ExecdExecResult>;
  cancel(jti: string, reason?: string): Promise<boolean>;
}

// --- outcome plumbing -------------------------------------------------------------------

type ExchangeOutcome =
  | { kind: "result"; result: unknown }
  | {
      kind: "error";
      code: ExecdErrorCode;
      message: string;
      retryable: boolean;
      details?: Record<string, unknown>;
    }
  | { kind: "malformed"; detail: string }
  | { kind: "timeout" }
  | { kind: "closed" }
  | { kind: "aborted" };

type ExchangeFailure = Exclude<ExchangeOutcome, { kind: "result" }>;

// --- runtime guards -----------------------------------------------------------------------

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isString(value: unknown): value is string {
  return typeof value === "string";
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(isString);
}

function isSafeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value);
}

function isNullableSafeInteger(value: unknown): value is number | null {
  return value === null || isSafeInteger(value);
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

function isExecdErrorCode(value: string): value is ExecdErrorCode {
  return (EXECD_ERROR_CODES as readonly string[]).includes(value);
}

function malformed(detail: string): ExecdError {
  return new ExecdError("internal_error", `muzzle: execd: malformed_response: ${detail}`, false);
}

// --- result validators ----------------------------------------------------------------------

function asProbeResult(value: unknown): ExecdProbeResult | null {
  if (!isRecord(value) || value.available !== true) return null;
  // A major-version skew would otherwise surface later as malformed_response:
  // treat an incompatible executor as unavailable so posture says so up front.
  if (typeof value.version !== "string") return null;
  if (value.version.split(".")[0] !== EXECD_PROTOCOL_VERSION.split(".")[0]) return null;
  if (!isString(value.version) || !isString(value.os) || !isString(value.arch)) return null;
  if (!isString(value.hostId) || !isNullableString(value.policyHash)) return null;
  if (!isStringArray(value.pinnedGrantKids) || !isSafeInteger(value.callerUid)) return null;
  if (!isStringArray(value.profiles)) return null;
  return value as unknown as ExecdProbeResult;
}

function asPrepareResult(value: unknown): ExecdPrepareResult | null {
  if (!isRecord(value)) return null;
  if (!isString(value.hostId) || !isSafeInteger(value.callerUid) || !isString(value.profile)) {
    return null;
  }
  if (!isString(value.command) || !isString(value.execPath) || !isString(value.binarySha256)) {
    return null;
  }
  if (!isStringArray(value.argv) || !isString(value.cwd)) return null;
  if (!isSafeInteger(value.maxTimeoutMs) || !isSafeInteger(value.maxOutputBytes)) return null;
  return value as unknown as ExecdPrepareResult;
}

function asExecResult(value: unknown): ExecdExecResult | null {
  if (!isRecord(value)) return null;
  if (!isString(value.jti) || !isString(value.requestId)) return null;
  if (!isNullableSafeInteger(value.exitCode) || !isNullableString(value.signal)) return null;
  if (!isFiniteNumber(value.durationMs) || !isString(value.stdout) || !isString(value.stderr)) {
    return null;
  }
  if (!isFiniteNumber(value.stdoutBytes) || !isFiniteNumber(value.stderrBytes)) return null;
  if (typeof value.stdoutTruncated !== "boolean" || typeof value.stderrTruncated !== "boolean") {
    return null;
  }
  if (!isString(value.outputSha256)) return null;
  return value as unknown as ExecdExecResult;
}

/** Reads the `jti` out of a grant payload; `null` when the envelope is unreadable. */
function grantJti(grant: SudoGrantEnvelope): string | null {
  try {
    const payload: unknown = JSON.parse(
      Buffer.from(grant.payloadB64, "base64url").toString("utf8"),
    );
    if (isRecord(payload) && isString(payload.jti)) return payload.jti;
  } catch {
    // An unreadable payload only costs the cancel side channel, not the run.
  }
  return null;
}

// --- the client ----------------------------------------------------------------------------

class UdsExecdClient implements ExecdClient {
  /** Frame ids grow per client instance, starting at 1 (the server echoes them). */
  private nextId = 1;

  constructor(private readonly options: ExecdClientOptions) {}

  private get timeoutMs(): number {
    return this.options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  private get abortGraceMs(): number {
    return this.options.abortGraceMs ?? DEFAULT_ABORT_GRACE_MS;
  }

  /**
   * One request over one fresh connection: write `{id, op, params}`, read
   * lines until the frame with the matching `id` arrives (foreign ids are
   * ignored — they cannot happen, but staying safe is cheap), and destroy
   * the socket in `finally`.
   *
   * `signal`/`onAbort` implement the exec cancellation: the first abort runs
   * `onAbort` (the cancel side channel) and arms the grace timer that
   * destroys the socket when `muzzle-execd` never answers.
   */
  private async exchange(
    op: ExecdOp,
    params: Record<string, unknown>,
    deadlineMs: number,
    signal?: AbortSignal,
    onAbort?: () => void,
  ): Promise<ExchangeOutcome> {
    if (signal?.aborted) return { kind: "aborted" };

    // The socket is created before the timers on purpose: the deadline and
    // the abort must cover `connect()` itself, not just the frame exchange.
    const socket = connect(this.options.socketPath);
    let timedOut = false;
    let aborted = false;
    let oversized = false;
    let graceTimer: ReturnType<typeof setTimeout> | undefined;

    const deadlineTimer = setTimeout(() => {
      timedOut = true;
      socket.destroy();
    }, deadlineMs);
    deadlineTimer.unref?.();

    const onAbortEvent = (): void => {
      if (aborted) return;
      aborted = true;
      onAbort?.();
      graceTimer = setTimeout(() => socket.destroy(), this.abortGraceMs);
      graceTimer.unref?.();
    };
    signal?.addEventListener("abort", onAbortEvent, { once: true });
    // Close the window between the top-of-call check and the subscription.
    if (signal?.aborted === true) onAbortEvent();

    // A late socket error after a successful connect must not crash the
    // process; the read loop observes the close and classifies it below.
    socket.on("error", () => {});

    const classify = (): ExchangeOutcome => {
      if (oversized) {
        return {
          kind: "malformed",
          detail: `response exceeds the ${MAX_UDS_RESPONSE_BYTES / (1024 * 1024)} MiB cap`,
        };
      }
      if (aborted) return { kind: "aborted" };
      if (timedOut) return { kind: "timeout" };
      return { kind: "closed" };
    };

    try {
      await new Promise<void>((resolve, reject) => {
        socket.once("connect", () => resolve());
        socket.once("error", reject);
        // `destroy()` without an Error emits only `close`; a stalled connect
        // killed by the deadline/abort timer must settle this promise too.
        socket.once("close", () => reject(new Error("closed")));
      });

      const id = this.nextId++;
      socket.write(`${JSON.stringify({ id, op, params })}\n`);

      for await (const line of readLines(socket, {
        maxBytes: MAX_UDS_RESPONSE_BYTES,
        onOversized: () => {
          oversized = true;
          socket.destroy();
        },
      })) {
        let frame: unknown;
        try {
          frame = JSON.parse(line);
        } catch {
          return { kind: "malformed", detail: "invalid frame" };
        }
        if (!isRecord(frame) || frame.id !== id) continue;

        if (frame.ok === true) return { kind: "result", result: frame.result };
        if (frame.ok === false) {
          if (
            !isString(frame.code) ||
            !isExecdErrorCode(frame.code) ||
            !isString(frame.message) ||
            typeof frame.retryable !== "boolean"
          ) {
            return { kind: "malformed", detail: "invalid frame" };
          }
          return {
            kind: "error",
            code: frame.code,
            message: frame.message,
            retryable: frame.retryable,
            ...(isRecord(frame.details) ? { details: frame.details } : {}),
          };
        }
        return { kind: "malformed", detail: "invalid frame" };
      }

      return classify();
    } catch {
      // Connect refused, stream reset, or a timer destroyed the socket: the
      // flags say whether that was a timeout/abort/oversize, not a bare EOF.
      return classify();
    } finally {
      clearTimeout(deadlineTimer);
      if (graceTimer !== undefined) clearTimeout(graceTimer);
      signal?.removeEventListener("abort", onAbortEvent);
      socket.destroy();
    }
  }

  /** Maps every non-result outcome to the error the caller sees. */
  private failure(outcome: ExchangeFailure, deadlineMs: number): Error {
    switch (outcome.kind) {
      case "error":
        return new ExecdError(
          outcome.code,
          `muzzle: execd: ${outcome.code}: ${outcome.message}`,
          outcome.retryable,
          outcome.details,
        );
      case "malformed":
        return malformed(outcome.detail);
      case "timeout":
        return new ExecdUnavailableError(
          `muzzle: execd_unavailable: host executor did not answer within ${deadlineMs}ms`,
        );
      case "aborted":
        return new Error("muzzle: execd: cancelled: no response after abort");
      case "closed":
        return new ExecdUnavailableError(
          `muzzle: execd_unavailable: host executor is not reachable at ${this.options.socketPath}`,
        );
    }
  }

  async probe(): Promise<ExecdProbeResult | null> {
    const outcome = await this.exchange("probe", {}, this.timeoutMs);
    // probe is the best-effort posture feed: every failure mode (missing
    // socket, timeout, error frame, malformed frame) reads as "no executor"
    // and never throws.
    if (outcome.kind !== "result") return null;
    return asProbeResult(outcome.result);
  }

  async prepare(input: ExecdPrepareParams, signal?: AbortSignal): Promise<ExecdPrepareResult> {
    if (signal?.aborted) throw new Error("muzzle: execd: cancelled: aborted before start");

    // Send exactly the defined fields; the server rejects unknown shapes.
    const params: Record<string, unknown> = { command: input.command };
    if (input.args !== undefined) params.args = input.args;
    if (input.cwd !== undefined) params.cwd = input.cwd;
    if (input.profile !== undefined) params.profile = input.profile;

    const deadlineMs = this.timeoutMs;
    const outcome = await this.exchange("prepare", params, deadlineMs, signal);
    if (outcome.kind === "result") {
      const validated = asPrepareResult(outcome.result);
      if (validated === null) throw malformed("invalid prepare result");
      return validated;
    }
    throw this.failure(outcome, deadlineMs);
  }

  async exec(
    grant: SudoGrantEnvelope,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<ExecdExecResult> {
    if (signal?.aborted) throw new Error("muzzle: execd: cancelled: aborted before start");

    const deadlineMs = timeoutMs + EXEC_TIMEOUT_MARGIN_MS;
    const jti = grantJti(grant);
    const onAbort =
      jti === null
        ? undefined
        : () => {
            // Fire-and-forget: the cancel rides its own connection while the
            // exec connection keeps waiting for the final answer.
            void this.cancel(jti, "mcp_cancelled").catch(() => {});
          };

    const outcome = await this.exchange("exec", { grant }, deadlineMs, signal, onAbort);
    if (outcome.kind === "result") {
      const validated = asExecResult(outcome.result);
      if (validated === null) throw malformed("invalid exec result");
      return validated;
    }
    throw this.failure(outcome, deadlineMs);
  }

  async cancel(jti: string, reason?: string): Promise<boolean> {
    const params: Record<string, unknown> = { jti };
    if (reason) params.reason = reason;

    const deadlineMs = this.timeoutMs;
    const outcome = await this.exchange("cancel", params, deadlineMs);
    if (outcome.kind === "result") {
      if (isRecord(outcome.result) && typeof outcome.result.cancelled === "boolean") {
        return outcome.result.cancelled;
      }
      throw malformed("invalid cancel result");
    }
    throw this.failure(outcome, deadlineMs);
  }
}

export function createExecdClient(options: ExecdClientOptions): ExecdClient {
  return new UdsExecdClient(options);
}
