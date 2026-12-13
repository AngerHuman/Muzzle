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
 *   `retryable: false`). A major protocol skew is its own `ExecdError` with
 *   `code: "protocol_mismatch"`, so an old daemon reads as "upgrade the
 *   host", never as a bare malformed frame.
 * - Plain `Error`s for the two abort outcomes (`cancelled: aborted before
 *   start` / `cancelled: no response after abort`): an abort is a
 *   caller-side cancellation, not an executor verdict, so it deliberately
 *   carries no `ExecdErrorCode` and is not retryable.
 */

import { connect } from "node:net";
import {
  EXECD_PROTOCOL_VERSION,
  type ExecdErrorCode,
  type ExecdExecResult,
  type ExecdOp,
  type ExecdPrepareParams,
  type ExecdPrepareResult,
  type ExecdProbeResult,
  isExecdErrorPayload,
  isExecdExecResult,
  isExecdPrepareResult,
  isExecdProbeResult,
  MAX_UDS_RESPONSE_BYTES,
} from "@muzzle/protocol/execd";
import { readGrantJti, type SudoGrantEnvelope } from "@muzzle/protocol/sudo";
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

// --- runtime helpers ----------------------------------------------------------------------
//
// Result frames are validated through the colocated guards in
// `@muzzle/protocol/execd` (`isExecd*Result` / `isExecdErrorPayload`) — the
// same functions the test fakes use, so client and daemon cannot drift.

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function malformed(detail: string): ExecdError {
  return new ExecdError("internal_error", `muzzle: execd: malformed_response: ${detail}`, false);
}

/** `major`/`minor` of a `MAJOR.MINOR[.PATCH]` version; `null` when unparseable. */
function parseExecdVersion(version: string): { major: number; minor: number } | null {
  const match = /^(\d+)\.(\d+)/.exec(version);
  if (match === null) return null;
  return { major: Number(match[1]), minor: Number(match[2]) };
}

/**
 * F17: the daemon's wire contract is compatible when the major matches AND
 * the daemon's minor is at least the one this client was built against. A
 * major skew is a different contract entirely (v2 dropped the executor
 * policy, the `profile` fields and the whole v1 grant shape); a minor-behind
 * daemon answers frames this client's guards do not know — the old silent
 * drift into "malformed result". An unparseable version is never compatible.
 */
function isCompatibleExecdVersion(daemonVersion: string): boolean {
  const daemon = parseExecdVersion(daemonVersion);
  const required = parseExecdVersion(EXECD_PROTOCOL_VERSION);
  return (
    daemon !== null &&
    required !== null &&
    daemon.major === required.major &&
    daemon.minor >= required.minor
  );
}

/** Shape-valid probe result; a version skew additionally reads as unavailable. */
function asProbeResult(value: unknown): ExecdProbeResult | null {
  if (!isExecdProbeResult(value)) return null;
  // A version skew would otherwise surface later as malformed_response:
  // treat an incompatible executor as unavailable so posture says so up front.
  if (!isCompatibleExecdVersion(value.version)) return null;
  return value;
}

// --- the client ----------------------------------------------------------------------------

class UdsExecdClient implements ExecdClient {
  /** Frame ids grow per client instance, starting at 1 (the server echoes them). */
  private nextId = 1;

  /**
   * The version the last `probe` saw (F17). The posture handshake probes
   * before any tool call, so a skewed daemon is usually known by then;
   * `prepare`/`exec`/`cancel` then fail with `execd_protocol_mismatch` naming
   * both versions instead of drifting into a bare `malformed_response`.
   */
  private daemonVersion: string | null = null;

  constructor(private readonly options: ExecdClientOptions) {}

  private get timeoutMs(): number {
    return this.options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  private get abortGraceMs(): number {
    return this.options.abortGraceMs ?? DEFAULT_ABORT_GRACE_MS;
  }

  /**
   * F17: a daemon whose version the last probe marked incompatible fails
   * every op up front — with both versions named — instead of answering
   * frames this client cannot parse. An unprobed client has no verdict yet
   * and lets the result guards decide.
   *
   * The verdict is a `protocol_mismatch` `ExecdError` (the executor's own code
   * for "these two halves do not speak the same contract"), so callers can
   * match the class and the code instead of parsing a message — and the
   * terminal `retryable: false` tells `SudoExecTool` not to wait for recovery.
   */
  private requireCompatibleDaemon(): void {
    if (this.daemonVersion === null) return;
    if (isCompatibleExecdVersion(this.daemonVersion)) return;
    throw new ExecdError(
      "protocol_mismatch",
      `muzzle: execd: protocol_mismatch: daemon speaks ${this.daemonVersion}, ` +
        `client requires ${EXECD_PROTOCOL_VERSION}; upgrade muzzle-execd on this host`,
      false,
      { daemonVersion: this.daemonVersion, clientVersion: EXECD_PROTOCOL_VERSION },
    );
  }

  /**
   * One request over one fresh connection: write `{id, op, params}`, read
   * lines until the frame with the matching `id` arrives (foreign ids are
   * ignored — they cannot happen, but staying safe is cheap), and destroy
   * the socket in `finally`.
   *
   * `signal`/`onAbort` implement the exec cancellation: the first abort runs
   * `onAbort` (the cancel side channel) and arms the grace timer that
   * destroys the socket when `muzzle-execd` never answers. An abort before
   * the request frame went out (F01) instead tears the connection down: the
   * `exec` must never start after its own `cancel(jti)`.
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
    /** True once the request frame is on the wire — the cancel point (F01). */
    let written = false;
    let graceTimer: ReturnType<typeof setTimeout> | undefined;

    const deadlineTimer = setTimeout(() => {
      timedOut = true;
      socket.destroy();
    }, deadlineMs);
    deadlineTimer.unref?.();

    const onAbortEvent = (): void => {
      if (aborted) return;
      aborted = true;
      if (!written) {
        // F01: the frame has not gone out, so there is nothing to cancel —
        // the jti is still unspent. Tear the connection down instead of
        // firing the cancel side channel; the read loop below observes the
        // close and classifies the outcome as `aborted`.
        socket.destroy();
        return;
      }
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

      // F01: an abort that landed while `connect()` was in flight already
      // destroyed the socket — writing now would send the frame after the
      // cancel, starting the root command the caller had cancelled.
      if (aborted) return { kind: "aborted" };

      const id = this.nextId++;
      written = true;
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
          if (!isExecdErrorPayload(frame)) return { kind: "malformed", detail: "invalid frame" };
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
    // Remember what the daemon speaks even when the shape or the version
    // rejects it (F17): the next prepare/exec/cancel must name the mismatch
    // instead of drifting into "malformed_response".
    if (isRecord(outcome.result) && typeof outcome.result.version === "string") {
      this.daemonVersion = outcome.result.version;
    }
    return asProbeResult(outcome.result);
  }

  async prepare(input: ExecdPrepareParams, signal?: AbortSignal): Promise<ExecdPrepareResult> {
    if (signal?.aborted) throw new Error("muzzle: execd: cancelled: aborted before start");
    this.requireCompatibleDaemon();

    // Send exactly the defined fields; the server rejects unknown shapes. v2
    // has no `profile`: the executor observes, the Hub decides.
    const params: Record<string, unknown> = { command: input.command };
    if (input.args !== undefined) params.args = input.args;
    if (input.cwd !== undefined) params.cwd = input.cwd;

    const deadlineMs = this.timeoutMs;
    const outcome = await this.exchange("prepare", params, deadlineMs, signal);
    if (outcome.kind === "result") {
      if (!isExecdPrepareResult(outcome.result)) throw malformed("invalid prepare result");
      return outcome.result;
    }
    throw this.failure(outcome, deadlineMs);
  }

  async exec(
    grant: SudoGrantEnvelope,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<ExecdExecResult> {
    if (signal?.aborted) throw new Error("muzzle: execd: cancelled: aborted before start");
    this.requireCompatibleDaemon();

    const deadlineMs = timeoutMs + EXEC_TIMEOUT_MARGIN_MS;
    const jti = readGrantJti(grant);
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
      if (!isExecdExecResult(outcome.result)) throw malformed("invalid exec result");
      return outcome.result;
    }
    throw this.failure(outcome, deadlineMs);
  }

  async cancel(jti: string, reason?: string): Promise<boolean> {
    this.requireCompatibleDaemon();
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
