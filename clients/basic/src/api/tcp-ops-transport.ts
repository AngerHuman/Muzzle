import { isRecord } from "@muzzle/protocol/guards";
import { opClientDeadlineMs, opHubDeadlineMs } from "@muzzle/protocol/op-deadlines";
import { OP_CANCEL_CAPABILITY } from "@muzzle/protocol/vocabulary";
import type { ErrorMessage } from "@muzzle/wire";
import {
  encodeWireMessage,
  HEADER_BYTES,
  MAX_OP_ID,
  MAX_U32,
  MESSAGE_TYPE,
  Op,
  OpCancel,
} from "@muzzle/wire";
import type { ExclaveOpAnswer, ExclaveSession } from "../exclave/session";
import { ApiOpError, ApiRateLimitedError, ApiTransportError, ApiUnsupportedMethodError } from ".";

/**
 * The ops transport of the exclave TCP client (`docs/design/muzzle-tunnel.md`,
 * the v2 ops plane) — the internal engine behind `TcpApi`'s every op call.
 *
 * One OP message per call, exactly one RESULT/ERROR back, matched by `opId`.
 * No caching: every tool call pays a fresh round-trip, and every failure mode
 * (session down, close, timeout) rejects the MCP call instead of queueing.
 *
 * F05 deadline/cancellation/retry contract (the SSOT matrix lives in
 * `@muzzle/protocol/op-deadlines`):
 * - Every op's local wait is the per-method client deadline
 *   (`opClientDeadlineMs`): browser.open 180 s, browser.screenshot 70 s, the
 *   other browser ops 40 s, update.fetch 30 s, everything else 10 s. A caller
 *   `timeoutMs` override (per-call, then the constructor-flat option) wins but
 *   is clamped to a sane range.
 * - The `deadlineMs` sent on the wire is Hub-safe: never above the Hub's
 *   enforced cap for the method (`opHubDeadlineMs`, strictly below the client
 *   deadline). The Hub answers one structured `op_timeout` error when its
 *   deadline fires, and that answer beats this client's local timer — a
 *   well-behaved client never hits its own blind timeout while the Hub is
 *   still holding the op.
 * - On a local timeout the pending op is removed and its opId is remembered
 *   in a bounded ring (cap 256, FIFO). A late RESULT/ERROR for a remembered
 *   opId is ignored safely and emits a metadata-only diagnostic (opId +
 *   method — never params, results or secrets). A late browser.open result
 *   carrying a sessionId is reported through `onLateBrowserOpen` so the
 *   facade can best-effort browser.close it — a late-completing open cannot
 *   orphan a Hub-side browser session.
 * - NO op is ever auto-retried by this client. Retry is the caller's
 *   decision, guided by `isRetryableOp(method)`: only safe idempotent /
 *   read-only methods may be retried after a timeout. An `idempotencyKey`
 *   makes a safe retry EXPLICIT (the Hub can dedupe it); it never makes a
 *   non-idempotent op (browser.open, browser.act, secrets.inject, …) safe —
 *   the timed-out attempt may still complete server-side, and a retried
 *   browser.open would orphan the first session.
 *
 * The wire op is encoded exactly once here (SpeedUp Phase 1): the encoded
 * bytes prove the op is schema-valid before it reaches the tunnel AND are
 * handed to `session.send`, so the tunnel kernel writes them instead of
 * re-encoding.
 */

interface PendingOp {
  resolve(result: Record<string, unknown>): void;
  reject(error: Error): void;
  timer: ReturnType<typeof setTimeout>;
  /** T21: removes the caller-signal abort listener when the op settles. */
  detach?: () => void;
}

/** The per-call options of `TcpOpsTransport.request`. */
export interface TcpOpRequestOptions {
  idempotencyKey?: string;
  timeoutMs?: number;
  onSent?: () => void;
  /**
   * T21: caller cancellation. An already-aborted signal rejects before any
   * side effect; an abort while the op is in flight rejects the local wait
   * immediately, remembers the opId so the Hub's late answer is dropped,
   * and — only when the Hub advertised `op_cancel.v1` — sends one OP_CANCEL
   * frame so the Hub stops the in-flight work (browser.open, operations.wait,
   * ...). Mixed 0.10.x fleets never send the frame to a Hub that did not
   * advertise it.
   */
  signal?: AbortSignal;
}

export interface TcpOpsTransportOptions {
  /**
   * Flat per-op deadline override for EVERY method, in ms. Absent (the
   * default): the per-method matrix deadline (`opClientDeadlineMs`) applies.
   * Clamped to 1..MAX_U32; a non-positive or non-finite value falls back to
   * the matrix deadline for the method.
   */
  timeoutMs?: number;
  /**
   * F05 late-open cleanup: a late browser.open RESULT carrying a sessionId
   * (the Hub finished the open after this client already timed out). The
   * transport never builds the close op itself — the facade wires its
   * browserClose here so a late-completing open cannot orphan a Hub-side
   * browser session.
   */
  onLateBrowserOpen: (sessionId: string) => void;
}

/**
 * F05: clamps a caller deadline override to a sane range. A non-finite or
 * non-positive value falls back to the method's matrix deadline; a valid
 * value is floored to an integer and capped at the wire's u32 maximum.
 */
function clampClientTimeoutMs(requested: number, fallback: number): number {
  if (!Number.isFinite(requested) || requested <= 0) return fallback;
  return Math.min(Math.floor(requested), MAX_U32);
}

/**
 * The server registry is additive; unknown codes render verbatim. An error
 * without a code is malformed, never a real server code.
 */
function formatServerError(error: ErrorMessage): string {
  const code =
    typeof error.code === "string" && error.code !== "" ? error.code : "malformed_response";
  const text =
    typeof error.message === "string" && error.message !== "" ? error.message : "operation failed";
  return `muzzle: ${code}: ${text}`;
}

/** Fallback wait when a `rate_limited` answer carries no usable `retryAfterMs`. */
const DEFAULT_RETRY_AFTER_MS = 1000;

/**
 * `retryAfterMs` out of a `rate_limited` answer's `details`: a finite,
 * non-negative number, or the fallback when the details are absent or
 * malformed. Wire-answer parsing stays hand-written like the rest of this
 * module's answer guards.
 */
function readRetryAfterMs(details: unknown): number {
  if (isRecord(details)) {
    const value = details.retryAfterMs;
    if (typeof value === "number" && Number.isFinite(value) && value >= 0) {
      return value;
    }
  }
  return DEFAULT_RETRY_AFTER_MS;
}

export class TcpOpsTransport {
  private nextOpId = 1;
  private readonly pending = new Map<number, PendingOp>();
  /**
   * F05: opIds whose LOCAL timer fired, with the method for diagnostics and
   * the late-open cleanup. A late RESULT/ERROR for one of these is ignored
   * safely (the caller already got its timeout rejection). Bounded FIFO ring
   * (cap 256): a peer that answers late forever must not grow this without
   * limit; the entry is consumed when the late answer arrives.
   */
  private readonly timedOutOps = new Map<number, { method: string }>();
  private static readonly TIMED_OUT_OPS_CAP = 256;
  /**
   * Waiters registered by `waitForReady`, driven by the facade's single state
   * listener through `notifyReady`/`notifyTerminal`.
   */
  private readonly readyWaiters = new Set<(ready: boolean) => void>();
  /**
   * The constructor-flat deadline override (absent → the per-method matrix
   * deadline applies per call). See TcpOpsTransportOptions.timeoutMs.
   */
  private readonly timeoutMs: number | undefined;
  private readonly onLateBrowserOpen: (sessionId: string) => void;

  constructor(
    private readonly session: ExclaveSession,
    options: TcpOpsTransportOptions,
  ) {
    this.timeoutMs = options.timeoutMs;
    this.onLateBrowserOpen = options.onLateBrowserOpen;
  }

  request(
    method: string,
    params: Record<string, unknown>,
    options?: TcpOpRequestOptions,
  ): Promise<Record<string, unknown>> {
    // F05: the per-method matrix owns the default deadline; a caller
    // override (per-call, then the constructor-flat option) wins but is
    // clamped to a sane range.
    const matrixClientMs = opClientDeadlineMs(method);
    const requestedMs = options?.timeoutMs ?? this.timeoutMs;
    const timeoutMs =
      requestedMs === undefined
        ? matrixClientMs
        : clampClientTimeoutMs(requestedMs, matrixClientMs);
    const state = this.session.state();
    if (state !== "ready") {
      return Promise.reject(new ApiTransportError(`muzzle: exclave session down (state=${state})`));
    }

    // The catalog is static; the advertised capabilities gate each call.
    // Fail-closed: the method must be IN the advertised list. An empty list
    // (a Hub that advertises no ops, or a pre-WELCOME state) denies every
    // call — the Hub answers unknown_op anyway, so a local deny is strictly
    // better (no round-trip, no ambiguity).
    const capabilities = this.session.capabilities();
    if (!capabilities.includes(method)) {
      return Promise.reject(new ApiUnsupportedMethodError(method));
    }

    const limits = this.session.limits();
    if (this.pending.size >= limits.maxConcurrentOps) {
      // The local mirror of the Hub's in-flight op cap answers with the same
      // rate_limited contract the Hub uses for its own cap rejections, so a
      // thundering herd sees one consistent transient-retry error whether
      // the rejection happens here or Hub-side (never a transport-style
      // wording an agent could misread as a dead tunnel).
      return Promise.reject(
        new ApiRateLimitedError(
          `muzzle: rate_limited: local concurrent-op cap reached (max ${limits.maxConcurrentOps} in flight); retry after in-flight ops settle`,
          DEFAULT_RETRY_AFTER_MS,
        ),
      );
    }

    // T21: an already-aborted signal rejects BEFORE any side effect — no
    // opId is allocated and no frame is sent.
    if (options?.signal?.aborted === true) {
      return Promise.reject(new ApiTransportError(`muzzle: op ${method} aborted before send`));
    }

    // T17: the id allocation must never collide with a PENDING op — a reused
    // in-flight opId would miscorrelate the answers (the wrap at MAX_OP_ID
    // is the obvious case, but any reuse is checked). The skip loop is
    // bounded by the pending count: with fewer pending ops than the id
    // space, a free id is always reachable within pending.size + 1 steps.
    let opId = this.nextOpId;
    for (let skipped = 0; this.pending.has(opId) && skipped < this.pending.size; skipped++) {
      opId = opId >= MAX_OP_ID ? 1 : opId + 1;
    }
    this.nextOpId = opId >= MAX_OP_ID ? 1 : opId + 1;

    // F05: the wire deadline is Hub-safe — never above the Hub's enforced
    // cap for the method (`opHubDeadlineMs`, strictly below the client
    // deadline by matrix construction). The Hub clamps it again server-side
    // and answers one structured op_timeout error when its deadline fires,
    // which beats this client's local timer.
    const wireDeadlineMs = Math.min(timeoutMs, opHubDeadlineMs(method));
    const op = Op.build({
      opId,
      method,
      params,
      deadlineMs: wireDeadlineMs,
      ...(options?.idempotencyKey ? { idempotencyKey: options.idempotencyKey } : {}),
    });
    // Encode once here: the wire bytes prove the op is schema-valid before it
    // ever reaches the tunnel AND are handed to session.send below, so the
    // same op is never encoded twice (SpeedUp Phase 1 — the tunnel kernel
    // writes these bytes instead of re-encoding). The frame size is measured
    // from them so an oversized op is denied with the advertised limit.
    let encoded: Uint8Array;
    try {
      encoded = encodeWireMessage(op);
    } catch (error) {
      return Promise.reject(
        new Error(
          `muzzle: op ${method} could not be encoded ` +
            `(${error instanceof Error ? error.message : String(error)})`,
        ),
      );
    }
    const bodyBytes = encoded.length - HEADER_BYTES;
    if (bodyBytes > limits.maxOpFrameBytes) {
      return Promise.reject(
        new Error(`muzzle: op ${method} exceeds ${limits.maxOpFrameBytes} bytes`),
      );
    }

    return new Promise<Record<string, unknown>>((resolve, reject) => {
      let sent = false;
      const timer = setTimeout(() => {
        const pending = this.pending.get(opId);
        this.pending.delete(opId);
        pending?.detach?.();
        // F05: remember the timed-out opId so a late answer is dropped
        // safely (and a late browser.open sessionId gets closed best-effort).
        this.rememberTimedOutOp(opId, method);
        reject(new ApiTransportError(`muzzle: op ${method} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      timer.unref?.();

      // T21: caller cancellation (see TcpOpRequestOptions.signal).
      const signal = options?.signal;
      const onAbort = (): void => {
        const pending = this.pending.get(opId);
        if (pending === undefined) return;
        this.pending.delete(opId);
        pending.detach?.();
        this.rememberTimedOutOp(opId, method);
        if (sent && this.session.capabilities().includes(OP_CANCEL_CAPABILITY)) {
          try {
            const cancel = OpCancel.build({ opId });
            this.session.send(cancel, encodeWireMessage(cancel));
          } catch {
            // The session is gone; the local rejection stands.
          }
        }
        pending.reject(new ApiTransportError(`muzzle: op ${method} aborted`));
      };
      const detach = (): void => {
        signal?.removeEventListener("abort", onAbort);
      };

      this.pending.set(opId, { resolve, reject, timer, detach });

      if (signal !== undefined) {
        signal.addEventListener("abort", onAbort, { once: true });
        // Close the window between the pre-check and the listener.
        if (signal.aborted) {
          onAbort();
          return;
        }
      }

      // Hand the already-encoded bytes to the tunnel so the op is not
      // encoded a second time inside the kernel (SpeedUp Phase 1).
      if (!this.session.send(op, encoded)) {
        clearTimeout(timer);
        this.pending.delete(opId);
        detach();
        reject(new ApiTransportError("muzzle: exclave session lost (send failed)"));
        return;
      }
      sent = true;
      // The op is on the wire from here: notify the caller (browserClose
      // uses this to decide whether the egress tunnel may stop).
      options?.onSent?.();
    });
  }

  handleOpAnswer(answer: ExclaveOpAnswer): void {
    if (answer.type === MESSAGE_TYPE.RESULT) {
      const op = this.pending.get(answer.opId);
      if (!op) {
        // F05: not pending — either a stale/foreign answer (ignored as
        // before) or a LATE answer for an op whose local timer fired.
        this.handleLateAnswer(answer);
        return;
      }
      this.pending.delete(answer.opId);
      clearTimeout(op.timer);
      op.detach?.();
      op.resolve(isRecord(answer.result) ? answer.result : {});
      return;
    }

    // `opId: null` is a protocol-level failure, not an op-local answer: every
    // pending op is already doomed, so fail them now instead of waiting out
    // their individual deadlines.
    if (answer.opId === null) {
      this.rejectAll(formatServerError(answer));
      return;
    }

    const op = this.pending.get(answer.opId);
    if (!op) {
      // F05: same late-answer path as the RESULT branch.
      this.handleLateAnswer(answer);
      return;
    }
    this.pending.delete(answer.opId);
    clearTimeout(op.timer);
    op.detach?.();

    // `rate_limited` is the one error with structured details: the caller
    // waits `retryAfterMs` and retries the same op, so it gets its own error
    // class instead of a plain Error. Every other code stays a structured
    // ApiOpError carrying the machine code and the frame details (0.10.0 PR 1:
    // the operations plane's operation_* codes) — the rendered message is
    // unchanged, so message-based assertions keep working.
    if (answer.code === "rate_limited") {
      op.reject(
        new ApiRateLimitedError(formatServerError(answer), readRetryAfterMs(answer.details)),
      );
      return;
    }

    // Unknown error codes are rendered verbatim — never branched on locally.
    const code =
      typeof answer.code === "string" && answer.code !== "" ? answer.code : "malformed_response";
    op.reject(new ApiOpError(code, formatServerError(answer), answer.details));
  }

  /**
   * F05: remembers an op whose local timer fired (bounded FIFO ring, cap
   * 256 — see the field doc), so a late answer can be recognized and
   * dropped safely instead of being mistaken for a live op's answer.
   */
  private rememberTimedOutOp(opId: number, method: string): void {
    this.timedOutOps.set(opId, { method });
    if (this.timedOutOps.size > TcpOpsTransport.TIMED_OUT_OPS_CAP) {
      const oldest = this.timedOutOps.keys().next().value;
      if (oldest !== undefined) this.timedOutOps.delete(oldest);
    }
  }

  /**
   * F05: an answer that arrives for an opId that is no longer pending. A
   * stale/foreign opId (never seen) is ignored exactly as before. An opId in
   * the timed-out ring gets a metadata-only diagnostic (opId + method —
   * never params, results or secrets) and is then dropped: the caller
   * already rejected with the timeout, and the answer must not settle
   * anything or leak into logs.
   *
   * A late browser.open RESULT carrying a sessionId additionally goes to the
   * `onLateBrowserOpen` hook for a best-effort browser.close, so a
   * late-completing open cannot orphan a Hub-side browser session. Safe
   * against recursion: the close is a NEW op with a fresh opId (never the
   * timed-out one), it only fires when a sessionId is present, and the
   * facade's browserClose tolerates every failure mode (unsupported method,
   * session down, its own timeout) through its normal error path.
   */
  private handleLateAnswer(answer: ExclaveOpAnswer): void {
    if (answer.opId === null) return;
    const timedOut = this.timedOutOps.get(answer.opId);
    if (timedOut === undefined) return; // stale/foreign opId: ignore as before
    this.timedOutOps.delete(answer.opId);
    const kind = answer.type === MESSAGE_TYPE.RESULT ? "result" : "error";
    console.warn(
      `[muzzle] late ${kind} for timed-out op ${answer.opId} (${timedOut.method}); ignored`,
    );
    if (timedOut.method !== "browser.open" || answer.type !== MESSAGE_TYPE.RESULT) return;
    const result = answer.result;
    const sessionId =
      isRecord(result) && typeof result.sessionId === "string" ? result.sessionId : undefined;
    if (sessionId === undefined) return;
    this.onLateBrowserOpen(sessionId);
  }

  rejectAll(reason: string, recoverable = true): void {
    for (const [opId, op] of Array.from(this.pending)) {
      this.pending.delete(opId);
      clearTimeout(op.timer);
      op.detach?.();
      op.reject(new ApiTransportError(reason, recoverable));
    }
  }

  async waitForReady(timeoutMs: number, signal?: AbortSignal): Promise<boolean> {
    const state = this.session.state();
    if (state === "ready") return true;
    // F30: a terminal/closed session will never come back — answer now instead
    // of making the caller wait out the full timeout to learn what the state
    // already says (the sudo recovery path would otherwise stall the whole
    // 10 s to deliver a verdict the state machine had already handed it).
    if (state === "terminal" || state === "closed") return false;
    if (signal?.aborted === true) return false;
    return new Promise<boolean>((resolve) => {
      let settled = false;
      const waiter = (ready: boolean): void => finish(ready);
      const finish = (ready: boolean): void => {
        if (settled) return;
        settled = true;
        this.readyWaiters.delete(waiter);
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        resolve(ready);
      };
      const onAbort = (): void => finish(false);
      const timer = setTimeout(() => finish(false), timeoutMs);
      // Never keep the process alive just to time a reconnect wait.
      timer.unref?.();
      // The facade's single state listener dispatches `ready`/terminal to
      // this set; no per-call subscription is ever left behind in the session.
      this.readyWaiters.add(waiter);
      signal?.addEventListener("abort", onAbort, { once: true });
      // Close the window between the early check and listener registration.
      if (signal?.aborted === true) finish(false);
    });
  }

  /** Fire every READY waiter with `true` (the session reached READY). */
  notifyReady(): void {
    for (const waiter of Array.from(this.readyWaiters)) waiter(true);
    this.readyWaiters.clear();
  }

  /** Fire every READY waiter with `false` (the session is terminal/closed). */
  notifyTerminal(): void {
    for (const waiter of Array.from(this.readyWaiters)) waiter(false);
    this.readyWaiters.clear();
  }
}
