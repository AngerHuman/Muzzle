/**
 * The kernel state machine of one connection (`idle → open → closing → closed`).
 *
 * `createTunnel` is symmetric and role-blind: both sides run the same code.
 * It owns framing (`WireFrameReader`), the bounded writer, the bounded inbound
 * queue, the keepalive timers and the close policy. Kernel-plane frames
 * (`ping`/`pong`/`bye`) are produced and consumed here and never surface
 * through `listen()`; domain messages are opaque payload.
 *
 * The invariant that ties it together: `closed` resolves exactly once, on the
 * terminal transition into `"closed"`, and every timer is disarmed on that
 * transition.
 */

import type { WireFrame, WireMessage as WireFrameMessage } from "@muzzle/wire";
import {
  Bye,
  decodeFrame,
  encodeWireMessage,
  HEADER_BYTES,
  isWireCloseCode,
  isWireError,
  MESSAGE_TYPE,
  Ping,
  Pong,
  WIRE_CLOSE_REASON_MAX_BYTES,
  WireFrameReader,
  wireErrorToCloseCode,
} from "@muzzle/wire";
import { InboundQueue } from "./inbound";
import type {
  SocketHooks,
  Tunnel,
  TunnelCloseCode,
  TunnelCloseInfo,
  TunnelHandle,
  TunnelOptions,
  TunnelState,
  WireMessage,
} from "./types";
import { DEFAULT_CLOSE_TIMEOUT_MS, DEFAULT_HEARTBEAT_MS, deriveDeadWindowMs } from "./types";
import { BoundedWriter } from "./writer";

/**
 * Exported so hosts size the queue against it (the server adapter raises it
 * for oversized frames) instead of mirroring the number; this is the single
 * source.
 */
export const DEFAULT_INBOUND_QUEUE_BYTES = 8 * 1024 * 1024;

/**
 * Stand-in code for a `bye` when the requested close code cannot travel on the
 * wire: 1006 means "the transport died without a handshake" and is never sent.
 */
const WIRE_FALLBACK_CLOSE_CODE = 1000;

/** UTF-8 codecs for the BYE reason clamp (`decode` without `stream` is stateless). */
const REASON_ENCODER = new TextEncoder();
const REASON_DECODER = new TextDecoder();

/**
 * Clamps a close reason to the wire's `bye.reason` cap (UTF-8 bytes) on a code
 * point boundary: the decoder turns the code point split by the cut into
 * U+FFFD, and it is dropped until the re-encoded text fits. Without this an
 * over-long host reason would fail the BYE encode and demote a graceful close
 * to a bare FIN.
 */
function truncateReason(reason: string): string {
  const bytes = REASON_ENCODER.encode(reason);
  if (bytes.length <= WIRE_CLOSE_REASON_MAX_BYTES) return reason;
  let text = REASON_DECODER.decode(bytes.subarray(0, WIRE_CLOSE_REASON_MAX_BYTES));
  // A cut inside a code point decodes as U+FFFD; drop the replacement tail
  // rather than clipping the last whole code point just because re-encoding
  // U+FFFD happened to fit.
  if (text.endsWith("\uFFFD")) text = text.slice(0, -1);
  while (REASON_ENCODER.encode(text).length > WIRE_CLOSE_REASON_MAX_BYTES) {
    text = text.slice(0, -1);
  }
  return text;
}

/** Rejects zero/negative/NaN timing options instead of spinning or closing instantly. */
function positiveOption(name: string, value: number): number {
  if (!Number.isFinite(value) || value <= 0) {
    throw new RangeError(`${name} must be a positive finite number, got ${String(value)}`);
  }
  return value;
}

export function createTunnel(options: TunnelOptions): TunnelHandle {
  const socket = options.socket;
  // Mutable: the host re-arms these through `reconfigureTiming` once the
  // welcome negotiates a heartbeat (the kernel itself never parses welcome).
  let heartbeatMs = positiveOption("heartbeatMs", options.heartbeatMs ?? DEFAULT_HEARTBEAT_MS);
  let deadWindowMs: number;
  if (options.deadWindowMs !== undefined) {
    deadWindowMs = positiveOption("deadWindowMs", options.deadWindowMs);
    // A dead window at or below the heartbeat would drop healthy idle peers
    // between pings; reject it here instead of arming a broken window.
    if (deadWindowMs <= heartbeatMs) {
      throw new RangeError(
        `deadWindowMs must be greater than heartbeatMs, got ${deadWindowMs} <= ${heartbeatMs}`,
      );
    }
  } else {
    deadWindowMs = deriveDeadWindowMs(heartbeatMs);
  }
  const closeTimeoutMs = positiveOption(
    "closeTimeoutMs",
    options.closeTimeoutMs ?? DEFAULT_CLOSE_TIMEOUT_MS,
  );
  const inboundQueueBytes = positiveOption(
    "inboundQueueBytes",
    options.inboundQueueBytes ?? DEFAULT_INBOUND_QUEUE_BYTES,
  );

  const reader = new WireFrameReader();
  const inbound = new InboundQueue({ maxBytes: inboundQueueBytes });

  let state: TunnelState = "idle";
  /** First write wins: local close, peer `bye` or transport error. */
  let closeInfo: TunnelCloseInfo | undefined;
  let byeWritten = false;
  let finSent = false;
  let lastInboundAt = 0;
  let heartbeatTimer: ReturnType<typeof setInterval> | undefined;
  let deadWindowTimer: ReturnType<typeof setInterval> | undefined;
  let closeTimer: ReturnType<typeof setTimeout> | undefined;

  let resolveClosed!: (info: TunnelCloseInfo) => void;
  const closed = new Promise<TunnelCloseInfo>((resolve) => {
    resolveClosed = resolve;
  });

  const writer = new BoundedWriter(socket, {
    maxBacklogBytes: options.writer?.maxBacklogBytes,
  });

  // -------------------------------------------------------------------------
  // Terminal transition
  // -------------------------------------------------------------------------

  function clearTimers(): void {
    if (heartbeatTimer !== undefined) clearInterval(heartbeatTimer);
    if (deadWindowTimer !== undefined) clearInterval(deadWindowTimer);
    if (closeTimer !== undefined) clearTimeout(closeTimer);
    heartbeatTimer = undefined;
    deadWindowTimer = undefined;
    closeTimer = undefined;
  }

  function finish(info: TunnelCloseInfo): void {
    if (state === "closed") return;
    state = "closed";
    closeInfo = info;
    clearTimers();
    reader.reset();
    writer.reset();
    inbound.end();
    resolveClosed(info);
  }

  /**
   * Terminates the socket and finishes, whatever the current state is. Used
   * for hard closes and for every path where the socket itself may throw:
   * `finish` must run even if `terminate()` does not return normally.
   */
  function forceClose(): void {
    try {
      socket.terminate();
    } catch {
      // Already gone; the terminal transition still has to happen.
    }
    finish(closeInfo ?? { code: 1006, reason: "transport closed", initiatedBy: "transport" });
  }

  /**
   * Terminal-check indirection: inside a frame loop `state` can change through
   * `dispatch` → `close`, and a direct comparison would be flagged as
   * dead code by the control-flow analysis.
   */
  function isClosed(): boolean {
    return state === "closed";
  }

  // -------------------------------------------------------------------------
  // Outbound helpers
  // -------------------------------------------------------------------------

  /** Encodes + writes; a message that will not encode is simply not written. */
  function writeOut(message: WireFrameMessage): boolean {
    let bytes: Uint8Array;
    try {
      bytes = encodeWireMessage(message);
    } catch {
      return false;
    }
    return writer.write(bytes);
  }

  /** Writes the local `bye` once; false when the writer is gone or it failed. */
  function writeBye(): boolean {
    if (byeWritten) return true;
    const info = closeInfo;
    if (info === undefined) return false;
    const code = isWireCloseCode(info.code) ? info.code : WIRE_FALLBACK_CLOSE_CODE;
    // Only the BYE reason is clamped: `closeInfo.reason` keeps the full text.
    const bye = Bye.build({ code, reason: truncateReason(info.reason) });
    if (info.retryAfterMs !== undefined) bye.retryAfterMs = info.retryAfterMs;
    if (info.details !== undefined) bye.details = info.details;
    const ok = writeOut(bye);
    if (ok) byeWritten = true;
    return ok;
  }

  /** FIN only after the `bye` is queued and the writer holds nothing. */
  function maybeEnd(): void {
    if (state !== "closing") return;
    if (!byeWritten) return;
    if (writer.busy) return;
    if (finSent) return;
    finSent = true;
    try {
      socket.end();
    } catch {
      forceClose();
    }
  }

  function startCloseTimer(): void {
    if (state === "closed") return;
    if (closeTimer !== undefined) return;
    closeTimer = setTimeout(() => {
      closeTimer = undefined;
      if (state === "closed") return;
      forceClose();
    }, closeTimeoutMs);
  }

  function failEncode(err: unknown): void {
    // A malformed outgoing message is our bug, not a peer protocol violation:
    // 1002 would blame the wrong side. No BYE is sent (hard close).
    const detail = isWireError(err)
      ? `${err.code}: ${err.message}`
      : err instanceof Error
        ? err.message
        : "encode failure";
    close(1011, detail, { hard: true });
  }

  function failInbound(err: unknown): void {
    if (isWireError(err)) {
      close(wireErrorToCloseCode(err), err.code, { hard: true });
    } else {
      close(1011, err instanceof Error ? err.message : "decode failure", { hard: true });
    }
  }

  /**
   * Kernel-plane write whose failure must not be swallowed: a dead writer
   * leaves the tunnel `open` until the dead window unless we act now.
   */
  function failWrite(): void {
    if (writer.overflowed) {
      close(1009, "outbound_overflow", { hard: true });
    } else {
      close(1006, "socket gone", { hard: true });
    }
  }

  function writeKernel(message: WireFrameMessage): void {
    if (!writeOut(message)) failWrite();
  }

  // -------------------------------------------------------------------------
  // Kernel plane
  // -------------------------------------------------------------------------

  function handleBye(bye: Bye): void {
    if (state === "closed") return;
    state = state === "idle" || state === "open" ? "closing" : state;
    if (closeInfo === undefined) {
      const info: TunnelCloseInfo = { code: bye.code, reason: bye.reason, initiatedBy: "peer" };
      if (bye.retryAfterMs !== undefined) info.retryAfterMs = bye.retryAfterMs;
      closeInfo = info;
    }
    // Arm the grace period BEFORE any write: a synchronous close callback must
    // find the timer already owned by `finish`, never create one after it.
    startCloseTimer();
    if (!writeBye()) {
      // No room for the control frame (or the writer is dead): do not wait
      // out the grace period for a BYE that can never be sent.
      forceClose();
      return;
    }
    maybeEnd();
  }

  function dispatch(message: WireFrameMessage, bodyBytes: number): void {
    switch (message.type) {
      case MESSAGE_TYPE.PING:
        // Never answer into a closing stream: the `bye` may already be queued.
        if (state === "open" || state === "idle") {
          writeKernel(Pong.build({ ts: Date.now(), echo: message.ts }));
        }
        return;
      case MESSAGE_TYPE.PONG:
        return; // liveness only; lastInboundAt is already updated
      case MESSAGE_TYPE.BYE:
        handleBye(message);
        return;
      default: {
        // Domain plane: the kernel never filters by meaning.
        if (!inbound.push(message, bodyBytes + HEADER_BYTES)) {
          const reason = inbound.consumerGone ? "consumer_gone" : "inbound_overflow";
          close(1009, reason, { hard: true });
        }
      }
    }
  }

  // -------------------------------------------------------------------------
  // Socket hooks
  // -------------------------------------------------------------------------

  function onData(chunk: Uint8Array): void {
    if (state === "closed") return;
    // 0.10.4 T8: liveness follows inbound BYTES, not completed frames — a
    // peer mid-frame (a large frame trickled in chunks) is alive, and the
    // dead window must not kill it for not finishing a frame in time.
    lastInboundAt = Date.now();
    let frames: WireFrame[];
    try {
      frames = reader.push(chunk);
    } catch (err) {
      failInbound(err);
      return;
    }
    for (const frame of frames) {
      if (isClosed()) return;
      let message: WireFrameMessage;
      try {
        message = decodeFrame(frame);
      } catch (err) {
        failInbound(err);
        return;
      }
      dispatch(message, frame.body.length);
      // A `bye` (or a close from a handler) ends this chunk: frames after it
      // belong to no stream we are willing to read.
      if (state !== "open" && state !== "idle") return;
    }
  }

  function onDrain(): void {
    writer.drain();
    maybeEnd();
  }

  function onClose(hadError: boolean): void {
    if (state === "closed") return;
    if (closeInfo !== undefined) {
      finish(closeInfo);
      return;
    }
    finish({
      code: 1006,
      reason: "transport closed",
      initiatedBy: "transport",
      details: { hadError },
    });
  }

  function onError(err: Error): void {
    if (state === "closed") return;
    closeInfo ??= {
      code: 1006,
      reason: err.message,
      initiatedBy: "transport",
      details: { message: err.message },
    };
    forceClose();
  }

  const hooks: SocketHooks = { onData, onDrain, onClose, onError };

  // -------------------------------------------------------------------------
  // Public surface
  // -------------------------------------------------------------------------

  /**
   * (Re)arms the keepalive pair with the current values. Any existing
   * heartbeat/dead-window timers are cleared first, so a reconfigure never
   * doubles a ping interval or leaves a stale dead window running. Only an
   * `open` tunnel arms: `idle`/`closing`/`closed` stay disarmed (frames
   * after `bye`/FIN would be a protocol lie).
   */
  function armKeepaliveTimers(): void {
    if (heartbeatTimer !== undefined) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = undefined;
    }
    if (deadWindowTimer !== undefined) {
      clearInterval(deadWindowTimer);
      deadWindowTimer = undefined;
    }
    if (state !== "open") return;
    heartbeatTimer = setInterval(() => {
      if (state !== "open") return;
      writeKernel(Ping.build({ ts: Date.now() }));
    }, heartbeatMs);
    // Checked at least every deadWindowMs/3 so the window cannot overshoot far.
    deadWindowTimer = setInterval(
      () => {
        if (state !== "open") return;
        if (Date.now() - lastInboundAt > deadWindowMs) {
          close(4408, "dead window exceeded", { hard: true });
        }
      },
      Math.max(1, Math.floor(deadWindowMs / 3)),
    );
  }

  function start(): void {
    if (state !== "idle") return;
    state = "open";
    lastInboundAt = Date.now();
    armKeepaliveTimers();
  }

  function reconfigureTiming(timing: { heartbeatMs?: number; deadWindowMs?: number }): void {
    const nextHeartbeatMs =
      timing.heartbeatMs !== undefined
        ? positiveOption("heartbeatMs", timing.heartbeatMs)
        : heartbeatMs;
    const nextDeadWindowMs =
      timing.deadWindowMs !== undefined
        ? positiveOption("deadWindowMs", timing.deadWindowMs)
        : deadWindowMs;
    if (nextDeadWindowMs <= nextHeartbeatMs) {
      throw new RangeError(
        `deadWindowMs must be greater than heartbeatMs, got ${nextDeadWindowMs} <= ${nextHeartbeatMs}`,
      );
    }
    heartbeatMs = nextHeartbeatMs;
    deadWindowMs = nextDeadWindowMs;
    // Re-arm only while open; `lastInboundAt` is deliberately untouched so a
    // renegotiation cannot mask an already-stalled peer.
    if (state === "open") armKeepaliveTimers();
  }

  function send(message: WireMessage, encoded?: Uint8Array): boolean {
    if (state !== "open") return false;
    let bytes: Uint8Array;
    if (encoded !== undefined) {
      // SpeedUp Phase 1: the caller already encoded this exact message (e.g.
      // to measure the frame size before sending) — write its bytes instead
      // of encoding the same message a second time.
      bytes = encoded;
    } else {
      try {
        bytes = encodeWireMessage(message);
      } catch (err) {
        failEncode(err);
        return false;
      }
    }
    if (!writer.write(bytes)) {
      // A cap overflow is a slow consumer (1009); a dead socket is a transport
      // failure (1006) and must not be reported as "too large".
      failWrite();
      return false;
    }
    return true;
  }

  function listen(): AsyncIterable<WireMessage> {
    // Single consumer: the second call throws (InboundQueue contract). The
    // queue's iterator is not self-iterable, so it is handed back through a
    // one-method async-iterable facade for `for await`.
    const iterator = inbound[Symbol.asyncIterator]();
    return {
      [Symbol.asyncIterator]: () => iterator,
    };
  }

  function close(
    code: TunnelCloseCode,
    reason: string,
    opts?: { hard?: boolean; retryAfterMs?: number },
  ): void {
    if (state === "closed") return;
    // 1006 is "the transport died": it can never be a graceful close, so it
    // always terminates without a BYE.
    const hard = opts?.hard === true || code === 1006;

    if (state === "closing") {
      // A graceful close can still be escalated (overflow, protocol error,
      // emergency shutdown); a second graceful close is a no-op.
      if (hard) forceClose();
      return;
    }
    if (closeInfo !== undefined) {
      if (hard) forceClose();
      return;
    }

    const info: TunnelCloseInfo = { code, reason, initiatedBy: "local" };
    if (opts?.retryAfterMs !== undefined) info.retryAfterMs = opts.retryAfterMs;
    closeInfo = info;

    if (hard) {
      forceClose();
      return;
    }

    state = "closing";
    startCloseTimer();
    if (!writeBye()) {
      // The backlog has no room for the control frame: waiting for the grace
      // period would only delay the inevitable.
      forceClose();
      return;
    }
    maybeEnd();
  }

  const tunnel: Tunnel = {
    get state(): TunnelState {
      return state;
    },
    get lastActivityAt(): number {
      return lastInboundAt;
    },
    closed,
    start,
    send,
    listen,
    reconfigureTiming,
    close,
  };

  return { tunnel, hooks };
}
