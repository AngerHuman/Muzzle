/**
 * The kernel state machine of one connection (`idle → open → closing → closed`).
 *
 * `createTunnel` is symmetric and role-blind: both sides run the same code.
 * It owns framing (`WireFrameReader`), sequencing (`SeqTracker` in, a local
 * outbound counter out), the bounded writer, the bounded inbound queue, the
 * keepalive timers and the close policy. Kernel-plane frames (`ping`/`pong`/
 * `bye`) are produced and consumed here and never surface through `listen()`;
 * domain messages are opaque payload.
 *
 * The invariant that ties it together: `closed` resolves exactly once, on the
 * terminal transition into `"closed"`, and every timer is disarmed on that
 * transition.
 */

import type { Bye, WireFrame, WireMessage as WireFrameMessage } from "@muzzle/wire";
import {
  advanceSeq,
  decodeFrame,
  encodeWireMessage,
  HEADER_BYTES,
  isWireCloseCode,
  isWireError,
  SeqTracker,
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
import { BoundedWriter } from "./writer";

const DEFAULT_HEARTBEAT_MS = 15_000;
const DEFAULT_DEAD_WINDOW_MS = 45_000;
const DEFAULT_CLOSE_TIMEOUT_MS = 5_000;
const DEFAULT_INBOUND_QUEUE_BYTES = 8 * 1024 * 1024;

/**
 * Stand-in code for a `bye` when the requested close code cannot travel on the
 * wire: 1006 means "the transport died without a handshake" and is never sent.
 */
const WIRE_FALLBACK_CLOSE_CODE = 1000;

export function createTunnel(options: TunnelOptions): TunnelHandle {
  const socket = options.socket;
  const heartbeatMs = options.heartbeatMs ?? DEFAULT_HEARTBEAT_MS;
  const deadWindowMs = options.deadWindowMs ?? DEFAULT_DEAD_WINDOW_MS;
  const closeTimeoutMs = options.closeTimeoutMs ?? DEFAULT_CLOSE_TIMEOUT_MS;
  const inboundQueueBytes = options.inboundQueueBytes ?? DEFAULT_INBOUND_QUEUE_BYTES;

  const reader = new WireFrameReader();
  const inbound = new InboundQueue({ maxBytes: inboundQueueBytes });
  const seqTracker = new SeqTracker();

  let state: TunnelState = "idle";
  /** First write wins: local close, peer `bye` or transport error. */
  let closeInfo: TunnelCloseInfo | undefined;
  let byeWritten = false;
  let finSent = false;
  let nextOutSeq = 0;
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
    // Deferred so a write that overflows never re-enters the kernel while the
    // writer is mid-call; `send` closes synchronously on a `false` return.
    onOverflow: () => {
      queueMicrotask(() => {
        close(1009, "outbound_overflow", { hard: true });
      });
    },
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
    writer.reset();
    inbound.end();
    resolveClosed(info);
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

  /** Encodes + writes; the seq is consumed only when the writer accepts. */
  function writeOut(message: WireFrameMessage): boolean {
    let bytes: Uint8Array;
    try {
      bytes = encodeWireMessage(message, { seq: nextOutSeq });
    } catch {
      return false;
    }
    const ok = writer.write(bytes);
    if (ok) nextOutSeq = advanceSeq(nextOutSeq);
    return ok;
  }

  /** Writes the local `bye` once; false when the writer is gone or it failed. */
  function writeBye(): boolean {
    if (byeWritten) return true;
    const info = closeInfo;
    if (info === undefined) return false;
    const code = isWireCloseCode(info.code) ? info.code : WIRE_FALLBACK_CLOSE_CODE;
    const bye: Bye = { type: "bye", code, reason: info.reason };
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
    socket.end();
  }

  function startCloseTimer(): void {
    if (closeTimer !== undefined) return;
    closeTimer = setTimeout(() => {
      closeTimer = undefined;
      if (state === "closed") return;
      socket.terminate();
      finish(closeInfo ?? { code: 1000, reason: "close timeout", initiatedBy: "local" });
    }, closeTimeoutMs);
  }

  function failEncode(err: unknown): void {
    if (isWireError(err)) {
      close(wireErrorToCloseCode(err), err.code, { hard: true });
    } else {
      close(1011, err instanceof Error ? err.message : "encode failure", { hard: true });
    }
  }

  function failInbound(err: unknown): void {
    if (isWireError(err)) {
      close(wireErrorToCloseCode(err), err.code, { hard: true });
    } else {
      close(1011, err instanceof Error ? err.message : "decode failure", { hard: true });
    }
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
    if (!byeWritten) writeBye();
    // Arm the grace period BEFORE the FIN: a synchronous close callback must
    // find the timer already owned by `finish`, never create one after it.
    startCloseTimer();
    maybeEnd();
  }

  function dispatch(message: WireFrameMessage, bodyBytes: number): void {
    switch (message.type) {
      case "ping":
        // Never answer into a closing stream: the `bye` may already be queued.
        if (state === "open" || state === "idle") {
          writeOut({ type: "pong", ts: message.ts });
        }
        return;
      case "pong":
        return; // liveness only; lastInboundAt is already updated
      case "bye":
        handleBye(message);
        return;
      default: {
        // Domain plane: the kernel never filters by meaning.
        if (!inbound.push(message, bodyBytes + HEADER_BYTES)) {
          close(1009, "inbound_overflow", { hard: true });
        }
      }
    }
  }

  // -------------------------------------------------------------------------
  // Socket hooks
  // -------------------------------------------------------------------------

  function onData(chunk: Uint8Array): void {
    if (state === "closed") return;
    let frames: WireFrame[];
    try {
      frames = reader.push(chunk);
    } catch (err) {
      failInbound(err);
      return;
    }
    for (const frame of frames) {
      lastInboundAt = Date.now();
      if (isClosed()) return;
      try {
        seqTracker.accept(frame.seq);
      } catch (err) {
        failInbound(err);
        return;
      }
      let message: WireFrameMessage;
      try {
        message = decodeFrame(frame);
      } catch (err) {
        failInbound(err);
        return;
      }
      dispatch(message, frame.body.length);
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
    socket.terminate();
    finish(closeInfo);
  }

  const hooks: SocketHooks = { onData, onDrain, onClose, onError };

  // -------------------------------------------------------------------------
  // Public surface
  // -------------------------------------------------------------------------

  function start(): void {
    if (state !== "idle") return;
    state = "open";
    lastInboundAt = Date.now();
    heartbeatTimer = setInterval(() => {
      // Frames after `bye`/FIN would be a protocol lie: only ping while open.
      if (state !== "open") return;
      writeOut({ type: "ping", ts: Date.now() });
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

  function send(message: WireMessage): boolean {
    if (state !== "open") return false;
    let bytes: Uint8Array;
    try {
      bytes = encodeWireMessage(message, { seq: nextOutSeq });
    } catch (err) {
      failEncode(err);
      return false;
    }
    if (!writer.write(bytes)) {
      // A cap overflow is a slow consumer (1009); a dead socket is a transport
      // failure (1006) and must not be reported as "too large".
      if (writer.overflowed) {
        close(1009, "outbound_overflow", { hard: true });
      } else {
        close(1006, "socket gone", { hard: true });
      }
      return false;
    }
    nextOutSeq = advanceSeq(nextOutSeq);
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
    if (state === "closing" || state === "closed") return;
    if (closeInfo !== undefined) return; // idempotent: the first close wins
    const info: TunnelCloseInfo = { code, reason, initiatedBy: "local" };
    if (opts?.retryAfterMs !== undefined) info.retryAfterMs = opts.retryAfterMs;
    closeInfo = info;
    if (opts?.hard) {
      socket.terminate();
      finish(info);
      return;
    }
    state = "closing";
    writeBye();
    startCloseTimer();
    maybeEnd();
  }

  const tunnel: Tunnel = {
    get state(): TunnelState {
      return state;
    },
    closed,
    start,
    send,
    listen,
    close,
  };

  return { tunnel, hooks };
}
