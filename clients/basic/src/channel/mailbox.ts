import { encodeFrame, frameTypeForPayload } from "@muzzle/protocol/frame";
import type { SessionState } from "./types";

/**
 * The outbound side of the channel: every frame leaves through the bounded
 * writer, so a short write is queued instead of dropped, and a FIN waits for
 * the backlog so it can never truncate the frame it follows.
 */

/** Writes one encoded frame through the bounded writer; false when it is gone. */
export function writeWire(state: SessionState, wire: Buffer): boolean {
  const writer = state.writer;
  if (!writer) return false;
  return writer.write(wire);
}

/**
 * Writes an already-encoded frame without re-serializing it. A stopped session
 * has no socket to write to, so the answer is false even while the closing bye
 * is still on its way out.
 */
export function sendWire(state: SessionState, wire: Buffer): boolean {
  if (state.stopped) return false;
  return writeWire(state, wire);
}

/** Sends a JSON payload as one binary frame; false when the socket is gone. */
export function sendFrame(state: SessionState, payload: unknown): boolean {
  return sendWire(state, encodeFrame(frameTypeForPayload(payload), payload));
}

/**
 * Hands the FIN to the socket — but only once the writer's backlog reached the
 * kernel: a FIN that overtakes the last frame truncates it and the peer drops
 * the rest of the stream.
 */
export function endSocket(state: SessionState): void {
  if (state.writer?.busy === true) {
    state.endPending = true;
    return;
  }
  state.endPending = false;
  const socket = state.socket;
  if (!socket) return;
  try {
    socket.end();
  } catch {
    // Already gone.
  }
}

/** The socket became writable again: flush the queue, then any deferred FIN. */
export function drainSocket(state: SessionState): void {
  state.writer?.drain();
  if (state.endPending && state.writer?.busy !== true) endSocket(state);
}

/**
 * Fans one parsed message out to the subscribers. A throwing subscriber must
 * not take the session down: the api owns its own errors, and ops fail by
 * timeout instead of by exception here.
 */
export function deliverMessage(state: SessionState, payload: Record<string, unknown>): void {
  for (const callback of state.messageCallbacks) {
    try {
      callback(payload);
    } catch {
      // Subscribers (the api) own their errors; ops fail by timeout.
    }
  }
}
