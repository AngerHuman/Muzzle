import { FrameParser, WIRE_FRAME_CAP } from "@muzzle/protocol/frame";
import { DEFAULT_LIMITS } from "./limits";
import type { ExclaveSessionState, SessionState } from "./types";

/**
 * The blank mutable state for one session. The parser starts at the wire cap,
 * floored by three advertised op frames (a welcome is read before any limit
 * can be applied), and is created once per session.
 */
export function createSessionState(): SessionState {
  return {
    state: "connecting",
    sessionId: null,
    protocolVersion: null,
    capabilities: [],
    limits: { ...DEFAULT_LIMITS },
    duplicateCount: 0,
    staleFromCloseMs: undefined,
    stopped: false,
    socket: undefined,
    writer: undefined,
    endPending: false,
    connectGen: 0,
    welcomeTimer: undefined,
    receivedAny: false,
    pinMismatch: false,
    lastError: undefined,
    parser: new FrameParser(Math.max(WIRE_FRAME_CAP, DEFAULT_LIMITS.maxOpFrameBytes * 3)),
    byeCode: undefined,
    byeReason: "",
    pingTimer: undefined,
    reconnectTimer: undefined,
    connect: () => undefined,
    messageCallbacks: [],
    stateCallbacks: [],
  };
}

/** Applies a transition and fan-outs to subscribers; a defect cannot break retries. */
export function setState(state: SessionState, next: ExclaveSessionState, closeCode?: number): void {
  state.state = next;
  for (const callback of state.stateCallbacks) {
    try {
      callback({ state: next, closeCode });
    } catch {
      // A subscriber defect must not break the session's retry machinery.
    }
  }
}

/** Drops the writer and any deferred FIN belonging to the dead socket. */
export function clearWriter(state: SessionState): void {
  state.writer?.reset();
  state.writer = undefined;
  state.endPending = false;
}
