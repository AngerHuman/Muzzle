import type { SessionState } from "./types";
import { sendFrame } from "./wire";

/** App-level ping keeps the server's `last_heartbeat_at` fresh. */
export function startPingTimer(state: SessionState, intervalMs: number): void {
  clearPingTimer(state);
  state.pingTimer = setInterval(() => {
    sendFrame(state, { type: "ping", ts: Date.now() });
  }, intervalMs);
}

export function clearPingTimer(state: SessionState): void {
  if (state.pingTimer === undefined) return;
  clearInterval(state.pingTimer);
  state.pingTimer = undefined;
}
