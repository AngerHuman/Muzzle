import { sendFrame } from "./mailbox";
import { scheduleReconnect } from "./reconnect";
import type { SessionRuntime, SessionState } from "./types";

/** Default for the `welcomeTimeoutMs` watchdog (see `ExclaveSessionOptions`). */
export const DEFAULT_WELCOME_TIMEOUT_MS = 15_000;

/**
 * Watchdog for the current connect attempt: from dialing until the first
 * server bytes. Some failure modes are silent both ways — a hanging
 * `Bun.connect` or a TCP-established socket whose TLS handshake never
 * completes produce no error and no close — and would strand the session in
 * `connecting` forever. On expiry the attempt is detached (`connectGen`),
 * its socket is killed and the session retries with a clear log line.
 */
export function startWelcomeTimer(state: SessionState, runtime: SessionRuntime, gen: number): void {
  clearWelcomeTimer(state);
  if (state.stopped) return;

  state.welcomeTimer = setTimeout(() => {
    state.welcomeTimer = undefined;
    // A zombie check first: a newer attempt (or close) already owns the state.
    if (state.stopped || gen !== state.connectGen) return;

    state.connectGen += 1; // detach the stalled attempt's socket callbacks
    clearWelcomeTimer(state);
    const socket = state.socket;
    state.socket = undefined;
    state.writer?.reset();
    state.writer = undefined;
    state.endPending = false;
    state.lastError = undefined;
    state.pinMismatch = false;

    if (socket) {
      try {
        socket.terminate();
      } catch {
        // Already gone.
      }
    }

    runtime.log(
      `exclave channel stalled: no server response from ${runtime.host}:${runtime.tcpPort} ` +
        `within ${runtime.welcomeTimeoutMs}ms — the TLS handshake did not complete ` +
        `(wrong address, silent drop, or a server-side failure); retrying`,
    );
    scheduleReconnect(state, runtime, 1006);
  }, runtime.welcomeTimeoutMs);
}

export function clearWelcomeTimer(state: SessionState): void {
  if (state.welcomeTimer === undefined) return;
  clearTimeout(state.welcomeTimer);
  state.welcomeTimer = undefined;
}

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
