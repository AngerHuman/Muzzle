import { DUPLICATE_LIMIT, DUPLICATE_MESSAGE, parseStaleFromCloseReason } from "./close";
import { setState } from "./state";
import type { SessionRuntime, SessionState } from "./types";

/** 1 s, doubling, capped at 30 s. */
export function createDefaultBackoff(): () => number {
  let delay = 1_000;
  return () => {
    const current = delay;
    delay = Math.min(delay * 2, 30_000);
    return current;
  };
}

export function clearReconnectTimer(state: SessionState): void {
  if (state.reconnectTimer === undefined) return;
  clearTimeout(state.reconnectTimer);
  state.reconnectTimer = undefined;
}

/**
 * The `4409` retry paces itself on the stale window — advertised in `welcome`,
 * or carried by the bye reason when no welcome ever arrived — plus jitter, so
 * two hosts holding the same identity do not ping-pong on the same tick.
 */
export function duplicateDelay(state: SessionState, runtime: SessionRuntime): number {
  if (runtime.staleDelayMs !== undefined) return runtime.staleDelayMs;
  const staleMs = state.staleFromCloseMs ?? state.limits.sessionStaleMs;
  return staleMs + 500 + Math.floor(Math.random() * 250);
}

export function scheduleReconnect(
  state: SessionState,
  runtime: SessionRuntime,
  code: number,
  delayOverride?: number,
): void {
  if (state.stopped) return;
  const delay = delayOverride ?? runtime.backoff();
  setState(state, "backoff", code);
  runtime.log(`exclave channel closed (${code}); reconnecting in ${delay}ms`);
  state.reconnectTimer = setTimeout(() => {
    state.reconnectTimer = undefined;
    state.connect();
  }, delay);
}

/** A `4409`: count it, then wait out the stale window or give up for good. */
export function handleDuplicateClose(
  state: SessionState,
  runtime: SessionRuntime,
  code: number,
  reason: string,
): void {
  const reasonStale = parseStaleFromCloseReason(reason);
  if (reasonStale !== undefined) state.staleFromCloseMs = reasonStale;
  state.duplicateCount += 1;

  if (state.duplicateCount >= DUPLICATE_LIMIT) {
    setState(state, "terminal", code);
    runtime.log(DUPLICATE_MESSAGE);
    return;
  }

  scheduleReconnect(state, runtime, code, duplicateDelay(state, runtime));
}
