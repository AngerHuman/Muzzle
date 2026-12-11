import type { TunnelCloseInfo } from "@muzzle/tunnel";
import type { ReconnectPolicy } from "@muzzle/tunnel/exclave";
import {
  classifyClose,
  DUPLICATE_LIMIT,
  DUPLICATE_MESSAGE,
  parseStaleFromCloseReason,
  TERMINAL_MESSAGE,
} from "./close";

/** 1 s, doubling, capped at 30 s. */
export function createDefaultBackoff(): () => number {
  let delay = 1_000;
  return () => {
    const current = delay;
    delay = Math.min(delay * 2, 30_000);
    return current;
  };
}

/**
 * Fallback stale window for `4409` pacing: the v2 `welcome` advertises no
 * `sessionStaleMs`, so a session conflict that carries neither the explicit
 * wait nor the bye's `retryAfterMs` waits out this window instead.
 */
export const DEFAULT_STALE_WINDOW_MS = 60_000;

export interface ReconnectPolicyOptions {
  /** The transient backoff (the v1 `backoff` option). */
  backoff: () => number;
  /** Explicit `4409` wait; wins over everything the server carries. */
  staleDelayMs?: number;
  /**
   * Fires when a retry is scheduled: the close code, the chosen delay, and
   * whether the close was a planned peer shutdown (BYE 1000/1001) — for those
   * the façade keeps the session's state until the retry's outcome instead of
   * flapping through "backoff".
   */
  onRetry: (code: number, delayMs: number, gracefulPeer: boolean) => void;
  /** Fires when reconnect is forbidden: the terminal code and its log message. */
  onTerminal: (code: number, message: string) => void;
}

export interface ExclaveReconnectPolicy extends ReconnectPolicy {
  /** A fresh `welcome` resets the duplicate counter (v1 semantics). */
  resetDuplicates(): void;
}

/**
 * The v1 close-code policy as a v2 `ReconnectPolicy` (see `channel/close.ts`):
 *
 * - `4401`/`4402`/`4403` — terminal: bad/revoked client certificate or an
 *   untrusted server identity; one stderr line, no retry. A silent `1006`
 *   whose error text looks like a certificate failure counts as `4402` too.
 * - `4409` — another host holds the session; waits out the stale window +
 *   jitter, 3 consecutive conflicts → terminal ("duplicate binary").
 * - anything else (`4408`/`1001`/`1002`/`1006`/`1011`/…) — transient:
 *   reconnect with the host backoff.
 *
 * The policy is pure decision-making: the session state and the log lines
 * belong to the `onRetry`/`onTerminal` callbacks the façade supplies.
 */
export function createReconnectPolicy(options: ReconnectPolicyOptions): ExclaveReconnectPolicy {
  let duplicateCount = 0;
  let staleFromCloseMs: number | undefined;

  return {
    resetDuplicates(): void {
      duplicateCount = 0;
      staleFromCloseMs = undefined;
    },

    nextDelayMs(_attempt: number, lastClose: TunnelCloseInfo): number | null {
      const verdict = classifyClose(lastClose.code, lastClose.reason, false);

      if (verdict.action === "terminal") {
        options.onTerminal(
          verdict.terminalCode ?? lastClose.code,
          verdict.message ?? TERMINAL_MESSAGE,
        );
        return null;
      }

      // A planned restart/shutdown BYE: the peer is going away gracefully.
      // Paced like any transient close; the façade keeps the session's state
      // until the retry's outcome (see `onRetry`).
      if (
        lastClose.initiatedBy === "peer" &&
        (lastClose.code === 1000 || lastClose.code === 1001)
      ) {
        const gracefulDelay = options.backoff();
        options.onRetry(lastClose.code, gracefulDelay, true);
        return gracefulDelay;
      }

      if (verdict.action === "duplicate") {
        const reasonStale = parseStaleFromCloseReason(lastClose.reason);
        if (reasonStale !== undefined) staleFromCloseMs = reasonStale;
        duplicateCount += 1;

        if (duplicateCount >= DUPLICATE_LIMIT) {
          options.onTerminal(lastClose.code, DUPLICATE_MESSAGE);
          return null;
        }

        const delay = duplicateDelay(lastClose, staleFromCloseMs, options.staleDelayMs);
        options.onRetry(lastClose.code, delay, false);
        return delay;
      }

      const delay = options.backoff();
      options.onRetry(lastClose.code, delay, false);
      return delay;
    },
  };
}

/**
 * The `4409` pacing, in precedence order: the explicit host wait (verbatim),
 * then the stale window — carried by the close reason (`stale_ms=…`, the v1
 * form) or by the bye's `retryAfterMs` (the v2 carrier) — plus `500..750 ms`
 * of jitter, falling back to the default window; so two hosts holding the same
 * identity do not ping-pong on the same tick.
 */
export function duplicateDelay(
  lastClose: TunnelCloseInfo,
  staleFromCloseMs: number | undefined,
  staleDelayMs: number | undefined,
): number {
  if (staleDelayMs !== undefined) return staleDelayMs;
  // The stale window travels in the close reason (`stale_ms=…`, the v1 form)
  // or in the bye's `retryAfterMs` (the v2 carrier the hub fills with the
  // session stale window); both are paced with the same jitter.
  const staleMs = staleFromCloseMs ?? lastClose.retryAfterMs ?? DEFAULT_STALE_WINDOW_MS;
  return staleMs + 500 + Math.floor(Math.random() * 250);
}
