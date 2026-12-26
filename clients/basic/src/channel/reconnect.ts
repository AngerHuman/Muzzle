import type { TunnelCloseInfo } from "@muzzle/tunnel";
import type { ReconnectPolicy } from "@muzzle/tunnel/exclave";
import { classifyClose, DUPLICATE_LIMIT, DUPLICATE_MESSAGE, TERMINAL_MESSAGE } from "./close";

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
 *
 * This is duplicate-session pacing ONLY — it is deliberately distinct from
 * the kernel's `deadWindowMs` (the 4408 no-inbound liveness window, derived
 * from the negotiated heartbeat via `deriveDeadWindowMs` in `@muzzle/tunnel`).
 * The two values answer different questions ("another host holds my
 * session" vs "the peer stopped answering") and must never share one constant.
 */
export const DEFAULT_STALE_WINDOW_MS = 60_000;

export interface ReconnectPolicyOptions {
  /** The transient backoff between reconnect attempts. */
  backoff: () => number;
  /** Explicit `4409` wait; wins over everything the server carries. */
  staleDelayMs?: number;
  /** Fires when a retry is scheduled: the close code and the chosen delay. */
  onRetry: (code: number, delayMs: number) => void;
  /** Fires when reconnect is forbidden: the terminal code and its log message. */
  onTerminal: (code: number, message: string) => void;
}

export interface ExclaveReconnectPolicy extends ReconnectPolicy {
  /** A fresh `welcome` resets the duplicate counter. */
  resetDuplicates(): void;
}

/**
 * The close-code policy as a `ReconnectPolicy` (see `channel/close.ts`):
 *
 * - `4401`/`4402`/`4403` — terminal: bad/revoked client certificate or an
 *   untrusted server identity; one stderr line, no retry. A silent `1006`
 *   whose error text looks like a certificate failure counts as `4402` too.
 * - `4409` — another host holds the session; waits out the stale window +
 *   jitter, 3 consecutive conflicts → terminal ("duplicate binary").
 * - anything else (`4408`/`1000`/`1001`/`1002`/`1006`/`1011`/…) — transient:
 *   reconnect with the host backoff. `4408` here is the kernel dead-window
 *   liveness close (no inbound for `deadWindowMs`): it is paced by the plain
 *   backoff, never by the 4409 stale window above — the two windows are
 *   distinct values by design.
 *
 * The policy is pure decision-making: the session state and the log lines
 * belong to the `onRetry`/`onTerminal` callbacks the façade supplies.
 */
export function createReconnectPolicy(options: ReconnectPolicyOptions): ExclaveReconnectPolicy {
  let duplicateCount = 0;

  return {
    resetDuplicates(): void {
      duplicateCount = 0;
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

      if (verdict.action === "duplicate") {
        duplicateCount += 1;

        if (duplicateCount >= DUPLICATE_LIMIT) {
          options.onTerminal(lastClose.code, DUPLICATE_MESSAGE);
          return null;
        }

        const delay = duplicateDelay(lastClose, options.staleDelayMs);
        options.onRetry(lastClose.code, delay);
        return delay;
      }

      // Transient — including a planned restart/shutdown BYE (1000/1001),
      // which is paced like any other close.
      const delay = options.backoff();
      options.onRetry(lastClose.code, delay);
      return delay;
    },
  };
}

/**
 * The `4409` pacing, in precedence order: the explicit host wait (verbatim),
 * then the stale window — carried by the bye's `retryAfterMs`, which the v2
 * hub always fills with the session stale window — plus `500..750 ms` of
 * jitter, falling back to the default window; so two hosts holding the same
 * identity do not ping-pong on the same tick.
 */
export function duplicateDelay(
  lastClose: TunnelCloseInfo,
  staleDelayMs: number | undefined,
): number {
  if (staleDelayMs !== undefined) return staleDelayMs;
  const staleMs = lastClose.retryAfterMs ?? DEFAULT_STALE_WINDOW_MS;
  return staleMs + 500 + Math.floor(Math.random() * 250);
}
