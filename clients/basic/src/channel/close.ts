import type { CloseAction, CloseVerdict } from "./types";

/**
 * Close-code retry policy for the exclave channel:
 *
 * - `4401`/`4402`/`4403` — terminal: bad/revoked client certificate or an
 *   untrusted server identity; one stderr line, no retry.
 * - `4409` — another host holds the session; waits out the stale window +
 *   jitter, 3 consecutive conflicts → terminal ("duplicate binary").
 * - anything else (`4408`/`1001`/`1002`/`1006`/`1011`/…) — transient:
 *   reconnect with backoff.
 */

export const TERMINAL_MESSAGE = "exclave rejected: client certificate invalid or revoked";
export const UNTRUSTED_SERVER_CODE = 4402;
export const UNTRUSTED_SERVER_MESSAGE =
  "exclave rejected server: TLS certificate pin check failed (possible MITM)";
export const DUPLICATE_LIMIT = 3;
export const DUPLICATE_MESSAGE =
  "this binary appears to be a duplicate; another host holds the session";

/**
 * The whole close-code policy in one table. 4401/4402/4403 are terminal,
 * 4409 means another host holds the session, everything else is transient.
 * (4402 via a real pin mismatch is handled by `classifyClose`, not the table.)
 */
export const CLOSE_POLICY: Record<number, { action: CloseAction; message?: string }> = {
  4401: { action: "terminal", message: TERMINAL_MESSAGE },
  4402: { action: "terminal", message: UNTRUSTED_SERVER_MESSAGE },
  4403: { action: "terminal", message: TERMINAL_MESSAGE },
  4409: { action: "duplicate" },
};

const STALE_MS_IN_REASON = /(?:^|;)stale_ms=(\d+)(?:;|$)/;
/** Upper bound for a close-reason stale window; anything larger falls back. */
export const MAX_CLOSE_REASON_STALE_MS = 86_400_000;

/**
 * Single entry point for close classification: a pinned-cert mismatch is
 * always terminal 4402, otherwise the table decides, and a silent 1006 whose
 * error text looks like a certificate failure is treated as 4402 as well.
 */
export function classifyClose(
  code: number,
  lastError: string | undefined,
  pinMismatch: boolean,
): CloseVerdict {
  if (pinMismatch) {
    return {
      action: "terminal",
      terminalCode: UNTRUSTED_SERVER_CODE,
      message: UNTRUSTED_SERVER_MESSAGE,
    };
  }
  const entry = Object.hasOwn(CLOSE_POLICY, code) ? CLOSE_POLICY[code] : undefined;
  if (entry) {
    return {
      action: entry.action,
      terminalCode: entry.action === "terminal" ? code : undefined,
      message: entry.message,
    };
  }
  if (code === 1006 && lastError !== undefined && isUntrustedServerError(lastError)) {
    return {
      action: "terminal",
      terminalCode: UNTRUSTED_SERVER_CODE,
      message: UNTRUSTED_SERVER_MESSAGE,
    };
  }
  return { action: "transient" };
}

/**
 * Only a real certificate/pin mismatch is terminal 4402. Generic network or
 * transient TLS errors (handshake resets, timeouts, resets mid-handshake)
 * must keep retrying, so they are deliberately NOT matched here.
 */
export function isUntrustedServerError(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return /pin mismatch|certificate|self-signed/i.test(message);
}

/**
 * Reads the additive `stale_ms` carried by the `4409` bye reason
 * (`session_conflict;stale_ms=<n>`).
 */
export function parseStaleFromCloseReason(reason: string): number | undefined {
  const match = STALE_MS_IN_REASON.exec(reason);
  if (!match) return undefined;

  const value = Number(match[1]);
  return Number.isInteger(value) && value >= 1 && value <= MAX_CLOSE_REASON_STALE_MS
    ? value
    : undefined;
}
