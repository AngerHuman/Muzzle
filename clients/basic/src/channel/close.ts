import { isWireCloseCode, type WireCloseCode } from "@muzzle/wire";
import type { CloseAction, CloseVerdict } from "./types";

/**
 * Close-code retry policy for the exclave channel (SSOT-10): the wire
 * vocabulary (`@muzzle/wire` WIRE_CLOSE_CODES) is the canonical code list,
 * and this table classifies EVERY wire code explicitly — the Record keying
 * makes a newly added wire code fail to compile here until its policy is
 * chosen, so no code can silently fall through a fallback again (the
 * pre-0.10.13 gap: 4410 existed in the wire vocabulary and the server mapped
 * it to `superseded`, while the client classified it only through the
 * catch-all).
 *
 * - `4401`/`4402`/`4403` — terminal: bad/revoked client certificate or an
 *   untrusted server identity; one stderr line, no retry. The set is the
 *   shared `TERMINAL_CLOSE_CODES` from `@muzzle/tunnel` (the contract test
 *   pins the table against it).
 * - `4409` — another host holds the session; waits out the stale window +
 *   jitter, 3 consecutive conflicts → terminal ("duplicate binary").
 * - `4410` — superseded: the hub displaced this STALE slot for a fresh
 *   challenger (slotPolicy `evict-old`). Transient BY DESIGN: the reconnect
 *   is answered `4409` (reject-new) while the challenger is fresh and is then
 *   paced by the duplicate path above, so two holders converge on one winner
 *   instead of ping-ponging; making 4410 terminal would brick a legitimately
 *   evicted client (e.g. after a suspend/resume) even when the challenger is
 *   gone. The server maps the same code to the `superseded` close reason.
 * - the RFC codes (`1000`/`1001`/`1002`/`1009`/`1011`) and `4408` —
 *   transient: reconnect with backoff (`4408` is the kernel dead-window
 *   liveness close, paced by the plain backoff, never by the 4409 stale
 *   window — the two windows are distinct values by design).
 *
 * (4402 via a real pin mismatch is handled by `classifyClose`, not the table.)
 */

export const TERMINAL_MESSAGE = "exclave rejected: client certificate invalid or revoked";
export const UNTRUSTED_SERVER_CODE = 4402;
export const UNTRUSTED_SERVER_MESSAGE =
  "exclave rejected server: TLS certificate pin check failed (possible MITM)";
export const DUPLICATE_LIMIT = 3;
export const DUPLICATE_MESSAGE =
  "this binary appears to be a duplicate; another host holds the session";

/**
 * The whole close-code policy in one table, exhaustive over the wire
 * vocabulary. Non-wire codes (1006 transport-local, unknown numbers) never
 * reach the table — `classifyClose` handles them in its documented fallback.
 */
export const CLOSE_POLICY: Record<WireCloseCode, { action: CloseAction; message?: string }> = {
  1000: { action: "transient" },
  1001: { action: "transient" },
  1002: { action: "transient" },
  1009: { action: "transient" },
  1011: { action: "transient" },
  4401: { action: "terminal", message: TERMINAL_MESSAGE },
  4402: { action: "terminal", message: UNTRUSTED_SERVER_MESSAGE },
  4403: { action: "terminal", message: TERMINAL_MESSAGE },
  4408: { action: "transient" },
  4409: { action: "duplicate" },
  4410: { action: "transient" },
};

/**
 * Single entry point for close classification: a pinned-cert mismatch is
 * always terminal 4402, otherwise the exhaustive table decides for wire
 * codes, and non-wire codes take the documented fallback below.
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
  if (isWireCloseCode(code)) {
    const entry = CLOSE_POLICY[code];
    return {
      action: entry.action,
      terminalCode: entry.action === "terminal" ? code : undefined,
      message: entry.message,
    };
  }
  // Documented fallback for codes outside the wire vocabulary: a silent 1006
  // whose error text looks like a certificate failure is treated as 4402 as
  // well; anything else (1006 transport death, an unknown future code) is
  // transient — reconnecting is the safe default for a transport-level drop,
  // and a future wire code gets its explicit policy the moment it joins
  // WIRE_CLOSE_CODES (the exhaustive table then fails to compile until
  // classified).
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
 * Compatibility adapter for silent 1006 closes whose error text indicates a
 * certificate/pin failure. The typed path is the tunnel's `ExclavePinError`,
 * which the exclave session already maps to close code 4402 — that flows
 * through the CLOSE_POLICY table above and never reaches this regex.
 *
 * This fallback exists for the residual case: a TLS handshake that fails with
 * a certificate error (e.g. self-signed chain, expired cert) without the
 * dialer classifying it as a pin mismatch. The dialer surfaces such failures
 * as a 1006 transport close whose `reason` carries the TLS error text.
 *
 * The boundary is deliberately narrow and tested (see close.test.ts):
 * - MATCHED (terminal 4402): "pin mismatch", "certificate", "self-signed"
 * - NOT matched (stay transient): ECONNRESET, socket hang up, EPIPE,
 *   handshake timeout/EOF, and any non-1006 close code regardless of message.
 *
 * This is message-text matching by necessity — the tunnel close info carries
 * only a string `reason` for non-pin-mismatch dial failures. It is a
 * compatibility adapter, not the primary classification path.
 */
export function isUntrustedServerError(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return /pin mismatch|certificate|self-signed/i.test(message);
}
