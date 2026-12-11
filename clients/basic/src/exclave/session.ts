/**
 * Stable entry point for the exclave channel (`docs/design/muzzle-tunnel.md`,
 * `muzzle-tcp-v2`). The implementation lives in `../channel/*` — one
 * responsibility per module — and this façade re-exports exactly the public
 * API every existing call site already imports from here.
 *
 * Close-code retry policy (see `channel/close.ts` and `channel/reconnect.ts`):
 * - `4401`/`4402`/`4403` — terminal: bad/revoked client certificate or an
 *   untrusted server identity; one stderr line, no retry.
 * - `4409` — another host holds the session; waits out the stale window +
 *   jitter, 3 consecutive conflicts → terminal ("duplicate binary").
 * - anything else (`4408`/`1001`/`1002`/`1006`/`1011`/…) — transient:
 *   reconnect with backoff.
 */

export { createExclaveSession } from "../channel/assemble";
export { parseStaleFromCloseReason } from "../channel/close";
export { createDefaultBackoff } from "../channel/reconnect";
export type {
  ExclaveIdentityOptions,
  ExclaveLimits,
  ExclaveOpAnswer,
  ExclaveSession,
  ExclaveSessionOptions,
  ExclaveSessionState,
  ExclaveSessionStateChange,
} from "../channel/types";
