import type { TunnelCloseCode } from "@muzzle/tunnel";
import type { WireCloseCode } from "@muzzle/wire";
import type { CloseReason } from "./types";

/**
 * The frozen `CloseReason` table mapped onto wire close codes — the single
 * source for both directions: the exclave TCP transport closes tunnels with
 * these codes, and the tunnel-ports translation maps an observed code back onto
 * the reason vocabulary. One table, one reverse map, next to `CloseReason`.
 *
 * Every code is typed `WireCloseCode` (SSOT-10): the server only ever sends
 * codes from the canonical `@muzzle/wire` vocabulary (1006 is
 * transport-local and never goes on the wire), so a reason mapped to a
 * non-vocabulary code fails to compile. The contract test
 * (server/test/close-code-contract.test.ts) re-checks membership at runtime
 * and round-trips every reason through `closeReasonFor`.
 */
export const CLOSE_CODES: Record<CloseReason, { code: WireCloseCode; reason: string }> = {
  exclave_closed: { code: 1000, reason: "exclave_closed" },
  error: { code: 1011, reason: "session_failed" },
  heartbeat_timeout: { code: 4408, reason: "heartbeat_timeout" },
  revoked: { code: 4403, reason: "revoked" },
  // Reconcile-only reason: no socket is ever closed with it, but the record
  // must stay exhaustive over CloseReason.
  server_restart: { code: 1001, reason: "server_restart" },
  server_shutdown: { code: 1001, reason: "server_shutdown" },
  superseded: { code: 4410, reason: "superseded" },
};

/**
 * The observed close code/reason back to the frozen `CloseReason` vocabulary.
 *
 * The mapping is explicit for the codes with their own reason; every other
 * observed code — the RFC codes without a distinct hub reason (1002/1009),
 * the client-side identity codes the hub never sends (4401/4402), the
 * duplicate-challenger code (4409) and the transport-local 1006 — falls to
 * the documented default `exclave_closed` (a plain close of the exclave's
 * tunnel). The contract test pins the classification of every wire code.
 */
export function closeReasonFor(code: TunnelCloseCode, reason: string): CloseReason {
  switch (code) {
    case 4403:
      return "revoked";
    case 4408:
      return "heartbeat_timeout";
    case 4410:
      return "superseded";
    case 1011:
      return "error";
    // 1001 is shared by a planned restart and a shutdown; the BYE reason is
    // the only thing that separates them.
    case 1001:
      return reason === "server_restart" ? "server_restart" : "server_shutdown";
    case 1000:
      // A drained tunnel settles with the kernel's own BYE reasons, and a
      // DRAIN only ever comes from the hub server's own drain (the shutdown
      // path), so both map back onto the shutdown reason instead of a plain
      // exclave close.
      return reason === "drained" || reason === "drain deadline"
        ? "server_shutdown"
        : "exclave_closed";
    default:
      return "exclave_closed";
  }
}
