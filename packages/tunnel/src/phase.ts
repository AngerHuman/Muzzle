/**
 * Shared read-loop helpers of the two host sides (`hub.ts` and `exclave.ts`)
 * — one implementation each for the copies that used to live in both files:
 *
 * - `closePhaseViolation`: the shared close shape when a peer sends a message
 *   outside the current phase (1002 + `phase_violation:<TYPE>@<phase>`);
 * - `runQuietly`: a host callback must never break the connection state
 *   machine — observational notifications are invoked inside a guard.
 *
 * Internal module (not in the package exports map): both host sides import it
 * relatively, so the phase-violation close shape cannot drift between them.
 */

import { MESSAGE_TYPE } from "@muzzle/wire";
import type { ProtocolPhase, Tunnel, WireMessageType } from "./types";

/**
 * The peer sent a message outside the current phase: the shared close shape of
 * the read loop (1002 + `phase_violation:<TYPE>@<phase>`).
 */
export function closePhaseViolation(
  tunnel: Tunnel,
  type: WireMessageType,
  phase: ProtocolPhase,
): void {
  tunnel.close(1002, `phase_violation:${MESSAGE_TYPE[type]}@${phase}`);
}

/**
 * Invokes a host callback inside a guard: observational only, the connection
 * state is already settled, so a throwing callback is swallowed.
 */
export function runQuietly(fn: (() => void) | undefined): void {
  try {
    fn?.();
  } catch {
    // Observational only; the session state is already settled.
  }
}
