import type { Database } from "bun:sqlite";
import { getNextGrantExpiry, scrubExpiredGrants } from "./repository";

/**
 * `setTimeout`'s 32-bit signed maximum (~24.8 days). A deadline further out
 * would overflow the timer, which fires immediately: a hot loop of re-arms.
 * Clamped, the deadline simply waits one range and re-arms on the remainder.
 */
const TIMER_MAX_DELAY_MS = 2_147_483_647;

/**
 * The active expiry half of the sudo lifecycle: one `setTimeout` per arm,
 * re-armed on the nearest un-swept grant deadline. Every fire sweeps the
 * expired grant blobs (`scrubExpiredGrants`) and re-arms on the next one, so
 * an idle server holds a single unref'd timer and runs zero background
 * queries between deadlines.
 */

/** Arms and disarms the coordinator's single expiry timer. */
export interface ExpiryCoordinator {
  arm(): void;
  stop(): void;
}

/**
 * The expiry coordinator over one database. `now` is injectable for tests;
 * the production default is the real clock. `arm()` clears any previous
 * timer first, so repeated arms are idempotent, and `stop()` on an idle
 * coordinator is a no-op. `stop()` is final: a later `arm()` (a sudo op
 * still draining during shutdown) does nothing, so no timer can outlive the
 * database that closes behind the shutdown.
 */
export function createExpiryCoordinator(deps: {
  db: Database;
  now?: () => Date;
}): ExpiryCoordinator {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let stopped = false;

  const coordinator: ExpiryCoordinator = {
    arm() {
      if (stopped) return;
      if (timer !== undefined) clearTimeout(timer);
      timer = undefined;

      const currentDate = (deps.now ?? (() => new Date()))();
      const nowIso = currentDate.toISOString();
      scrubExpiredGrants(deps.db, nowIso);

      const nextGrantExpiry = getNextGrantExpiry(deps.db, nowIso);
      if (nextGrantExpiry === null) return;

      const delay = Math.max(0, Date.parse(nextGrantExpiry) - currentDate.getTime());
      timer = setTimeout(() => coordinator.arm(), Math.min(delay, TIMER_MAX_DELAY_MS));
      timer.unref?.();
    },
    stop() {
      stopped = true;
      if (timer !== undefined) clearTimeout(timer);
      timer = undefined;
    },
  };

  return coordinator;
}
