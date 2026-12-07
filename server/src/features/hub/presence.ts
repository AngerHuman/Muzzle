import type { Database } from "bun:sqlite";
import type { ExclavePresence, PresenceSource } from "../exclaves";
import { touchSession } from "../sessions";
import type { ExclaveConnection } from "./ports";
import type { SlotRegistry } from "./slot-registry";

/**
 * Presence is derived from the slot map: the slot is either held or free. The
 * same module owns the session-row heartbeat write, because presence and the
 * `sessions` row must never disagree about liveness.
 */
export class Presence implements PresenceSource {
  /** Last session-row write per connection; message frames are throttled to 1/s. */
  private readonly lastTouch = new Map<ExclaveConnection, number>();

  constructor(
    private readonly db: Database,
    private readonly slots: SlotRegistry,
  ) {}

  getPresence(exclaveId: string): ExclavePresence {
    const connection = this.slots.get(exclaveId);
    if (!connection) {
      return { connected: false, activeSessions: 0, lastSeenAt: null };
    }

    return {
      connected: true,
      activeSessions: 1,
      lastSeenAt: new Date(connection.lastActivity).toISOString(),
    };
  }

  connectedExclaveCount(): number {
    return this.slots.size;
  }

  /** Session-row writes are throttled to ≤1/s; `lastActivity` stays exact. */
  touch(connection: ExclaveConnection, now: number): void {
    const last = this.lastTouch.get(connection) ?? 0;
    if (now - last < 1_000) return;

    this.lastTouch.set(connection, now);
    touchSession(this.db, connection.sessionId, new Date(now).toISOString());
  }

  /** Drops the throttle bookkeeping for a connection that is leaving. */
  forget(connection: ExclaveConnection): void {
    this.lastTouch.delete(connection);
  }

  clear(): void {
    this.lastTouch.clear();
  }
}
