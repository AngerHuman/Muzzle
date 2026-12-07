import type { ExclaveConnection } from "./ports";

/**
 * One live connection, the abort signal that outlives it for in-flight work,
 * and the generation that guards against late closes.
 */
interface SlotEntry {
  connection: ExclaveConnection;
  /**
   * Cancelled the moment the slot is released — evict, supersede, close or
   * shutdown. Anything that captured `signal(exclaveId)` learns the session is
   * gone instead of writing into a slot that no longer exists.
   */
  controller: AbortController;
}

/**
 * One live connection per exclave: the map is keyed by exclave id, so a second
 * connection for the same exclave is structurally impossible — `admit()`
 * either rejects the newcomer or displaces the existing entry first.
 */
export class SlotRegistry {
  private readonly exclaveConnections = new Map<string, SlotEntry>();

  get(exclaveId: string): ExclaveConnection | undefined {
    return this.exclaveConnections.get(exclaveId)?.connection;
  }

  /** The live connection, if this exact object still holds the exclave's slot. */
  slotHolder(conn: ExclaveConnection): ExclaveConnection | undefined {
    const connection = this.get(conn.identity.exclaveId);
    return connection === conn ? connection : undefined;
  }

  /**
   * The generation's abort signal, or undefined when the slot is free. Work
   * started for a slot holds this instead of the connection object.
   */
  signal(exclaveId: string): AbortSignal | undefined {
    return this.exclaveConnections.get(exclaveId)?.controller.signal;
  }

  /** Installs the connection as the exclave's live slot. */
  set(connection: ExclaveConnection): void {
    this.exclaveConnections.set(connection.identity.exclaveId, {
      connection,
      controller: new AbortController(),
    });
  }

  /** Removes (and aborts) the slot; returns the connection it held, if any. */
  delete(exclaveId: string): ExclaveConnection | undefined {
    const entry = this.exclaveConnections.get(exclaveId);
    if (!entry) return undefined;
    this.exclaveConnections.delete(exclaveId);
    entry.controller.abort();
    return entry.connection;
  }

  values(): ExclaveConnection[] {
    return Array.from(this.exclaveConnections.values(), (entry) => entry.connection);
  }

  get size(): number {
    return this.exclaveConnections.size;
  }

  /** Empties the registry; every released slot's signal is aborted. */
  clear(): ExclaveConnection[] {
    const connections = this.values();
    for (const exclaveId of Array.from(this.exclaveConnections.keys())) {
      this.exclaveConnections.get(exclaveId)?.controller.abort();
    }
    this.exclaveConnections.clear();
    return connections;
  }

  /**
   * Test seam: backdates the liveness of live connections so the stale-aware
   * takeover path can be exercised without waiting out the staleness window.
   */
  ageConnectionsForTest(ms: number): void {
    const lastActivity = Date.now() - ms;
    for (const connection of this.values()) {
      connection.lastActivity = lastActivity;
    }
  }
}
