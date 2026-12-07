import type { ServerConfig } from "../../core/config";
import type { AdminBus } from "./admin-bus";
import type { SlotRegistry } from "./slot-registry";

/**
 * Hub housekeeping: periodic pings keep NAT mappings and idle slots fresh; a
 * sweep closes half-open sockets and stale admin channels so the close paths
 * run now instead of when the OS reaps the FIN.
 */
export class Heartbeat {
  private readonly heartbeatTimer: ReturnType<typeof setInterval>;
  private readonly sweepTimer: ReturnType<typeof setInterval>;

  constructor(
    private readonly config: ServerConfig,
    private readonly slots: SlotRegistry,
    private readonly adminBus: AdminBus,
  ) {
    this.heartbeatTimer = setInterval(() => this.sendPings(), config.heartbeatIntervalMs);
    const sweepMs = Math.max(20, Math.min(15_000, Math.floor(config.sessionTimeoutMs / 3)));
    this.sweepTimer = setInterval(() => this.sweep(), sweepMs);
  }

  stop(): void {
    clearInterval(this.heartbeatTimer);
    clearInterval(this.sweepTimer);
  }

  /** Transport keepalive for every live slot and every admin channel. */
  private sendPings(): void {
    for (const connection of this.slots.values()) {
      connection.ping();
    }
    this.adminBus.pingAll();
  }

  private sweep(): void {
    const now = Date.now();
    const timeout = this.config.sessionTimeoutMs;

    for (const connection of this.slots.values()) {
      if (now - connection.lastActivity <= timeout) continue;
      connection.closeReason = "heartbeat_timeout";
      connection.close("heartbeat_timeout");
    }

    this.adminBus.sweep(now, timeout);
  }
}
