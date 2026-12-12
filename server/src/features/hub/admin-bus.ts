import type { Database } from "bun:sqlite";
import type { AdminEvent } from "@muzzle/protocol";
import { listExclaves } from "../exclaves";
import { matchesLogFilter, type OpLogRecord } from "../logs";
import { listSessions } from "../sessions";
import { getStats } from "../stats";
import {
  ADMIN_RESYNC_MIN_INTERVAL_MS,
  type AdminLogFilter,
  type AdminReqId,
  parseAdminRequest,
} from "./admin-requests";
import type { AdminChannel } from "./ports";
import type { Presence } from "./presence";

/**
 * Events larger than the admin WS frame cap are dropped by `broadcast`
 * (F63) instead of failing the send and evicting the channel. Matches the
 * transport's inbound `maxPayloadLength`.
 */
const ADMIN_EVENT_MAX_BYTES = 65_536;

/** Per-channel admin bookkeeping: liveness, the resync floor, the log tail. */
interface AdminState {
  lastActivity: number;
  /** Last accepted `resync`; a snapshot read must not become a SQL loop. */
  lastResyncAt: number;
  /** Active log tail filter; null when the channel never watched / unwatched. */
  logs: AdminLogFilter | null;
}

/**
 * Admin notification fan-out: subscribe/snapshot, the small request surface
 * (`resync`, `logs.watch`, `logs.unwatch`), the live log tail and liveness.
 * It owns no sockets — a failed write closes the port honestly.
 */
export class AdminBus {
  /** Admin channels keyed by identity; the value tracks liveness and rate. */
  private readonly adminChannels = new Map<AdminChannel, AdminState>();

  constructor(
    private readonly db: Database,
    private readonly presence: Presence,
  ) {}

  subscribe(channel: AdminChannel, reqId?: AdminReqId): void {
    this.adminChannels.set(channel, {
      lastActivity: Date.now(),
      lastResyncAt: 0,
      logs: null,
    });
    this.sendSnapshot(channel, reqId);
  }

  unsubscribe(channel: AdminChannel): void {
    this.adminChannels.delete(channel);
  }

  /** Any sign of life from an admin channel. */
  heartbeat(channel: AdminChannel): void {
    const state = this.adminChannels.get(channel);
    if (state) state.lastActivity = Date.now();
  }

  broadcast(payload: AdminEvent): void {
    // Size guard (F63): a frame the socket's send window cannot take whole
    // answers `false`, which would evict a healthy admin channel. Oversized
    // events are dropped with a log instead — the console re-reads state
    // over REST, so a dropped nudge costs a refresh, not the session.
    const bytes = Buffer.byteLength(JSON.stringify(payload), "utf8");
    if (bytes > ADMIN_EVENT_MAX_BYTES) {
      console.warn(
        `[admin] dropping oversized ${payload.type} event (${bytes} bytes > ${ADMIN_EVENT_MAX_BYTES})`,
      );
      return;
    }
    for (const [channel] of Array.from(this.adminChannels)) {
      if (!channel.send(payload)) this.evictChannel(channel);
    }
  }

  /**
   * Request frames from the admin transport. Parsing and bounds live in
   * `admin-requests.ts`; this is routing, state changes and honest errors.
   * Unknown types were already dropped by the parser (`null`) — they never
   * produce a reply and never re-arm a lost channel.
   *
   * The surface is three verbs: `resync` (a fresh snapshot floor), `logs.watch`
   * (a tail filter) and `logs.unwatch`. Pagination and session history are
   * REST reads, so no request here returns rows.
   */
  request(channel: AdminChannel, payload: Record<string, unknown>): void {
    const parsed = parseAdminRequest(payload);
    if (!parsed) return;

    // Nothing to stop on a dead channel: unwatch must not resurrect it with
    // a snapshot nobody consumes.
    if (parsed.ok && parsed.request.kind === "logs.unwatch") {
      const current = this.adminChannels.get(channel);
      if (current) current.logs = null;
      return;
    }

    let state = this.adminChannels.get(channel);
    if (!state) {
      // The transport forwards only frames from subscribed channels; a lost
      // state means an earlier failed send evicted this one. Re-arm: the
      // fresh snapshot carries this request's reqId, so it *is* the answer to
      // a `resync`. Any other recognized request is applied on the re-armed
      // state below — silence would strand the caller.
      const reqId = parsed.ok
        ? parsed.request.kind === "logs.unwatch"
          ? undefined
          : parsed.request.reqId
        : parsed.reqId;
      this.subscribe(channel, reqId);
      state = this.adminChannels.get(channel);
      if (!state) return;
      if (parsed.ok && parsed.request.kind === "resync") {
        state.lastResyncAt = Date.now();
        return;
      }
    }

    if (!parsed.ok) {
      this.respond(channel, {
        type: "admin.error",
        for: parsed.for,
        code: parsed.code,
        message: parsed.message,
        ...(parsed.reqId === undefined ? {} : { reqId: parsed.reqId }),
      });
      return;
    }

    switch (parsed.request.kind) {
      case "resync": {
        const now = Date.now();
        if (now - state.lastResyncAt < ADMIN_RESYNC_MIN_INTERVAL_MS) {
          this.respond(channel, {
            type: "admin.error",
            for: "resync",
            code: "rate_limited",
            message: "Too many resync requests. Slow down.",
            ...(parsed.request.reqId === undefined ? {} : { reqId: parsed.request.reqId }),
          });
          return;
        }
        state.lastResyncAt = now;
        this.sendSnapshot(channel, parsed.request.reqId);
        return;
      }
      case "logs.watch":
        // Fire-and-forget: the tail starts, no answer frame is owed. A filter
        // change replaces the previous one wholesale.
        state.logs = parsed.request.filter;
        return;
      case "logs.unwatch":
        state.logs = null;
        return;
    }
  }

  /** Live tail: one stored record to every channel whose filter matches. */
  broadcastLogEntry(entry: OpLogRecord): void {
    for (const [channel, state] of Array.from(this.adminChannels)) {
      const filter = state.logs;
      if (!filter || !matchesLogFilter(filter, entry)) continue;
      if (!channel.send({ type: "logs.entry", entry })) this.evictChannel(channel);
    }
  }

  pingAll(): void {
    for (const [channel] of Array.from(this.adminChannels)) {
      channel.ping();
    }
  }

  /** Closes admin channels that stopped showing signs of life. */
  sweep(now: number, timeoutMs: number): void {
    for (const [channel, state] of Array.from(this.adminChannels)) {
      if (now - state.lastActivity <= timeoutMs) continue;
      channel.close(4408, "heartbeat_timeout");
      this.adminChannels.delete(channel);
    }
  }

  shutdown(): void {
    const channels = Array.from(this.adminChannels.keys());
    this.adminChannels.clear();
    for (const channel of channels) channel.close(1001, "server_shutdown");
  }

  private sendSnapshot(channel: AdminChannel, reqId?: AdminReqId): void {
    const ok = channel.send({
      type: "snapshot",
      stats: getStats(this.db, this.presence.connectedExclaveCount()),
      exclaves: listExclaves(this.db, this.presence),
      sessions: listSessions(this.db, { limit: 100 }),
      ...(reqId === undefined ? {} : { reqId }),
    });
    if (!ok) this.evictChannel(channel);
  }

  /**
   * A request answer that never left is worse than silence elsewhere: the
   * consumer sits at "Loading…" with nothing to retry on. Same rule as the
   * broadcast path — a failed write closes the channel honestly.
   */
  private respond(channel: AdminChannel, payload: unknown): void {
    if (!channel.send(payload)) this.evictChannel(channel);
  }

  /**
   * A failed write means this feed is broken (gone socket or full window).
   * Forgetting the channel while leaving the socket open makes a zombie:
   * the transport keepalive keeps answering pings, the client stays
   * `live`, and every event after the failure is lost in silence. Close
   * honestly — the client degrades immediately and re-subscribes.
   */
  private evictChannel(channel: AdminChannel): void {
    this.adminChannels.delete(channel);
    channel.close(1001, "send_failed");
  }
}
