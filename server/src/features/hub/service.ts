import type { Database } from "bun:sqlite";
import type { AdminEvent } from "@muzzle/protocol";
import type { ServerConfig } from "../../core/config";
import { currentContext } from "../../core/context";
import {
  type ExclavePresence,
  type ExclaveRecord,
  getExclaveRecord,
  listExclaves,
  type PresenceSource,
  recordConflict,
} from "../exclaves";
import { insertOpLog, matchesLogFilter, type OpLogRecord } from "../logs";
import {
  closeAllOpenSessions,
  closeOpenExclaveSessions,
  closeSession,
  createSession,
  getSessionRow,
  listSessions,
  toSessionRecord,
  touchSession,
} from "../sessions";
import { getStats } from "../stats";
import {
  ADMIN_RESYNC_MIN_INTERVAL_MS,
  type AdminLogFilter,
  type AdminReqId,
  parseAdminRequest,
} from "./admin-requests";
import type {
  AdminChannel,
  AdminNotifications,
  AdmitDecision,
  ExclaveConnection,
  ExclaveOpsHandler,
  ExclaveTransportEvents,
} from "./ports";
import type { CloseReason } from "./types";

/** Per-channel admin bookkeeping: liveness, the resync floor, the log tail. */
interface AdminState {
  lastActivity: number;
  /** Last accepted `resync`; a snapshot read must not become a SQL loop. */
  lastResyncAt: number;
  /** Active log tail filter; null when the channel never watched / unwatched. */
  logs: AdminLogFilter | null;
}

/**
 * The hub domain: slot arbitration (one live connection per exclave), session
 * rows, presence and admin events. Transport mechanics — sockets, auth, WS
 * close codes — live in the adapters that drive it; this class only sees the
 * port interfaces from `ports.ts`.
 */
export class Hub implements PresenceSource, ExclaveTransportEvents, AdminNotifications {
  /**
   * One live connection per exclave: the map is keyed by exclave id, so a
   * second connection for the same exclave is structurally impossible —
   * `admit()` either rejects the newcomer or displaces the existing entry
   * first.
   */
  private readonly exclaveConnections = new Map<string, ExclaveConnection>();
  /** Admin channels keyed by identity; the value tracks liveness and rate. */
  private readonly adminChannels = new Map<AdminChannel, AdminState>();
  /** Last session-row write per connection; message frames are throttled to 1/s. */
  private readonly lastTouch = new Map<ExclaveConnection, number>();
  private readonly heartbeatTimer: ReturnType<typeof setInterval>;
  private readonly sweepTimer: ReturnType<typeof setInterval>;

  constructor(
    private readonly db: Database,
    private readonly config: ServerConfig,
    private readonly ops?: ExclaveOpsHandler,
  ) {
    this.heartbeatTimer = setInterval(() => this.sendPings(), config.heartbeatIntervalMs);
    const sweepMs = Math.max(20, Math.min(15_000, Math.floor(config.sessionTimeoutMs / 3)));
    this.sweepTimer = setInterval(() => this.sweep(), sweepMs);
  }

  /** Presence is derived from the connection map: the slot is either held or free. */
  getPresence(exclaveId: string): ExclavePresence {
    const connection = this.exclaveConnections.get(exclaveId);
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
    return this.exclaveConnections.size;
  }

  revokeExclave(exclaveId: string): void {
    const record = getExclaveRecord(this.db, exclaveId, this);
    if (record) this.broadcast({ type: "exclave.revoked", exclave: record });

    const connection = this.exclaveConnections.get(exclaveId);
    if (connection) {
      connection.closeReason = "revoked";
      connection.close("revoked");
    }
  }

  /**
   * Hard delete: kick the live socket without broadcasting a `revoked` record
   * (the row is about to be gone, not revoked). The later `closed()` finds
   * no exclave row and stays silent — `exclaveDeleted` is the announcement.
   */
  evictExclave(exclaveId: string): void {
    const connection = this.exclaveConnections.get(exclaveId);
    if (connection) {
      // Free the slot right away: between the kick landing and the row
      // deletion a binary can reconnect, and a doomed exclave must not make
      // it pay a 4409 kick plus a durable conflict count. `closed()` later
      // no-ops via `slotHolder`; session rows die with the FK cascade.
      // `lastTouch` must be dropped here, not there — the late `closed()`
      // never reaches its cleanup for an evicted connection.
      connection.closeReason = "revoked";
      this.exclaveConnections.delete(exclaveId);
      this.lastTouch.delete(connection);
      connection.close("revoked");
    }
  }

  /** Build completed: announce the new row to every admin channel. */
  exclaveCreated(record: ExclaveRecord): void {
    this.broadcast({ type: "exclave.created", exclave: record });
  }

  /** Hard delete completed: the row is gone; nothing trustworthy remains. */
  exclaveDeleted(exclaveId: string): void {
    this.broadcast({ type: "exclave.deleted", exclaveId });
  }

  broadcast(payload: AdminEvent): void {
    for (const [channel] of Array.from(this.adminChannels)) {
      if (!channel.send(payload)) this.evictChannel(channel);
    }
  }

  /**
   * A request answer that never left is worse than silence elsewhere: the
   * consumer sits at "Loading…" with nothing to retry on. Same rule as the
   * broadcast path — a failed write closes the channel honestly, and the
   * client reconnects and re-asks.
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

  shutdown(): void {
    clearInterval(this.heartbeatTimer);
    clearInterval(this.sweepTimer);
    closeAllOpenSessions(this.db, "server_shutdown");

    const exclaves = Array.from(this.exclaveConnections.values());
    const admins = Array.from(this.adminChannels.keys());
    this.exclaveConnections.clear();
    this.adminChannels.clear();
    this.lastTouch.clear();

    for (const connection of exclaves) {
      connection.close("server_shutdown");
    }
    for (const channel of admins) channel.close(1001, "server_shutdown");
  }

  admit(conn: ExclaveConnection): AdmitDecision {
    const { exclaveId, remoteAddr, userAgent } = conn.identity;
    const now = Date.now();
    const live = this.exclaveConnections.get(exclaveId);

    if (live && now - live.lastActivity < this.config.sessionStaleMs) {
      this.rejectConflictingConnection(conn, now);
      return { type: "conflict" };
    }

    if (live) this.supersede(live);

    let sessionId: string | undefined;
    try {
      // Guard: an open session row with no live connection (a leftover the
      // startup reconcile should have closed) must not linger behind the newcomer.
      closeOpenExclaveSessions(this.db, exclaveId, "server_restart");

      const session = createSession(this.db, { exclaveId, remoteAddr, userAgent });
      sessionId = session.id;
      conn.sessionId = session.id;
      conn.lastActivity = now;
      this.exclaveConnections.set(exclaveId, conn);

      const descriptor = this.ops?.describe();
      conn.send({
        type: "welcome",
        sessionId: session.id,
        exclaveId,
        serverTime: new Date(now).toISOString(),
        heartbeatIntervalMs: this.config.heartbeatIntervalMs,
        ...(descriptor
          ? {
              protocolVersion: descriptor.protocolVersion,
              limits: descriptor.limits,
              capabilities: [...descriptor.capabilities],
            }
          : {}),
      });

      const exclaveRecord = getExclaveRecord(this.db, exclaveId, this);
      if (exclaveRecord) {
        this.broadcast({
          type: "exclave.connected",
          exclave: exclaveRecord,
          session: toSessionRecord(session),
        });
      }
    } catch {
      if (sessionId) closeSession(this.db, sessionId, "error");
      conn.close("error");
    }

    return { type: "accept" };
  }

  message(conn: ExclaveConnection, payload: Record<string, unknown>): void {
    const connection = this.slotHolder(conn);
    if (!connection) return;

    const now = Date.now();
    connection.lastActivity = now;
    this.touch(connection, now);

    if (payload.type === "ping") {
      connection.send({
        type: "pong",
        ts: typeof payload.ts === "number" ? payload.ts : null,
        serverTime: new Date(now).toISOString(),
      });
      return;
    }

    if (payload.type === "op" && this.ops) {
      const startedAt = performance.now();
      const ts = new Date(now).toISOString();
      const recordOp = (outcome: {
        status: "ok" | "err";
        errorCode: string | null;
        sourceId?: string;
      }) => {
        try {
          const record = insertOpLog(this.db, {
            ts,
            exclaveId: connection.identity.exclaveId,
            sessionId: connection.sessionId,
            opId:
              typeof payload.opId === "number" && Number.isSafeInteger(payload.opId)
                ? payload.opId
                : null,
            method: typeof payload.method === "string" ? payload.method : null,
            params: payload.params ?? null,
            status: outcome.status,
            errorCode: outcome.errorCode,
            durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
            sourceId: outcome.sourceId ?? null,
          });
          this.broadcastLogEntry(record);
        } catch (error) {
          console.warn("[ops-log] failed to record op:", (error as Error).message);
        }
      };

      void this.ops
        .handle(connection, payload)
        .then(recordOp)
        .catch(() => recordOp({ status: "err", errorCode: "server_error" }));
      return;
    }
    // Unknown payload types are ignored (deny-by-default), and the ops path
    // never closes the socket: only the frozen CloseReason table does that.
  }

  /** Frame-size errors are protocol frames, so the ops handler builds them. */
  oversize(conn: ExclaveConnection, bytes: number): void {
    const connection = this.slotHolder(conn);
    if (!connection) return;
    this.ops?.oversize(connection, bytes);
  }

  /** Any sign of life keeps the slot (and its session row) fresh. */
  heartbeat(peer: ExclaveConnection | AdminChannel): void {
    const now = Date.now();

    if (!("identity" in peer)) {
      const state = this.adminChannels.get(peer);
      if (state) state.lastActivity = now;
      return;
    }

    const connection = this.slotHolder(peer);
    if (!connection) return;
    connection.lastActivity = now;
    this.touch(connection, now);
  }

  closed(conn: ExclaveConnection, reason: CloseReason): void {
    const connection = this.slotHolder(conn);
    if (!connection) return;

    this.exclaveConnections.delete(connection.identity.exclaveId);
    this.lastTouch.delete(connection);
    this.finishDisconnection(connection.identity.exclaveId, connection.sessionId, reason);
  }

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
  private broadcastLogEntry(entry: OpLogRecord): void {
    for (const [channel, state] of Array.from(this.adminChannels)) {
      const filter = state.logs;
      if (!filter || !matchesLogFilter(filter, entry)) continue;
      if (!channel.send({ type: "logs.entry", entry })) this.evictChannel(channel);
    }
  }

  /**
   * Test seam: backdates the liveness of live exclave connections so the
   * stale-aware takeover path can be exercised without waiting out the
   * staleness window.
   */
  ageConnectionsForTest(ms: number): void {
    const lastActivity = Date.now() - ms;
    for (const connection of this.exclaveConnections.values()) {
      connection.lastActivity = lastActivity;
    }
  }

  /**
   * Domain invariant "one active session per exclave": a second connection
   * while a fresh one is live is an incident. Count it, tell the admins and
   * reject the newcomer; the live session keeps working untouched. The
   * adapter translates the decision into close `4409`.
   */
  private rejectConflictingConnection(conn: ExclaveConnection, now: number): void {
    const occurredAt = new Date(now).toISOString();
    recordConflict(this.db, conn.identity.exclaveId, occurredAt);

    const record = getExclaveRecord(this.db, conn.identity.exclaveId, this);
    if (record) {
      this.broadcast({
        type: "session.conflict",
        exclave: record,
        remoteAddr: conn.identity.remoteAddr,
        occurredAt,
      });
    }

    const requestId = currentContext()?.requestId;
    console.warn(
      `[muzzle-server] session conflict${requestId ? ` req=${requestId}` : ""}:` +
        ` exclave ${conn.identity.exclaveId} rejected a connection` +
        ` from ${conn.identity.remoteAddr ?? "unknown"} while its session is active`,
    );
  }

  /** Stale-aware takeover: displace the silent connection so the newcomer connects. */
  private supersede(connection: ExclaveConnection): void {
    connection.closeReason = "superseded";
    this.exclaveConnections.delete(connection.identity.exclaveId);
    this.lastTouch.delete(connection);
    connection.close("superseded");
    this.finishDisconnection(connection.identity.exclaveId, connection.sessionId, "superseded");
  }

  /** Session-row writes are throttled to ≤1/s; `lastActivity` stays exact. */
  private touch(connection: ExclaveConnection, now: number): void {
    const last = this.lastTouch.get(connection) ?? 0;
    if (now - last < 1_000) return;

    this.lastTouch.set(connection, now);
    touchSession(this.db, connection.sessionId, new Date(now).toISOString());
  }

  /** The live connection, if this exact object still holds the exclave's slot. */
  private slotHolder(conn: ExclaveConnection): ExclaveConnection | undefined {
    const connection = this.exclaveConnections.get(conn.identity.exclaveId);
    return connection === conn ? connection : undefined;
  }

  /** Closes the session row and shows the displacement to admin channels. */
  private finishDisconnection(exclaveId: string, sessionId: string, reason: CloseReason): void {
    closeSession(this.db, sessionId, reason);

    const exclave = getExclaveRecord(this.db, exclaveId, this);
    const session = getSessionRow(this.db, sessionId);
    if (!exclave || !session) return;

    this.broadcast({
      type: "exclave.disconnected",
      exclave,
      session: toSessionRecord(session),
    });
  }

  private sendPings(): void {
    for (const connection of Array.from(this.exclaveConnections.values())) {
      connection.ping();
    }
    for (const [channel] of Array.from(this.adminChannels)) {
      channel.ping();
    }
  }

  private sweep(): void {
    const now = Date.now();
    const timeout = this.config.sessionTimeoutMs;

    for (const connection of Array.from(this.exclaveConnections.values())) {
      if (now - connection.lastActivity <= timeout) continue;
      connection.closeReason = "heartbeat_timeout";
      connection.close("heartbeat_timeout");
    }

    for (const [channel, state] of Array.from(this.adminChannels)) {
      if (now - state.lastActivity <= timeout) continue;
      channel.close(4408, "heartbeat_timeout");
      this.adminChannels.delete(channel);
    }
  }

  private sendSnapshot(channel: AdminChannel, reqId?: AdminReqId): void {
    const ok = channel.send({
      type: "snapshot",
      stats: getStats(this.db, this.connectedExclaveCount()),
      exclaves: listExclaves(this.db, this),
      sessions: listSessions(this.db, { limit: 100 }),
      ...(reqId === undefined ? {} : { reqId }),
    });
    if (!ok) this.evictChannel(channel);
  }
}
