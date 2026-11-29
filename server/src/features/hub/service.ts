import type { Database } from "bun:sqlite";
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
import {
  insertOpLog,
  listOpLogsPage,
  matchesLogFilter,
  type OpLogFilter,
  type OpLogRecord,
} from "../logs";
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
  ADMIN_SESSIONS_LIMIT,
  parseAdminRequest,
  pruneWindow,
  windowExceeded,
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

/** Per-channel admin bookkeeping: liveness, the request rate window, logs. */
interface LogSubscription {
  filter: OpLogFilter;
  limit: number;
}

interface AdminState {
  lastActivity: number;
  /** Timestamps of recognized request frames inside the sliding window. */
  requests: number[];
  /** Active log tail subscription; null when the channel never subscribed. */
  logs: LogSubscription | null;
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

  broadcast(payload: unknown): void {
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
      const outcome = this.ops.handle(connection, payload);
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
        });
        this.broadcastLogEntry(record);
      } catch (error) {
        console.warn("[ops-log] failed to record op:", (error as Error).message);
      }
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

  subscribe(channel: AdminChannel): void {
    this.adminChannels.set(channel, {
      lastActivity: Date.now(),
      requests: [],
      logs: null,
    });
    this.sendSnapshot(channel);
  }

  unsubscribe(channel: AdminChannel): void {
    this.adminChannels.delete(channel);
  }

  /**
   * Request frames from the admin transport. Parsing and bounds live in
   * `admin-requests.ts`; this is routing, data reads and honest errors.
   * Unknown types were already dropped by the parser (`null`) — they neither
   * consume the rate window nor produce a reply.
   */
  request(channel: AdminChannel, payload: Record<string, unknown>): void {
    const parsed = parseAdminRequest(payload);
    // Unknown types were dropped by the parser: they neither re-arm a lost
    // channel nor consume the rate window (the docs promise re-subscribe
    // only for recognized requests).
    if (!parsed) return;

    let state = this.adminChannels.get(channel);
    if (!state) {
      // The transport forwards only frames from subscribed channels; a lost
      // state means an earlier failure evicted this one. Re-arm (the
      // subscribe sends its snapshot baseline) and then answer the request
      // normally — silence would strand the consumer that asked. For
      // `resync` the fresh baseline IS the answer: no duplicate snapshot.
      this.subscribe(channel);
      state = this.adminChannels.get(channel);
      if (!state) return;
      if (parsed.ok && parsed.request.kind === "resync") return;
    }

    // A plausible id on a rejected frame is echoed back so the client can
    // route the error to the consumer that asked (the guard matches by id).
    // Garbage longer than the id bound is not worth echoing.
    const echo =
      typeof payload.exclaveId === "string" && payload.exclaveId.length <= 128
        ? payload.exclaveId
        : undefined;
    const now = Date.now();
    state.requests = pruneWindow(state.requests, now);
    // Every recognized request consumes the window, valid or not: a buggy
    // client must not turn a UI loop into a SQLite loop.
    if (windowExceeded(state.requests)) {
      this.respond(channel, {
        type: "admin.error",
        for: String(payload.type),
        code: "rate_limited",
        message: "Too many admin requests. Slow down.",
        ...(echo === undefined ? {} : { exclaveId: echo }),
      });
      return;
    }
    state.requests.push(now);

    if (!parsed.ok) {
      this.respond(channel, {
        type: "admin.error",
        for: parsed.for,
        code: parsed.code,
        message: parsed.message,
        ...(echo === undefined ? {} : { exclaveId: echo }),
      });
      return;
    }

    switch (parsed.request.kind) {
      case "resync":
        this.sendSnapshot(channel);
        return;
      case "sessions.get": {
        const { exclaveId } = parsed.request;
        // The WS equivalent of the REST 404: "this exclave no longer exists"
        // must not masquerade as "no sessions recorded".
        if (!getExclaveRecord(this.db, exclaveId, this)) {
          this.respond(channel, {
            type: "admin.error",
            for: "sessions.get",
            code: "not_found",
            message: "Exclave not found.",
            exclaveId,
          });
          return;
        }
        this.respond(channel, {
          type: "sessions.snapshot",
          exclaveId,
          sessions: listSessions(this.db, { exclaveId, limit: ADMIN_SESSIONS_LIMIT }),
        });
        return;
      }
      case "logs.subscribe": {
        // Register the tail first, then read the page, in the same
        // synchronous turn: no insert can slip between them, so the page is
        // a seamless baseline for the live entries that follow. A filter
        // change replaces the subscription wholesale.
        state.logs = { filter: parsed.request.filter, limit: parsed.request.limit };
        this.sendLogPage(channel, state.logs);
        return;
      }
      case "logs.more": {
        if (!state.logs) {
          this.respond(channel, {
            type: "admin.error",
            for: "logs.more",
            code: "bad_request",
            message: "logs.more requires an active logs subscription.",
          });
          return;
        }
        this.sendLogPage(channel, state.logs, parsed.request.before, parsed.request.limit);
        return;
      }
      case "logs.unsubscribe":
        state.logs = null;
        return;
    }
  }

  /** One page of the ops log for a subscribed channel, newest first. */
  private sendLogPage(
    channel: AdminChannel,
    subscription: LogSubscription,
    before?: number,
    limitOverride?: number,
  ): void {
    const limit = limitOverride ?? subscription.limit;
    const page = listOpLogsPage(this.db, subscription.filter, { before, limit });
    const last = page.entries[page.entries.length - 1];
    // The filter rides along as identity: a page drafted for an older
    // subscription must not be applied under a newer filter's label, and
    // its cursor does not describe that table either. `before` echoes what
    // kind of answer this is: null = the baseline of a fresh subscription
    // (the client replaces its table — merging a baseline over old rows
    // would leave a silent gap where the disconnect lost entries),
    // a number = an older page (merged, never replaces).
    const ok = channel.send({
      type: "logs.page",
      filter: {
        exclaveId: subscription.filter.exclaveId ?? null,
        status: subscription.filter.status ?? null,
      },
      before: before ?? null,
      entries: page.entries,
      oldestId: page.entries.length > 0 ? (last?.id ?? null) : null,
      hasMore: page.hasMore,
    });
    if (!ok) this.evictChannel(channel);
  }

  /** Live tail: one stored record to every channel whose filter matches. */
  private broadcastLogEntry(entry: OpLogRecord): void {
    for (const [channel, state] of Array.from(this.adminChannels)) {
      const subscription = state.logs;
      if (!subscription || !matchesLogFilter(subscription.filter, entry)) continue;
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

  private sendSnapshot(channel: AdminChannel): void {
    const ok = channel.send({
      type: "snapshot",
      stats: getStats(this.db, this.connectedExclaveCount()),
      exclaves: listExclaves(this.db, this),
      sessions: listSessions(this.db, { limit: 100 }),
    });
    if (!ok) this.evictChannel(channel);
  }
}
