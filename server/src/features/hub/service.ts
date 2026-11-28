import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import { currentContext } from "../../core/context";
import {
  type ExclavePresence,
  getExclaveRecord,
  listExclaves,
  type PresenceSource,
  recordConflict,
} from "../exclaves";
import { insertOpLog } from "../logs";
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
import type {
  AdminChannel,
  AdminNotifications,
  AdmitDecision,
  ExclaveConnection,
  ExclaveOpsHandler,
  ExclaveTransportEvents,
} from "./ports";
import type { CloseReason } from "./types";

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
  /** Admin channels keyed by identity; the value is the last sign of life. */
  private readonly adminChannels = new Map<AdminChannel, number>();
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

  broadcast(payload: unknown): void {
    for (const [channel] of Array.from(this.adminChannels)) {
      if (!channel.send(payload)) this.adminChannels.delete(channel);
    }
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
        insertOpLog(this.db, {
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
      if (this.adminChannels.has(peer)) this.adminChannels.set(peer, now);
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
    this.adminChannels.set(channel, Date.now());
    this.sendSnapshot(channel);
  }

  unsubscribe(channel: AdminChannel): void {
    this.adminChannels.delete(channel);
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

    for (const [channel, lastActivity] of Array.from(this.adminChannels)) {
      if (now - lastActivity <= timeout) continue;
      channel.close(4408, "heartbeat_timeout");
      this.adminChannels.delete(channel);
    }
  }

  private sendSnapshot(channel: AdminChannel): void {
    channel.send({
      type: "snapshot",
      stats: getStats(this.db, this.connectedExclaveCount()),
      exclaves: listExclaves(this.db, this),
      sessions: listSessions(this.db, { limit: 100 }),
    });
  }
}
