import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import { currentContext } from "../../core/context";
import {
  type EnclavePresence,
  getEnclaveRecord,
  listEnclaves,
  type PresenceSource,
  recordConflict,
} from "../enclaves";
import type { SecretRecord } from "../secrets";
import {
  closeAllOpenSessions,
  closeOpenEnclaveSessions,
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
  EnclaveConnection,
  EnclaveOpsHandler,
  EnclaveTransportEvents,
} from "./ports";
import { ENCLAVE_OPS_CAPABILITIES, ENCLAVE_PROTOCOL_VERSION } from "./ports";
import type { CloseReason } from "./types";

/**
 * The hub domain: slot arbitration (one live connection per enclave), session
 * rows, presence and admin events. Transport mechanics — sockets, auth, WS
 * close codes — live in the adapters that drive it; this class only sees the
 * port interfaces from `ports.ts`.
 */
export class Hub implements PresenceSource, EnclaveTransportEvents, AdminNotifications {
  /**
   * One live connection per enclave: the map is keyed by enclave id, so a
   * second connection for the same enclave is structurally impossible —
   * `admit()` either rejects the newcomer or displaces the existing entry
   * first.
   */
  private readonly enclaveConnections = new Map<string, EnclaveConnection>();
  /** Admin channels keyed by identity; the value is the last sign of life. */
  private readonly adminChannels = new Map<AdminChannel, number>();
  /** Last session-row write per connection; message frames are throttled to 1/s. */
  private readonly lastTouch = new Map<EnclaveConnection, number>();
  private readonly heartbeatTimer: ReturnType<typeof setInterval>;
  private readonly sweepTimer: ReturnType<typeof setInterval>;

  constructor(
    private readonly db: Database,
    private readonly config: ServerConfig,
    private readonly ops?: EnclaveOpsHandler,
  ) {
    this.heartbeatTimer = setInterval(() => this.sendPings(), config.heartbeatIntervalMs);
    const sweepMs = Math.max(20, Math.min(15_000, Math.floor(config.sessionTimeoutMs / 3)));
    this.sweepTimer = setInterval(() => this.sweep(), sweepMs);
  }

  /** Presence is derived from the connection map: the slot is either held or free. */
  getPresence(enclaveId: string): EnclavePresence {
    const connection = this.enclaveConnections.get(enclaveId);
    if (!connection) {
      return { connected: false, activeSessions: 0, lastSeenAt: null };
    }

    return {
      connected: true,
      activeSessions: 1,
      lastSeenAt: new Date(connection.lastActivity).toISOString(),
    };
  }

  connectedEnclaveCount(): number {
    return this.enclaveConnections.size;
  }

  revokeEnclave(enclaveId: string): void {
    const record = getEnclaveRecord(this.db, enclaveId, this);
    if (record) this.broadcast({ type: "enclave.revoked", enclave: record });

    const connection = this.enclaveConnections.get(enclaveId);
    if (connection) {
      connection.closeReason = "revoked";
      connection.close("revoked");
    }
  }

  broadcastSecret(
    type: "secret.created" | "secret.updated" | "secret.deleted",
    secret: SecretRecord,
  ): void {
    this.broadcast({ type, secret });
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

    const enclaves = Array.from(this.enclaveConnections.values());
    const admins = Array.from(this.adminChannels.keys());
    this.enclaveConnections.clear();
    this.adminChannels.clear();
    this.lastTouch.clear();

    for (const connection of enclaves) {
      connection.close("server_shutdown");
    }
    for (const channel of admins) channel.close(1001, "server_shutdown");
  }

  admit(conn: EnclaveConnection): AdmitDecision {
    const { enclaveId, remoteAddr, userAgent } = conn.identity;
    const now = Date.now();
    const live = this.enclaveConnections.get(enclaveId);

    if (live && now - live.lastActivity < this.config.sessionStaleMs) {
      this.rejectConflictingConnection(conn, now);
      return { type: "conflict" };
    }

    if (live) this.supersede(live);

    let sessionId: string | undefined;
    try {
      // Guard: an open session row with no live connection (a leftover the
      // startup reconcile should have closed) must not linger behind the newcomer.
      closeOpenEnclaveSessions(this.db, enclaveId, "server_restart");

      const session = createSession(this.db, { enclaveId, remoteAddr, userAgent });
      sessionId = session.id;
      conn.sessionId = session.id;
      conn.lastActivity = now;
      this.enclaveConnections.set(enclaveId, conn);

      conn.send({
        type: "welcome",
        sessionId: session.id,
        enclaveId,
        serverTime: new Date(now).toISOString(),
        heartbeatIntervalMs: this.config.heartbeatIntervalMs,
        protocolVersion: ENCLAVE_PROTOCOL_VERSION,
        limits: {
          maxOpFrameBytes: this.config.opsFrameBytes,
          maxConcurrentOps: this.config.opsMaxConcurrent,
          opsPerWindow: this.config.opsLimit,
          windowMs: this.config.opsWindowMs,
          sessionStaleMs: this.config.sessionStaleMs,
        },
        capabilities: [...ENCLAVE_OPS_CAPABILITIES],
      });

      const enclaveRecord = getEnclaveRecord(this.db, enclaveId, this);
      if (enclaveRecord) {
        this.broadcast({
          type: "enclave.connected",
          enclave: enclaveRecord,
          session: toSessionRecord(session),
        });
      }
    } catch {
      if (sessionId) closeSession(this.db, sessionId, "error");
      conn.close("error");
    }

    return { type: "accept" };
  }

  message(conn: EnclaveConnection, payload: Record<string, unknown>): void {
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
      this.ops.handle(connection, payload);
      return;
    }
    // Unknown payload types are ignored (deny-by-default), and the ops path
    // never closes the socket: only the frozen CloseReason table does that.
  }

  /** Frame-size errors are protocol frames, so the ops handler builds them. */
  oversize(conn: EnclaveConnection, bytes: number): void {
    const connection = this.slotHolder(conn);
    if (!connection) return;
    this.ops?.oversize(connection, bytes);
  }

  /** Any sign of life keeps the slot (and its session row) fresh. */
  heartbeat(peer: EnclaveConnection | AdminChannel): void {
    const now = Date.now();

    if ("identity" in peer) {
      const connection = this.slotHolder(peer);
      if (!connection) return;
      connection.lastActivity = now;
      this.touch(connection, now);
      return;
    }

    if (this.adminChannels.has(peer)) this.adminChannels.set(peer, now);
  }

  closed(conn: EnclaveConnection, reason: CloseReason): void {
    const connection = this.slotHolder(conn);
    if (!connection) return;

    this.enclaveConnections.delete(connection.identity.enclaveId);
    this.lastTouch.delete(connection);
    this.finishDisconnection(connection.identity.enclaveId, connection.sessionId, reason);
  }

  subscribe(channel: AdminChannel): void {
    this.adminChannels.set(channel, Date.now());
    this.sendSnapshot(channel);
  }

  unsubscribe(channel: AdminChannel): void {
    this.adminChannels.delete(channel);
  }

  /**
   * Test seam: backdates the liveness of live enclave connections so the
   * stale-aware takeover path can be exercised without waiting out the
   * staleness window.
   */
  ageConnectionsForTest(ms: number): void {
    const lastActivity = Date.now() - ms;
    for (const connection of this.enclaveConnections.values()) {
      connection.lastActivity = lastActivity;
    }
  }

  /**
   * Domain invariant "one active session per enclave": a second connection
   * while a fresh one is live is an incident. Count it, tell the admins and
   * reject the newcomer; the live session keeps working untouched. The
   * adapter translates the decision into close `4409`.
   */
  private rejectConflictingConnection(conn: EnclaveConnection, now: number): void {
    const occurredAt = new Date(now).toISOString();
    recordConflict(this.db, conn.identity.enclaveId, occurredAt);

    const record = getEnclaveRecord(this.db, conn.identity.enclaveId, this);
    if (record) {
      this.broadcast({
        type: "session.conflict",
        enclave: record,
        remoteAddr: conn.identity.remoteAddr,
        occurredAt,
      });
    }

    const requestId = currentContext()?.requestId;
    console.warn(
      `[muzzle-server] session conflict${requestId ? ` req=${requestId}` : ""}:` +
        ` enclave ${conn.identity.enclaveId} rejected a connection` +
        ` from ${conn.identity.remoteAddr ?? "unknown"} while its session is active`,
    );
  }

  /** Stale-aware takeover: displace the silent connection so the newcomer connects. */
  private supersede(connection: EnclaveConnection): void {
    connection.closeReason = "superseded";
    this.enclaveConnections.delete(connection.identity.enclaveId);
    this.lastTouch.delete(connection);
    connection.close("superseded");
    this.finishDisconnection(connection.identity.enclaveId, connection.sessionId, "superseded");
  }

  /** Session-row writes are throttled to ≤1/s; `lastActivity` stays exact. */
  private touch(connection: EnclaveConnection, now: number): void {
    const last = this.lastTouch.get(connection) ?? 0;
    if (now - last < 1_000) return;

    this.lastTouch.set(connection, now);
    touchSession(this.db, connection.sessionId, new Date(now).toISOString());
  }

  /** The live connection, if this exact object still holds the enclave's slot. */
  private slotHolder(conn: EnclaveConnection): EnclaveConnection | undefined {
    const connection = this.enclaveConnections.get(conn.identity.enclaveId);
    return connection === conn ? connection : undefined;
  }

  /** Closes the session row and shows the displacement to admin channels. */
  private finishDisconnection(enclaveId: string, sessionId: string, reason: CloseReason): void {
    closeSession(this.db, sessionId, reason);

    const enclave = getEnclaveRecord(this.db, enclaveId, this);
    const session = getSessionRow(this.db, sessionId);
    if (!enclave || !session) return;

    this.broadcast({
      type: "enclave.disconnected",
      enclave,
      session: toSessionRecord(session),
    });
  }

  private sendPings(): void {
    for (const connection of Array.from(this.enclaveConnections.values())) {
      connection.ping();
    }
    for (const [channel] of Array.from(this.adminChannels)) {
      channel.ping();
    }
  }

  private sweep(): void {
    const now = Date.now();
    const timeout = this.config.sessionTimeoutMs;

    for (const connection of Array.from(this.enclaveConnections.values())) {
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
      stats: getStats(this.db, this.connectedEnclaveCount()),
      enclaves: listEnclaves(this.db, this),
      sessions: listSessions(this.db, { limit: 100 }),
    });
  }
}
