import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import { currentContext, withSocketContext } from "../../core/context";
import { closeSocket, parseWsPayload, trySendJson } from "../../core/ws";
import {
  type EnclavePresence,
  getEnclaveRecord,
  getEnclaveRow,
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
import type { CloseReason, EnclaveConnection, EnclaveSocketData, SocketData } from "./types";

type MuzzleSocket = Bun.ServerWebSocket<SocketData>;

/**
 * Outbound close codes for session-ending closes. Deliberately NOT a bijection
 * with `closeReasonForCode` (the inbound table maps observed codes back to
 * `close_reason` for sockets the server did not close itself); rejection of a
 * newcomer (`4409`) and the invalid-token close (`4401`) are protocol errors,
 * never session close reasons, so they stay literal at their call sites.
 */
const CLOSE_CODES: Record<CloseReason, number> = {
  enclave_closed: 1000,
  error: 1011,
  heartbeat_timeout: 4408,
  revoked: 4403,
  // Reconcile-only reason: no socket is ever closed with it, but the record
  // must stay exhaustive over CloseReason.
  server_restart: 1001,
  server_shutdown: 1001,
  superseded: 4410,
};

function closeCodeForReason(reason: CloseReason): number {
  return CLOSE_CODES[reason];
}

/**
 * One live socket per enclave: the map is keyed by enclave id, so a second
 * connection for the same enclave is structurally impossible — `open()` either
 * rejects the newcomer or displaces the existing entry first.
 */
export class Hub implements PresenceSource {
  readonly handler: Bun.WebSocketHandler<SocketData>;

  private readonly enclaveSockets = new Map<string, EnclaveConnection>();
  private readonly adminSockets = new Set<MuzzleSocket>();
  private readonly heartbeatTimer: ReturnType<typeof setInterval>;
  private readonly sweepTimer: ReturnType<typeof setInterval>;

  constructor(
    private readonly db: Database,
    private readonly config: ServerConfig,
  ) {
    this.handler = {
      data: {} as SocketData,
      // Bun does not carry the upgrade-time ALS store into WS events
      // (verified on Bun 1.4.4): re-enter each event with the socket's context.
      open: (ws) => withSocketContext(ws, () => this.open(ws)),
      message: (ws, message) => withSocketContext(ws, () => this.message(ws, message)),
      pong: (ws) => withSocketContext(ws, () => this.pong(ws)),
      close: (ws, code, reason) => withSocketContext(ws, () => this.close(ws, code, reason)),
    };

    this.heartbeatTimer = setInterval(() => this.sendPings(), config.heartbeatIntervalMs);
    const sweepMs = Math.max(20, Math.min(15_000, Math.floor(config.sessionTimeoutMs / 3)));
    this.sweepTimer = setInterval(() => this.sweep(), sweepMs);
  }

  /** Presence is derived from the socket map: the slot is either held or free. */
  getPresence(enclaveId: string): EnclavePresence {
    const connection = this.enclaveSockets.get(enclaveId);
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
    return this.enclaveSockets.size;
  }

  revokeEnclave(enclaveId: string): void {
    const record = getEnclaveRecord(this.db, enclaveId, this);
    if (record) this.broadcast({ type: "enclave.revoked", enclave: record });

    const connection = this.enclaveSockets.get(enclaveId);
    if (connection) {
      connection.closeReason = "revoked";
      closeSocket(connection.ws, closeCodeForReason("revoked"), "revoked");
    }
  }

  broadcastSecret(
    type: "secret.created" | "secret.updated" | "secret.deleted",
    secret: SecretRecord,
  ): void {
    this.broadcast({ type, secret });
  }

  broadcast(payload: unknown): void {
    for (const ws of Array.from(this.adminSockets)) {
      if (!trySendJson(ws, payload)) this.adminSockets.delete(ws);
    }
  }

  shutdown(): void {
    clearInterval(this.heartbeatTimer);
    clearInterval(this.sweepTimer);
    closeAllOpenSessions(this.db, "server_shutdown");

    const enclaves = Array.from(this.enclaveSockets.values());
    const admins = Array.from(this.adminSockets);
    this.enclaveSockets.clear();
    this.adminSockets.clear();

    for (const connection of enclaves) {
      closeSocket(connection.ws, closeCodeForReason("server_shutdown"), "server_shutdown");
    }
    for (const ws of admins) closeSocket(ws, 1001, "server_shutdown");
  }

  private open(ws: MuzzleSocket): void {
    const data = ws.data;

    if (data.role === "invalid-enclave") {
      closeSocket(ws, 4401, data.reason);
      return;
    }

    if (data.role === "admin") {
      data.lastActivity = Date.now();
      this.adminSockets.add(ws);
      this.sendSnapshot(ws);
      return;
    }

    const enclave = getEnclaveRow(this.db, data.enclaveId);
    if (!enclave) {
      closeSocket(ws, 1011, "enclave_missing");
      return;
    }
    if (enclave.revoked_at) {
      closeSocket(ws, 4401, "invalid_token");
      return;
    }

    const now = Date.now();
    const live = this.enclaveSockets.get(data.enclaveId);

    if (live && now - live.lastActivity < this.config.sessionStaleMs) {
      this.rejectConflictingConnection(ws, data, now);
      return;
    }

    if (live) this.supersede(live);

    let sessionId: string | undefined;
    try {
      // Guard: an open session row with no live socket (a leftover the startup
      // reconcile should have closed) must not linger behind the newcomer.
      closeOpenEnclaveSessions(this.db, data.enclaveId, "server_restart");

      const session = createSession(this.db, {
        enclaveId: data.enclaveId,
        remoteAddr: data.remoteAddr,
        userAgent: data.userAgent,
      });
      sessionId = session.id;

      this.enclaveSockets.set(data.enclaveId, {
        ws,
        enclaveId: data.enclaveId,
        sessionId: session.id,
        lastActivity: now,
      });

      ws.send(
        JSON.stringify({
          type: "welcome",
          sessionId: session.id,
          enclaveId: data.enclaveId,
          serverTime: new Date(now).toISOString(),
          heartbeatIntervalMs: this.config.heartbeatIntervalMs,
        }),
      );

      const enclaveRecord = getEnclaveRecord(this.db, data.enclaveId, this);
      if (enclaveRecord) {
        this.broadcast({
          type: "enclave.connected",
          enclave: enclaveRecord,
          session: toSessionRecord(session),
        });
      }
    } catch {
      if (sessionId) closeSession(this.db, sessionId, "error");
      closeSocket(ws, 1011, "session_failed");
    }
  }

  /**
   * Domain invariant "one active session per enclave": a second connection
   * while a fresh one is live is an incident. Count it, tell the admins and
   * reject the newcomer; the live session keeps working untouched.
   */
  private rejectConflictingConnection(
    ws: MuzzleSocket,
    data: EnclaveSocketData,
    now: number,
  ): void {
    const occurredAt = new Date(now).toISOString();
    recordConflict(this.db, data.enclaveId, occurredAt);

    const record = getEnclaveRecord(this.db, data.enclaveId, this);
    if (record) {
      this.broadcast({
        type: "session.conflict",
        enclave: record,
        remoteAddr: data.remoteAddr,
        occurredAt,
      });
    }

    const requestId = currentContext()?.requestId;
    console.warn(
      `[muzzle-server] session conflict${requestId ? ` req=${requestId}` : ""}:` +
        ` enclave ${data.enclaveId} rejected a connection` +
        ` from ${data.remoteAddr ?? "unknown"} while its session is active`,
    );

    closeSocket(ws, 4409, "session_conflict");
  }

  /** Stale-aware takeover: displace the silent socket so the newcomer connects. */
  private supersede(connection: EnclaveConnection): void {
    connection.closeReason = "superseded";
    this.enclaveSockets.delete(connection.enclaveId);
    closeSocket(connection.ws, closeCodeForReason("superseded"), "superseded");
    this.finishDisconnection(connection.enclaveId, connection.sessionId, "superseded");
  }

  /** The live connection behind this socket, if the socket still holds the slot. */
  private connectionFor(ws: MuzzleSocket): EnclaveConnection | undefined {
    const data = ws.data;
    if (data.role !== "enclave") return undefined;
    const connection = this.enclaveSockets.get(data.enclaveId);
    return connection && connection.ws === ws ? connection : undefined;
  }

  /** Closes the session row and shows the displacement to admin sockets. */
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

  private message(ws: MuzzleSocket, message: string | Buffer): void {
    const payload = parseWsPayload(message);
    if (!payload) return;

    const now = Date.now();

    if (ws.data.role === "admin") {
      if (!this.adminSockets.has(ws)) return;
      ws.data.lastActivity = now;
      if (payload.type === "ping") {
        trySendJson(ws, {
          type: "pong",
          ts: typeof payload.ts === "number" ? payload.ts : null,
          serverTime: new Date(now).toISOString(),
        });
      }
      return;
    }

    const connection = this.connectionFor(ws);
    if (!connection) return;

    connection.lastActivity = now;
    touchSession(this.db, connection.sessionId, new Date(now).toISOString());

    if (payload.type === "ping") {
      trySendJson(ws, {
        type: "pong",
        ts: typeof payload.ts === "number" ? payload.ts : null,
        serverTime: new Date(now).toISOString(),
      });
    }
  }

  private pong(ws: MuzzleSocket): void {
    const now = Date.now();

    if (ws.data.role === "admin") {
      if (this.adminSockets.has(ws)) ws.data.lastActivity = now;
      return;
    }

    const connection = this.connectionFor(ws);
    if (!connection) return;

    connection.lastActivity = now;
    touchSession(this.db, connection.sessionId, new Date(now).toISOString());
  }

  private close(ws: MuzzleSocket, code: number, _reason: string): void {
    if (ws.data.role === "admin") {
      this.adminSockets.delete(ws);
      return;
    }

    const connection = this.connectionFor(ws);
    if (!connection) return;

    this.enclaveSockets.delete(connection.enclaveId);

    const reason = connection.closeReason ?? this.closeReasonForCode(code);
    this.finishDisconnection(connection.enclaveId, connection.sessionId, reason);
  }

  private closeReasonForCode(code: number): CloseReason {
    if (code === 1006) return "error";
    if (code === 1001) return "server_shutdown";
    return "enclave_closed";
  }

  private sendPings(): void {
    for (const connection of Array.from(this.enclaveSockets.values())) {
      try {
        connection.ws.ping();
      } catch {
        // The sweep closes sockets that stopped responding.
      }
    }
    for (const ws of Array.from(this.adminSockets)) {
      try {
        ws.ping();
      } catch {
        this.adminSockets.delete(ws);
      }
    }
  }

  private sweep(): void {
    const now = Date.now();
    const timeout = this.config.sessionTimeoutMs;

    for (const connection of Array.from(this.enclaveSockets.values())) {
      if (now - connection.lastActivity <= timeout) continue;
      connection.closeReason = "heartbeat_timeout";
      closeSocket(connection.ws, closeCodeForReason("heartbeat_timeout"), "heartbeat_timeout");
    }

    for (const ws of Array.from(this.adminSockets)) {
      if (ws.data.role !== "admin") continue;
      if (now - ws.data.lastActivity <= timeout) continue;
      closeSocket(ws, 4408, "heartbeat_timeout");
      this.adminSockets.delete(ws);
    }
  }

  private sendSnapshot(ws: MuzzleSocket): void {
    trySendJson(ws, {
      type: "snapshot",
      stats: getStats(this.db, this.connectedEnclaveCount()),
      enclaves: listEnclaves(this.db, this),
      sessions: listSessions(this.db, { limit: 100 }),
    });
  }
}
