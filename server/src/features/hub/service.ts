import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import { closeSocket, parseWsPayload, sendJson, trySendJson } from "../../core/ws";
import {
  type EnclavePresence,
  getEnclaveRecord,
  getEnclaveRow,
  listEnclaves,
  type PresenceSource,
} from "../enclaves";
import type { SecretRecord } from "../secrets";
import {
  closeAllOpenSessions,
  closeSession,
  createSession,
  getSessionRow,
  listSessions,
  toSessionRecord,
  touchSession,
} from "../sessions";
import { getStats } from "../stats";
import type { CloseReason, EnclaveConnection, PresenceEntry, SocketData } from "./types";

type MuzzleSocket = Bun.ServerWebSocket<SocketData>;

export class Hub implements PresenceSource {
  readonly handler: Bun.WebSocketHandler<SocketData>;

  private readonly enclaveSockets = new Map<MuzzleSocket, EnclaveConnection>();
  private readonly adminSockets = new Set<MuzzleSocket>();
  private readonly presence = new Map<string, PresenceEntry>();
  private readonly heartbeatTimer: ReturnType<typeof setInterval>;
  private readonly sweepTimer: ReturnType<typeof setInterval>;

  constructor(
    private readonly db: Database,
    private readonly config: ServerConfig,
  ) {
    this.handler = {
      data: {} as SocketData,
      open: (ws) => this.open(ws),
      message: (ws, message) => this.message(ws, message),
      pong: (ws) => this.pong(ws),
      close: (ws, code, reason) => this.close(ws, code, reason),
    };

    this.heartbeatTimer = setInterval(() => this.sendPings(), config.heartbeatIntervalMs);
    const sweepMs = Math.max(20, Math.min(15_000, Math.floor(config.sessionTimeoutMs / 3)));
    this.sweepTimer = setInterval(() => this.sweep(), sweepMs);
  }

  getPresence(enclaveId: string): EnclavePresence {
    const entry = this.presence.get(enclaveId);
    if (!entry || entry.count === 0) {
      return { connected: false, activeSessions: 0, lastSeenAt: null };
    }

    return {
      connected: true,
      activeSessions: entry.count,
      lastSeenAt: new Date(entry.lastSeen).toISOString(),
    };
  }

  connectedEnclaveCount(): number {
    let count = 0;
    for (const entry of this.presence.values()) {
      if (entry.count > 0) count += 1;
    }
    return count;
  }

  adminCount(): number {
    return this.adminSockets.size;
  }

  revokeEnclave(enclaveId: string): void {
    const record = getEnclaveRecord(this.db, enclaveId, this);
    if (record) this.broadcast({ type: "enclave.revoked", enclave: record });

    for (const [ws, connection] of Array.from(this.enclaveSockets.entries())) {
      if (connection.enclaveId !== enclaveId) continue;
      connection.closeReason = "revoked";
      closeSocket(ws, 4403, "revoked");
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

    const enclaves = Array.from(this.enclaveSockets.keys());
    const admins = Array.from(this.adminSockets);
    this.enclaveSockets.clear();
    this.adminSockets.clear();
    this.presence.clear();

    for (const ws of enclaves) closeSocket(ws, 1001, "server_shutdown");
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

    let sessionId: string | undefined;
    try {
      const session = createSession(this.db, {
        enclaveId: data.enclaveId,
        remoteAddr: data.remoteAddr,
        userAgent: data.userAgent,
      });
      const now = Date.now();
      sessionId = session.id;

      this.enclaveSockets.set(ws, {
        enclaveId: data.enclaveId,
        sessionId: session.id,
        lastActivity: now,
      });
      this.bumpPresence(data.enclaveId, now);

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

  private message(ws: MuzzleSocket, message: string | Buffer): void {
    const payload = parseWsPayload(message);
    if (!payload) return;

    const now = Date.now();

    if (ws.data.role === "admin") {
      if (!this.adminSockets.has(ws)) return;
      ws.data.lastActivity = now;
      if (payload.type === "ping") {
        sendJson(ws, {
          type: "pong",
          ts: typeof payload.ts === "number" ? payload.ts : null,
          serverTime: new Date(now).toISOString(),
        });
      }
      return;
    }

    if (ws.data.role !== "enclave") return;

    const connection = this.enclaveSockets.get(ws);
    if (!connection) return;

    connection.lastActivity = now;
    touchSession(this.db, connection.sessionId, new Date(now).toISOString());
    this.touchPresence(connection.enclaveId, now);

    if (payload.type === "ping") {
      sendJson(ws, {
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

    const connection = this.enclaveSockets.get(ws);
    if (!connection) return;

    connection.lastActivity = now;
    touchSession(this.db, connection.sessionId, new Date(now).toISOString());
    this.touchPresence(connection.enclaveId, now);
  }

  private close(ws: MuzzleSocket, code: number, _reason: string): void {
    if (ws.data.role === "admin") {
      this.adminSockets.delete(ws);
      return;
    }

    if (ws.data.role !== "enclave") return;

    const connection = this.enclaveSockets.get(ws);
    if (!connection) return;

    this.enclaveSockets.delete(ws);
    this.dropPresence(connection.enclaveId);

    const reason = connection.closeReason ?? this.closeReasonForCode(code);
    closeSession(this.db, connection.sessionId, reason);

    const enclave = getEnclaveRecord(this.db, connection.enclaveId, this);
    const session = getSessionRow(this.db, connection.sessionId);
    if (!enclave || !session) return;

    this.broadcast({
      type: "enclave.disconnected",
      enclave,
      session: toSessionRecord(session),
    });
  }

  private closeReasonForCode(code: number): CloseReason {
    if (code === 1006) return "error";
    if (code === 1001) return "server_shutdown";
    return "enclave_closed";
  }

  private sendPings(): void {
    for (const ws of Array.from(this.enclaveSockets.keys())) {
      try {
        ws.ping();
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

    for (const [ws, connection] of Array.from(this.enclaveSockets.entries())) {
      if (now - connection.lastActivity <= timeout) continue;
      connection.closeReason = "heartbeat_timeout";
      closeSocket(ws, 4408, "heartbeat_timeout");
    }

    for (const ws of Array.from(this.adminSockets)) {
      if (ws.data.role !== "admin") continue;
      if (now - ws.data.lastActivity <= timeout) continue;
      closeSocket(ws, 4408, "heartbeat_timeout");
      this.adminSockets.delete(ws);
    }
  }

  private sendSnapshot(ws: MuzzleSocket): void {
    sendJson(ws, {
      type: "snapshot",
      stats: getStats(this.db, this.connectedEnclaveCount()),
      enclaves: listEnclaves(this.db, this),
      sessions: listSessions(this.db, { limit: 100 }),
    });
  }

  private bumpPresence(enclaveId: string, now: number): void {
    const entry = this.presence.get(enclaveId);
    if (entry) {
      entry.count += 1;
      entry.lastSeen = now;
    } else {
      this.presence.set(enclaveId, { count: 1, lastSeen: now });
    }
  }

  private touchPresence(enclaveId: string, now: number): void {
    const entry = this.presence.get(enclaveId);
    if (entry) entry.lastSeen = now;
  }

  private dropPresence(enclaveId: string): void {
    const entry = this.presence.get(enclaveId);
    if (!entry) return;

    entry.count -= 1;
    entry.lastSeen = Date.now();
    if (entry.count <= 0) this.presence.delete(enclaveId);
  }
}
