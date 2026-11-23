import type { Database } from "bun:sqlite";
import type { ServerConfig } from "./config";
import {
  getClientRecord,
  getClientRow,
  listClients,
  type PresenceSource,
} from "./services/clients";
import {
  closeAllOpenSessions,
  closeSession,
  createSession,
  getSessionRow,
  listSessions,
  toSessionRecord,
  touchSession,
} from "./services/sessions";
import { getStats } from "./services/stats";
import type { ClientPresence, SecretRecord, SessionUser } from "./types";

export interface ClientSocketData {
  role: "client";
  clientId: string;
  sessionId: string;
  remoteAddr: string | null;
  userAgent: string | null;
}

export interface InvalidClientSocketData {
  role: "invalid-client";
  reason: "invalid_token";
}

export interface AdminSocketData {
  role: "admin";
  user: SessionUser;
  lastActivity: number;
}

export type SocketData = ClientSocketData | InvalidClientSocketData | AdminSocketData;

type CloseReason =
  | "client_closed"
  | "error"
  | "heartbeat_timeout"
  | "revoked"
  | "server_restart"
  | "server_shutdown";

interface ClientConnection {
  clientId: string;
  sessionId: string;
  lastActivity: number;
  closeReason?: CloseReason;
}

interface PresenceEntry {
  count: number;
  lastSeen: number;
}

type MuzzleSocket = Bun.ServerWebSocket<SocketData>;

export class Hub implements PresenceSource {
  readonly handler: Bun.WebSocketHandler<SocketData>;

  private readonly clientSockets = new Map<MuzzleSocket, ClientConnection>();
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

  getPresence(clientId: string): ClientPresence {
    const entry = this.presence.get(clientId);
    if (!entry || entry.count === 0) {
      return { connected: false, activeSessions: 0, lastSeenAt: null };
    }

    return {
      connected: true,
      activeSessions: entry.count,
      lastSeenAt: new Date(entry.lastSeen).toISOString(),
    };
  }

  connectedClientCount(): number {
    let count = 0;
    for (const entry of this.presence.values()) {
      if (entry.count > 0) count += 1;
    }
    return count;
  }

  adminCount(): number {
    return this.adminSockets.size;
  }

  revokeClient(clientId: string): void {
    const record = getClientRecord(this.db, clientId, this);
    if (record) this.broadcast({ type: "client.revoked", client: record });

    for (const [ws, connection] of Array.from(this.clientSockets.entries())) {
      if (connection.clientId !== clientId) continue;
      connection.closeReason = "revoked";
      ws.close(4403, "revoked");
    }
  }

  broadcastSecret(
    type: "secret.created" | "secret.updated" | "secret.deleted",
    secret: SecretRecord,
  ): void {
    this.broadcast({ type, secret });
  }

  broadcast(payload: unknown): void {
    const text = JSON.stringify(payload);
    for (const ws of Array.from(this.adminSockets)) {
      try {
        ws.send(text);
      } catch {
        this.adminSockets.delete(ws);
      }
    }
  }

  shutdown(): void {
    clearInterval(this.heartbeatTimer);
    clearInterval(this.sweepTimer);
    closeAllOpenSessions(this.db, "server_shutdown");

    const clients = Array.from(this.clientSockets.keys());
    const admins = Array.from(this.adminSockets);
    this.clientSockets.clear();
    this.adminSockets.clear();
    this.presence.clear();

    for (const ws of clients) {
      try {
        ws.close(1001, "server_shutdown");
      } catch {
        // Socket is already gone.
      }
    }
    for (const ws of admins) {
      try {
        ws.close(1001, "server_shutdown");
      } catch {
        // Socket is already gone.
      }
    }
  }

  private open(ws: MuzzleSocket): void {
    const data = ws.data;

    if (data.role === "invalid-client") {
      ws.close(4401, data.reason);
      return;
    }

    if (data.role === "admin") {
      data.lastActivity = Date.now();
      this.adminSockets.add(ws);
      this.sendSnapshot(ws);
      return;
    }

    const client = getClientRow(this.db, data.clientId);
    if (!client) {
      ws.close(1011, "client_missing");
      return;
    }
    if (client.revoked_at) {
      ws.close(4401, "invalid_token");
      return;
    }

    let sessionId: string | undefined;
    try {
      const session = createSession(this.db, {
        clientId: data.clientId,
        remoteAddr: data.remoteAddr,
        userAgent: data.userAgent,
      });
      const now = Date.now();
      sessionId = session.id;

      this.clientSockets.set(ws, {
        clientId: data.clientId,
        sessionId: session.id,
        lastActivity: now,
      });
      this.bumpPresence(data.clientId, now);

      ws.send(
        JSON.stringify({
          type: "welcome",
          sessionId: session.id,
          clientId: data.clientId,
          serverTime: new Date(now).toISOString(),
          heartbeatIntervalMs: this.config.heartbeatIntervalMs,
        }),
      );

      const clientRecord = getClientRecord(this.db, data.clientId, this);
      if (clientRecord) {
        this.broadcast({
          type: "client.connected",
          client: clientRecord,
          session: toSessionRecord(session),
        });
      }
    } catch {
      if (sessionId) closeSession(this.db, sessionId, "error");
      ws.close(1011, "session_failed");
    }
  }

  private message(ws: MuzzleSocket, message: string | Buffer): void {
    const text = typeof message === "string" ? message : message.toString("utf8");

    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      return;
    }

    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return;
    const payload = parsed as Record<string, unknown>;
    const now = Date.now();

    if (ws.data.role === "admin") {
      if (!this.adminSockets.has(ws)) return;
      ws.data.lastActivity = now;
      if (payload.type === "ping") {
        this.send(ws, {
          type: "pong",
          ts: typeof payload.ts === "number" ? payload.ts : null,
          serverTime: new Date(now).toISOString(),
        });
      }
      return;
    }

    if (ws.data.role !== "client") return;

    const connection = this.clientSockets.get(ws);
    if (!connection) return;

    connection.lastActivity = now;
    touchSession(this.db, connection.sessionId, new Date(now).toISOString());
    this.touchPresence(connection.clientId, now);

    if (payload.type === "ping") {
      this.send(ws, {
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

    const connection = this.clientSockets.get(ws);
    if (!connection) return;

    connection.lastActivity = now;
    touchSession(this.db, connection.sessionId, new Date(now).toISOString());
    this.touchPresence(connection.clientId, now);
  }

  private close(ws: MuzzleSocket, code: number, _reason: string): void {
    if (ws.data.role === "admin") {
      this.adminSockets.delete(ws);
      return;
    }

    if (ws.data.role !== "client") return;

    const connection = this.clientSockets.get(ws);
    if (!connection) return;

    this.clientSockets.delete(ws);
    this.dropPresence(connection.clientId);

    const reason = connection.closeReason ?? this.closeReasonForCode(code);
    closeSession(this.db, connection.sessionId, reason);

    const client = getClientRecord(this.db, connection.clientId, this);
    const session = getSessionRow(this.db, connection.sessionId);
    if (!client || !session) return;

    this.broadcast({
      type: "client.disconnected",
      client,
      session: toSessionRecord(session),
    });
  }

  private closeReasonForCode(code: number): CloseReason {
    if (code === 1006) return "error";
    if (code === 1001) return "server_shutdown";
    return "client_closed";
  }

  private sendPings(): void {
    for (const ws of Array.from(this.clientSockets.keys())) {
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

    for (const [ws, connection] of Array.from(this.clientSockets.entries())) {
      if (now - connection.lastActivity <= timeout) continue;
      connection.closeReason = "heartbeat_timeout";
      ws.close(4408, "heartbeat_timeout");
    }

    for (const ws of Array.from(this.adminSockets)) {
      if (ws.data.role !== "admin") continue;
      if (now - ws.data.lastActivity <= timeout) continue;
      ws.close(4408, "heartbeat_timeout");
      this.adminSockets.delete(ws);
    }
  }

  private sendSnapshot(ws: MuzzleSocket): void {
    this.send(ws, {
      type: "snapshot",
      stats: getStats(this.db, this.connectedClientCount()),
      clients: listClients(this.db, this),
      sessions: listSessions(this.db, { limit: 100 }),
    });
  }

  private send(ws: MuzzleSocket, payload: unknown): void {
    try {
      ws.send(JSON.stringify(payload));
    } catch {
      // The socket is gone; close handlers will clean up.
    }
  }

  private bumpPresence(clientId: string, now: number): void {
    const entry = this.presence.get(clientId);
    if (entry) {
      entry.count += 1;
      entry.lastSeen = now;
    } else {
      this.presence.set(clientId, { count: 1, lastSeen: now });
    }
  }

  private touchPresence(clientId: string, now: number): void {
    const entry = this.presence.get(clientId);
    if (entry) entry.lastSeen = now;
  }

  private dropPresence(clientId: string): void {
    const entry = this.presence.get(clientId);
    if (!entry) return;

    entry.count -= 1;
    entry.lastSeen = Date.now();
    if (entry.count <= 0) this.presence.delete(clientId);
  }
}
