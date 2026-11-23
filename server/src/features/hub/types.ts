import type { SessionUser } from "../auth";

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

export type CloseReason =
  | "client_closed"
  | "error"
  | "heartbeat_timeout"
  | "revoked"
  | "server_restart"
  | "server_shutdown";

export interface ClientConnection {
  clientId: string;
  sessionId: string;
  lastActivity: number;
  closeReason?: CloseReason;
}

export interface PresenceEntry {
  count: number;
  lastSeen: number;
}
