import type { SessionUser } from "../auth";

export interface EnclaveSocketData {
  role: "enclave";
  enclaveId: string;
  sessionId: string;
  remoteAddr: string | null;
  userAgent: string | null;
}

export interface InvalidEnclaveSocketData {
  role: "invalid-enclave";
  reason: "invalid_token";
}

export interface AdminSocketData {
  role: "admin";
  user: SessionUser;
  lastActivity: number;
}

export type SocketData = EnclaveSocketData | InvalidEnclaveSocketData | AdminSocketData;

export type CloseReason =
  | "enclave_closed"
  | "error"
  | "heartbeat_timeout"
  | "revoked"
  | "server_restart"
  | "server_shutdown"
  | "superseded";

export interface EnclaveConnection {
  enclaveId: string;
  sessionId: string;
  lastActivity: number;
  closeReason?: CloseReason;
}

export interface PresenceEntry {
  count: number;
  lastSeen: number;
}
