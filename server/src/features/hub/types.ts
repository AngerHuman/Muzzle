import type { AppContext } from "../../core/context";
import type { SessionUser } from "../auth";

export interface EnclaveSocketData {
  role: "enclave";
  /** Ambient per-socket context, re-entered in every WS event handler. */
  ctx: AppContext;
  enclaveId: string;
  sessionId: string;
  remoteAddr: string | null;
  userAgent: string | null;
}

export interface InvalidEnclaveSocketData {
  role: "invalid-enclave";
  ctx: AppContext;
  reason: "invalid_token";
}

export interface AdminSocketData {
  role: "admin";
  ctx: AppContext;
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
