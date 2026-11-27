import type { AppContext } from "../../core/context";
import type { SessionUser } from "../auth";

export interface AdminSocketData {
  role: "admin";
  ctx: AppContext;
  user: SessionUser;
}

export type SocketData = AdminSocketData;

export type CloseReason =
  | "exclave_closed"
  | "error"
  | "heartbeat_timeout"
  | "revoked"
  | "server_restart"
  | "server_shutdown"
  | "superseded";
