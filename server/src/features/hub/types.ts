import type { AppContext } from "../../core/context";
import type { SessionUser } from "../auth";

export interface AdminSocketData {
  role: "admin";
  ctx: AppContext;
  user: SessionUser;
  /**
   * SHA-256 of the session token that authenticated the upgrade (cookie or
   * bearer; undefined for Basic). Lets the transport close the channel when
   * the session is revoked (0.10.5 RC-1) — the raw token is never stored.
   */
  sessionTokenHash?: string;
  /**
   * ISO expiry of the authenticating session; undefined for Basic (no session
   * lifecycle). The heartbeat sweep and the message path close the channel
   * once this passes.
   */
  sessionExpiresAt?: string;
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
