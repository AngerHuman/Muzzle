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

/**
 * HITP Phase 1 PR 4: the operator live-view channel
 * (`GET /ws/browser/sessions/:sessionId/live`). Deliberately generic — the
 * hub never imports the browser feature: the socket carries only the
 * upgrade-time facts (identity, session-lifecycle binding, the path-validated
 * browser session id and the operator identity string), and the browser
 * feature's own transport implements the per-socket behavior behind the
 * hub's generic `WsRoleHandler` port.
 */
export interface BrowserLiveSocketData {
  role: "browser_live";
  ctx: AppContext;
  user: SessionUser;
  /** SHA-256 of the authenticating session token; undefined for Basic. */
  sessionTokenHash?: string;
  /** ISO expiry of the authenticating session; undefined for Basic. */
  sessionExpiresAt?: string;
  /** The browser session id from the (DTO-validated) upgrade path. */
  browserSessionId: string;
  /**
   * The authenticated operator identity (the SessionUser name — the stable
   * string the ticket store and the takeover lease bind to).
   */
  operator: string;
}

export type SocketData = AdminSocketData | BrowserLiveSocketData;

export type CloseReason =
  | "exclave_closed"
  | "error"
  | "heartbeat_timeout"
  | "revoked"
  | "server_restart"
  | "server_shutdown"
  | "superseded";
