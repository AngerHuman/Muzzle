import { ADMIN_EVENT_MAX_BYTES } from "@muzzle/protocol/admin";
import { withSocketContext } from "../../core/context";
import { closeSocket } from "../../core/ws";
import type { SocketData } from "./types";

type MuzzleSocket = Bun.ServerWebSocket<SocketData>;

export interface HubWsHandlerDeps {
  /** Handles `admin` sockets. Exclave channels live on the dedicated TCP port. */
  admin: WsRoleHandler;
  /**
   * HITP Phase 1 PR 4: handles `browser_live` sockets (the operator live-view
   * channels). Optional so hubs that never route the browser live path keep
   * the single-role handler; a `browser_live` socket with no handler wired is
   * closed honestly instead of being served by the admin role.
   */
  browserLive?: WsRoleHandler;
}

/** Per-socket events for one role; implemented by that role's transport. */
export interface WsRoleHandler {
  open(ws: MuzzleSocket): void;
  message(ws: MuzzleSocket, message: string | Buffer): void;
  pong(ws: MuzzleSocket): void;
  close(ws: MuzzleSocket, code: number, reason: string): void;
}

/**
 * The hub's single Bun.WebSocketHandler, dispatching every socket event to
 * the transport of the socket's role (the upgrade-time `data.role`).
 * Bun does not carry the upgrade-time ALS store into WS events (verified on
 * Bun 1.4.x), so every event is re-entered with the socket's own context.
 */
export function createHubWsHandler(deps: HubWsHandlerDeps): Bun.WebSocketHandler<SocketData> {
  const handlerFor = (ws: MuzzleSocket): WsRoleHandler | undefined =>
    ws.data.role === "browser_live" ? deps.browserLive : deps.admin;

  return {
    data: {} as SocketData,
    // Inbound frames are small on both roles (admin `resync`/`logs.watch`
    // requests; browser-live JSON control/input messages <2 KiB): 64 KiB is
    // generous headroom, and oversize garbage gets a clean 1009 close instead
    // of an unbounded per-frame JSON.parse. The shared ADMIN_EVENT_MAX_BYTES
    // owner — the bus drops outbound events above the same cap, so the two
    // sides cannot drift. Outbound binary JPEG frames are unaffected (the cap
    // governs inbound frames only).
    maxPayloadLength: ADMIN_EVENT_MAX_BYTES,
    open: (ws) =>
      withSocketContext(ws, () => {
        const handler = handlerFor(ws);
        if (handler === undefined) {
          // A browser_live socket on a hub that never wired the role: close
          // honestly instead of leaving an unhandled channel open.
          closeSocket(ws, 1011, "no_role_handler");
          return;
        }
        handler.open(ws);
      }),
    message: (ws, message) => withSocketContext(ws, () => handlerFor(ws)?.message(ws, message)),
    pong: (ws) => withSocketContext(ws, () => handlerFor(ws)?.pong(ws)),
    close: (ws, code, reason) =>
      withSocketContext(ws, () => handlerFor(ws)?.close(ws, code, reason)),
  };
}
