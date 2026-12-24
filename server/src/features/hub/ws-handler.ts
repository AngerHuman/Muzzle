import { ADMIN_EVENT_MAX_BYTES } from "@muzzle/protocol/admin";
import { withSocketContext } from "../../core/context";
import type { SocketData } from "./types";

type MuzzleSocket = Bun.ServerWebSocket<SocketData>;

export interface HubWsHandlerDeps {
  /** Handles `admin` sockets. Exclave channels live on the dedicated TCP port. */
  admin: WsRoleHandler;
}

/** Per-socket events for the admin role; implemented by its transport. */
export interface WsRoleHandler {
  open(ws: MuzzleSocket): void;
  message(ws: MuzzleSocket, message: string | Buffer): void;
  pong(ws: MuzzleSocket): void;
  close(ws: MuzzleSocket, code: number, reason: string): void;
}

/**
 * The hub's single Bun.WebSocketHandler for admin sockets. Bun does not carry
 * the upgrade-time ALS store into WS events (verified on Bun 1.4.x), so every
 * event is re-entered with the socket's own context.
 */
export function createHubWsHandler(deps: HubWsHandlerDeps): Bun.WebSocketHandler<SocketData> {
  return {
    data: {} as SocketData,
    // Admin inbound frames are small requests (`resync`, `logs.watch`):
    // 64 KiB is generous headroom, and oversize garbage gets a clean 1009
    // close instead of an unbounded per-frame JSON.parse. The shared
    // ADMIN_EVENT_MAX_BYTES owner — the bus drops outbound events above the
    // same cap, so the two sides cannot drift.
    maxPayloadLength: ADMIN_EVENT_MAX_BYTES,
    open: (ws) => withSocketContext(ws, () => deps.admin.open(ws)),
    message: (ws, message) => withSocketContext(ws, () => deps.admin.message(ws, message)),
    pong: (ws) => withSocketContext(ws, () => deps.admin.pong(ws)),
    close: (ws, code, reason) => withSocketContext(ws, () => deps.admin.close(ws, code, reason)),
  };
}
