import { withSocketContext } from "../../core/context";
import type { SocketData } from "./types";

type MuzzleSocket = Bun.ServerWebSocket<SocketData>;

/** Per-socket events for one role; implemented by that role's transport. */
export interface WsRoleHandler {
  open(ws: MuzzleSocket): void;
  message(ws: MuzzleSocket, message: string | Buffer): void;
  pong(ws: MuzzleSocket): void;
  close(ws: MuzzleSocket, code: number, reason: string): void;
}

export interface HubWsHandlerDeps {
  /** Handles `enclave` and `invalid-enclave` sockets. */
  enclave: WsRoleHandler;
  admin: WsRoleHandler;
}

/**
 * The hub's single Bun.WebSocketHandler: fans raw socket events out to the
 * role transports. Bun does not carry the upgrade-time ALS store into WS
 * events (verified on Bun 1.4.x), so every event is re-entered with the
 * socket's own context.
 */
function handlerFor(deps: HubWsHandlerDeps, ws: MuzzleSocket): WsRoleHandler {
  return ws.data.role === "admin" ? deps.admin : deps.enclave;
}

export function createHubWsHandler(deps: HubWsHandlerDeps): Bun.WebSocketHandler<SocketData> {
  return {
    data: {} as SocketData,
    open: (ws) => withSocketContext(ws, () => handlerFor(deps, ws).open(ws)),
    message: (ws, message) =>
      withSocketContext(ws, () => handlerFor(deps, ws).message(ws, message)),
    pong: (ws) => withSocketContext(ws, () => handlerFor(deps, ws).pong(ws)),
    close: (ws, code, reason) =>
      withSocketContext(ws, () => handlerFor(deps, ws).close(ws, code, reason)),
  };
}
