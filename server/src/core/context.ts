import { AsyncLocalStorage } from "node:async_hooks";
import type { EdgeContext } from "./http/edge";

export interface AppContext {
  kind: "http" | "ws";
  requestId: string;
  /** The resolved edge context (trusted-proxy client IP, secure hop, public host). */
  edge?: EdgeContext;
  /** WS only: the exclave/session this socket belongs to. */
  exclaveId?: string;
  sessionId?: string;
}

export const appContext = new AsyncLocalStorage<AppContext>();

export function newRequestId(): string {
  return crypto.randomUUID();
}

/**
 * Runs `fn` with `ctx` active. Over HTTP the whole guard → route → service
 * pipeline sees the context through awaits. The context carries only
 * request-scoped props; services and repositories stay explicit — this is not
 * a service locator. The admin identity is NOT stored here: `requireAdmin`
 * returns it and route handlers use the return value directly.
 *
 * WebSocket caveat (verified on Bun 1.4.x): the store created around
 * `server.upgrade()` is visible in `open` but is NOT carried into
 * `message`/`close`/`pong` — every WS event is a separate task, and
 * `als.enterWith` inside `open` does not help. Socket context therefore lives
 * in `ws.data.ctx` and every event handler is re-entered via
 * {@link withSocketContext}.
 */
export function withAppContext<T>(ctx: AppContext, fn: () => T): T {
  return appContext.run(ctx, fn);
}

export function currentContext(): AppContext | undefined {
  return appContext.getStore();
}

/** Re-enters the socket's context for a WS event; no-op without a context. */
export function withSocketContext<T>(socket: { data?: { ctx?: AppContext } }, fn: () => T): T {
  const ctx = socket.data?.ctx;
  return ctx ? appContext.run(ctx, fn) : fn();
}
