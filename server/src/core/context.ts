import { AsyncLocalStorage } from "node:async_hooks";

/** Minimal identity shape; richer feature types stay structurally compatible. */
export interface ContextIdentity {
  name: string;
  role: string;
}

export interface AppContext {
  kind: "http" | "ws";
  requestId: string;
  /** Set by the admin guard after authentication. */
  identity?: ContextIdentity;
  /** WS only: the enclave/session this socket belongs to. */
  enclaveId?: string;
  sessionId?: string;
}

export const appContext = new AsyncLocalStorage<AppContext>();

export function newRequestId(): string {
  return crypto.randomUUID();
}

/**
 * Runs `fn` with `ctx` active. Over HTTP the whole guard → route → service
 * pipeline sees the context through awaits.
 *
 * WebSocket caveat (verified on Bun 1.4.4): the store created around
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
