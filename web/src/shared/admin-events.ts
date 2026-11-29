import type { AdminEvent } from "./types";

export interface AdminEventsHandlers {
  onEvent(event: AdminEvent): void;
  /**
   * Socket lifecycle. `true` once a connection is open, `false` on close.
   * Callers use it to decide whether REST may paint over live state.
   */
  onStatus?(live: boolean): void;
  /**
   * Called before every reconnection attempt with its 1-based number. The
   * app uses it as a cheap auth probe: a browser WS close cannot distinguish
   * "session expired (401 upgrade)" from "network down", but a REST call can.
   */
  onReconnectAttempt?(attempt: number): void;
}

export interface AdminEventsOptions {
  /** App-level ping period; also the watchdog period. Default 30 s. */
  pingIntervalMs?: number;
  /**
   * How long silence from the server may last before the socket is treated
   * as half-open and abandoned. Default 2 × `pingIntervalMs`.
   */
  pongTimeoutMs?: number;
  /** Test seam: reconnect delay schedule. Default capped exponential jitter. */
  reconnectDelayMs?: (attempt: number) => number;
}

export interface AdminEventsHandle {
  close(): void;
  /**
   * Sends a request frame over the live socket. `false` means the socket is
   * not open (or the write failed) — the caller keeps its intent and retries
   * when the feed returns.
   */
  send(payload: unknown): boolean;
}

const DEFAULT_PING_INTERVAL_MS = 30_000;
const BASE_DELAY_MS = 1_000;
const MAX_DELAY_MS = 30_000;

/**
 * Live subscription to the admin hub (`GET /ws/admin`). The browser is
 * authenticated by the same-origin session cookie. The socket is bidirectional
 * but minimal: it keeps itself warm (app-level ping, server answers `pong`),
 * watches for half-open staleness (no inbound frame within `pongTimeoutMs` ⇒
 * abandon and reconnect), and carries the few small request frames the live
 * feed needs (`resync`, `logs.watch`) that the caller sends through
 * `handle.send`.
 * Everything the hub reports arrives through `onEvent`; when the socket dies
 * the caller keeps its last snapshot — presence goes quiet, not wrong.
 */
export function openAdminEvents(
  handlers: AdminEventsHandlers,
  options: AdminEventsOptions = {},
): AdminEventsHandle {
  const pingIntervalMs = options.pingIntervalMs ?? DEFAULT_PING_INTERVAL_MS;
  const pongTimeoutMs = options.pongTimeoutMs ?? pingIntervalMs * 2;
  const backoff = options.reconnectDelayMs ?? defaultBackoff;

  let closed = false;
  let socket: WebSocket | null = null;
  let pingTimer: number | null = null;
  let reconnectTimer: number | null = null;
  /** Last sign of server life: any frame, including pongs and garbage. */
  let lastInboundAt = Date.now();
  let attempt = 0;

  const wsUrl = (): string => {
    // Keep the base path: behind a subpath reverse proxy the socket lives
    // under the same prefix as REST. A relative base ("/api") resolves
    // against the document origin instead of throwing into the retry loop.
    // `origin === "null"` happens only on opaque origins (test harnesses).
    const docOrigin = globalThis.location?.origin;
    const baseOrigin = docOrigin && docOrigin !== "null" ? docOrigin : "http://localhost";
    const url = new URL(import.meta.env?.VITE_API_BASE || baseOrigin, baseOrigin);
    url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
    url.pathname = `${url.pathname.replace(/\/+$/, "")}/ws/admin`;
    url.search = "";
    url.hash = "";
    return url.toString();
  };

  function defaultBackoff(attemptNumber: number): number {
    // Full jitter: open tabs after a server restart spread over the window
    // instead of reconnecting in lockstep.
    const capped = Math.min(BASE_DELAY_MS * 2 ** (attemptNumber - 1), MAX_DELAY_MS);
    return Math.round(capped * (0.25 + Math.random() * 0.75));
  }

  const stopPing = (): void => {
    if (pingTimer !== null) {
      window.clearInterval(pingTimer);
      pingTimer = null;
    }
  };

  const stopReconnect = (): void => {
    if (reconnectTimer !== null) {
      window.clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
  };

  const scheduleReconnect = (): void => {
    if (closed || reconnectTimer !== null) return;
    attempt += 1;
    handlers.onReconnectAttempt?.(attempt);
    reconnectTimer = window.setTimeout(connect, backoff(attempt));
  };

  /**
   * Gives up on a socket that stopped proving itself: a half-open TCP pipe
   * may never fire `onclose`, so waiting for it is waiting forever. Detach
   * first — the late close of an abandoned socket must not double-schedule.
   */
  const abandon = (ws: WebSocket): void => {
    if (socket !== ws) return;
    socket = null;
    stopPing();
    ws.onopen = null;
    ws.onclose = null;
    ws.onmessage = null;
    ws.onerror = null;
    try {
      ws.close();
    } catch {
      // Best effort; the peer is already unreachable by definition.
    }
    handlers.onStatus?.(false);
    scheduleReconnect();
  };

  const connect = (): void => {
    if (closed) return;
    stopReconnect();

    let ws: WebSocket;
    try {
      ws = new WebSocket(wsUrl());
    } catch (cause) {
      // Bad URL or engine-level refusal: surface it, then retry like any drop.
      console.warn("admin events: failed to open socket", cause);
      scheduleReconnect();
      return;
    }
    socket = ws;
    lastInboundAt = Date.now();

    ws.onopen = () => {
      if (socket !== ws) return;
      attempt = 0;
      handlers.onStatus?.(true);
      stopPing();
      pingTimer = window.setInterval(() => {
        if (socket !== ws || ws.readyState !== WebSocket.OPEN) return;
        // Background tabs clamp setInterval to ≥ 1 min; a throttled tab looks
        // dead to the watchdog even when the pipe is fine. Watch in the
        // foreground only — and catch up the moment the tab is visible again.
        if (document.visibilityState === "hidden") return;
        if (Date.now() - lastInboundAt >= pongTimeoutMs) {
          abandon(ws);
          return;
        }
        ws.send(JSON.stringify({ type: "ping" }));
      }, pingIntervalMs);
    };

    ws.onmessage = (message: MessageEvent<string>) => {
      if (socket !== ws) return;
      // Any frame — event, pong, even unparseable garbage — proves the
      // transport is alive; the watchdog measures silence, not validity.
      lastInboundAt = Date.now();
      try {
        const payload = JSON.parse(message.data) as AdminEvent;
        if (payload && typeof payload.type === "string") handlers.onEvent(payload);
      } catch (cause) {
        // Not JSON or not an event shape; the hub never sends such frames.
        console.warn("admin events: dropping malformed frame", cause);
      }
    };

    ws.onclose = () => {
      if (socket !== ws) return;
      stopPing();
      socket = null;
      handlers.onStatus?.(false);
      scheduleReconnect();
    };

    ws.onerror = () => {
      // onclose follows; reconnection is handled there.
    };
  };

  const onVisibility = (): void => {
    if (document.visibilityState !== "visible" || closed) return;
    // The tab was throttled, not disconnected: reopen the watchdog window
    // and prove liveness right away instead of waiting a full interval.
    lastInboundAt = Date.now();
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify({ type: "ping" }));
      return;
    }
    if (!socket) {
      // A dead backoff wait is over: a visible operator waits for no timer.
      stopReconnect();
      connect();
    }
  };

  document.addEventListener("visibilitychange", onVisibility);
  connect();

  return {
    close(): void {
      closed = true;
      stopPing();
      stopReconnect();
      document.removeEventListener("visibilitychange", onVisibility);
      socket?.close();
      socket = null;
    },
    send(payload: unknown): boolean {
      if (!socket || socket.readyState !== WebSocket.OPEN) return false;
      try {
        socket.send(JSON.stringify(payload));
        return true;
      } catch {
        return false;
      }
    },
  };
}
