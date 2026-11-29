import type { AdminEvent } from "./types";

export interface AdminEventsHandlers {
  onEvent(event: AdminEvent): void;
  /**
   * Socket lifecycle. `true` once a connection is open, `false` on close.
   * Callers use it to decide whether REST may paint over live state.
   */
  onStatus?(live: boolean): void;
}

const PING_INTERVAL_MS = 30_000;
const BASE_DELAY_MS = 1_000;
const MAX_DELAY_MS = 30_000;

/**
 * Live subscription to the admin hub (`GET /ws/admin`). The browser is
 * authenticated by the same-origin session cookie; the SPA runs no logic
 * here, it just keeps the socket warm (app-level ping every 30 s, the server
 * answers with `pong`) and reconnects with capped exponential backoff.
 * Everything it reports arrives through `onEvent`; when the socket dies the
 * caller simply keeps its last REST snapshot — presence goes quiet, not wrong.
 */
export function openAdminEvents(handlers: AdminEventsHandlers): () => void {
  let closed = false;
  let socket: WebSocket | null = null;
  let pingTimer: number | null = null;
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

  const stopPing = (): void => {
    if (pingTimer !== null) {
      window.clearInterval(pingTimer);
      pingTimer = null;
    }
  };

  const connect = (): void => {
    if (closed) return;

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

    ws.onopen = () => {
      attempt = 0;
      handlers.onStatus?.(true);
      stopPing();
      pingTimer = window.setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "ping" }));
      }, PING_INTERVAL_MS);
    };

    ws.onmessage = (message: MessageEvent<string>) => {
      try {
        const payload = JSON.parse(message.data) as AdminEvent;
        if (payload && typeof payload.type === "string") handlers.onEvent(payload);
      } catch (cause) {
        // Not JSON or not an event shape; the hub never sends such frames.
        console.warn("admin events: dropping malformed frame", cause);
      }
    };

    ws.onclose = () => {
      stopPing();
      socket = null;
      handlers.onStatus?.(false);
      scheduleReconnect();
    };

    ws.onerror = () => {
      // onclose follows; reconnection is handled there.
    };
  };

  const scheduleReconnect = (): void => {
    if (closed) return;
    attempt += 1;
    // Full jitter: open tabs after a server restart spread over the window
    // instead of reconnecting in lockstep.
    const capped = Math.min(BASE_DELAY_MS * 2 ** (attempt - 1), MAX_DELAY_MS);
    window.setTimeout(connect, Math.round(capped * (0.25 + Math.random() * 0.75)));
  };

  connect();

  return () => {
    closed = true;
    stopPing();
    socket?.close();
    socket = null;
  };
}
