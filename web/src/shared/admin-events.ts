import type { AdminEvent } from "./types";

export interface AdminEventsHandlers {
  onEvent(event: AdminEvent): void;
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
    const base = import.meta.env?.VITE_API_BASE ?? "";
    const origin = base ? new URL(base).origin : globalThis.location.origin;
    return `${origin.replace(/^http/, "ws")}/ws/admin`;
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
    } catch {
      scheduleReconnect();
      return;
    }
    socket = ws;

    ws.onopen = () => {
      attempt = 0;
      stopPing();
      pingTimer = window.setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "ping" }));
      }, PING_INTERVAL_MS);
    };

    ws.onmessage = (message: MessageEvent<string>) => {
      try {
        const payload = JSON.parse(message.data) as AdminEvent;
        if (payload && typeof payload.type === "string") handlers.onEvent(payload);
      } catch {
        // Not JSON or not an event shape; the hub never sends such frames.
      }
    };

    ws.onclose = () => {
      stopPing();
      socket = null;
      scheduleReconnect();
    };

    ws.onerror = () => {
      // onclose follows; reconnection is handled there.
    };
  };

  const scheduleReconnect = (): void => {
    if (closed) return;
    attempt += 1;
    const delay = Math.min(BASE_DELAY_MS * 2 ** (attempt - 1), MAX_DELAY_MS);
    window.setTimeout(connect, delay);
  };

  connect();

  return () => {
    closed = true;
    stopPing();
    socket?.close();
    socket = null;
  };
}
