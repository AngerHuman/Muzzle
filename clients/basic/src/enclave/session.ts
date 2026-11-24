/**
 * Enclave session over the frozen v1 WS contract (server/README.md §8):
 * `GET /ws/enclave` with `Authorization: Bearer`, `welcome` → ready, and a
 * close-code driven retry policy — close codes are the binary's only
 * diagnostic channel.
 *
 * - `4401`/`4403` — terminal: the token is invalid or revoked; one stderr
 *   line, no retry.
 * - anything else (`4408`/`1001`/`1006`/`1011`/…) — transient: reconnect
 *   with backoff. A connect that never succeeds keeps trying.
 *
 * Diagnostics go to the injected `log` (stderr by default). NOTHING is ever
 * written to stdout: stdout is the JSON-RPC channel.
 */

export type EnclaveSessionState = "connecting" | "ready" | "backoff" | "terminal" | "closed";

export interface EnclaveSession {
  state(): EnclaveSessionState;
  /** `sessionId` from the last `welcome`; null before the first one. */
  sessionId(): string | null;
  isReady(): boolean;
  /** Stops retries and closes the current socket; final state "closed". */
  stop(): void;
}

export interface EnclaveSessionOptions {
  baseUrl: string;
  token: string;
  /** Called before every reconnect; defaults to 1 s doubling, capped at 30 s. */
  backoff?: () => number;
  /** Diagnostics sink; defaults to stderr. */
  log?: (message: string) => void;
}

const TERMINAL_CLOSE_CODES = new Set([4401, 4403]);
const TERMINAL_MESSAGE = "enclave rejected: token invalid or revoked";

/** `http(s)://origin` → `ws(s)://origin/ws/enclave`. */
export function enclaveWsUrl(baseUrl: string): string {
  const url = new URL(baseUrl);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  url.pathname = "/ws/enclave";
  url.search = "";
  url.hash = "";
  return url.toString();
}

/** 1 s, doubling, capped at 30 s. */
export function createDefaultBackoff(): () => number {
  let delay = 1_000;
  return () => {
    const current = delay;
    delay = Math.min(delay * 2, 30_000);
    return current;
  };
}

export function createEnclaveSession(options: EnclaveSessionOptions): EnclaveSession {
  const backoff = options.backoff ?? createDefaultBackoff();
  const log = options.log ?? ((message: string) => console.error(message));
  const url = enclaveWsUrl(options.baseUrl);

  let state: EnclaveSessionState = "connecting";
  let sessionId: string | null = null;
  let stopped = false;
  let socket: WebSocket | undefined;
  let pingTimer: ReturnType<typeof setInterval> | undefined;
  let reconnectTimer: ReturnType<typeof setTimeout> | undefined;

  const clearPingTimer = (): void => {
    if (pingTimer !== undefined) {
      clearInterval(pingTimer);
      pingTimer = undefined;
    }
  };

  const clearReconnectTimer = (): void => {
    if (reconnectTimer !== undefined) {
      clearTimeout(reconnectTimer);
      reconnectTimer = undefined;
    }
  };

  /**
   * Belt-and-suspenders on top of Bun's automatic protocol pong: an
   * app-level ping keeps the server's `last_heartbeat_at` fresh even through
   * intermediaries that eat protocol frames.
   */
  const startPingTimer = (ws: WebSocket, heartbeatIntervalMs: number): void => {
    clearPingTimer();
    pingTimer = setInterval(() => {
      try {
        ws.send(JSON.stringify({ type: "ping", ts: Date.now() }));
      } catch {
        // A dead socket fires its close event; the retry policy takes over.
      }
    }, heartbeatIntervalMs);
  };

  const scheduleReconnect = (code: number): void => {
    if (stopped) return;
    const delay = backoff();
    state = "backoff";
    log(`enclave websocket closed (${code}); reconnecting in ${delay}ms`);
    reconnectTimer = setTimeout(() => {
      reconnectTimer = undefined;
      connect();
    }, delay);
  };

  const connect = (): void => {
    if (stopped) return;
    state = "connecting";

    let ws: WebSocket;
    try {
      ws = new WebSocket(url, { headers: { authorization: `Bearer ${options.token}` } });
    } catch (error) {
      log(
        `enclave websocket could not start: ${error instanceof Error ? error.message : String(error)}`,
      );
      scheduleReconnect(0);
      return;
    }
    socket = ws;

    ws.addEventListener("message", (event) => {
      const payload = parseObject(String(event.data));
      if (payload?.type !== "welcome") return;
      if (typeof payload.sessionId !== "string") return;
      if (typeof payload.heartbeatIntervalMs !== "number") return;

      sessionId = payload.sessionId;
      state = "ready";
      startPingTimer(ws, payload.heartbeatIntervalMs);
      log(`enclave session ready (sessionId ${sessionId})`);
    });

    ws.addEventListener("close", (event) => {
      clearPingTimer();
      if (socket !== ws || stopped) return;
      socket = undefined;

      if (TERMINAL_CLOSE_CODES.has(event.code)) {
        state = "terminal";
        log(TERMINAL_MESSAGE);
        return;
      }
      scheduleReconnect(event.code);
    });

    ws.addEventListener("error", () => {
      // The close event follows and drives the retry policy.
    });
  };

  connect();

  return {
    state: () => state,
    sessionId: () => sessionId,
    isReady: () => state === "ready",
    stop() {
      if (stopped) return;
      stopped = true;
      state = "closed";
      clearPingTimer();
      clearReconnectTimer();
      const ws = socket;
      socket = undefined;
      try {
        ws?.close(1000, "client shutdown");
      } catch {
        // Already gone.
      }
    },
  };
}

function parseObject(text: string): Record<string, unknown> | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return undefined;
  return parsed as Record<string, unknown>;
}
