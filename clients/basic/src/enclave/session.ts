/**
 * Enclave session over the frozen v1 WS contract (server/README.md §8):
 * `GET /ws/enclave` with `Authorization: Bearer`, `welcome` → ready, and a
 * close-code driven retry policy — close codes are the binary's only
 * diagnostic channel.
 *
 * - `4401`/`4403` — terminal: the token is invalid or revoked; one stderr
 *   line, no retry.
 * - `4409` — another host holds the session. A single conflict is a legitimate
 *   flap (retryable), but every retry waits out the server's stale window
 *   instead of the normal backoff; three consecutive conflicts are terminal
 *   ("duplicate binary"). The window comes from `welcome.limits.sessionStaleMs`
 *   with `+500..750 ms` jitter, or — for a client rejected before its first
 *   welcome — from the additive `stale_ms` in the close reason
 *   (`session_conflict;stale_ms=<n>`).
 * - anything else (`4408`/`1001`/`1006`/`1011`/…) — transient: reconnect
 *   with backoff. A connect that never succeeds keeps trying.
 * - a malformed `welcome` (bad `sessionId`/`heartbeatIntervalMs`) closes the
 *   socket with `1002 bad_welcome`; the close handler schedules a fresh
 *   handshake, so the client never sits in a zombie `connecting` state.
 *
 * Diagnostics go to the injected `log` (stderr by default). NOTHING is ever
 * written to stdout: stdout is the JSON-RPC channel.
 */

export type EnclaveSessionState = "connecting" | "ready" | "backoff" | "terminal" | "closed";

export interface EnclaveSessionStateChange {
  state: EnclaveSessionState;
  /** The observed close code for close-driven transitions. */
  closeCode?: number;
}

/** Server-advertised ops limits (server/README.md §8); defaults mirror the server. */
export interface EnclaveLimits {
  maxOpFrameBytes: number;
  maxConcurrentOps: number;
  opsPerWindow: number;
  windowMs: number;
  sessionStaleMs: number;
}

export interface EnclaveSession {
  state(): EnclaveSessionState;
  /** `sessionId` from the last `welcome`; null before the first one. */
  sessionId(): string | null;
  isReady(): boolean;
  /** Ops protocol version from `welcome`; null on pre-ops servers. */
  protocolVersion(): number | null;
  /** Methods advertised by `welcome.capabilities`; empty on pre-ops servers. */
  capabilities(): string[];
  /** Limits from the last `welcome`, or the server defaults before one arrives. */
  limits(): EnclaveLimits;
  /** True when the server advertised the M2 ops protocol. */
  hasSecretsProtocol(): boolean;
  /** Sends a JSON payload; false when the socket is gone (never throws). */
  send(payload: unknown): boolean;
  /** Calls `callback` for every parsed JSON message from the server. */
  onMessage(callback: (payload: Record<string, unknown>) => void): void;
  /** Calls `callback` on every state transition. */
  onStateChange(callback: (change: EnclaveSessionStateChange) => void): void;
  /** Stops retries and closes the current socket; final state "closed". */
  stop(): void;
}

export interface EnclaveSessionOptions {
  baseUrl: string;
  token: string;
  /** Called before every reconnect; defaults to 1 s doubling, capped at 30 s. */
  backoff?: () => number;
  /**
   * Wait applied after a `4409` before reconnecting. Defaults to the stale
   * window advertised in `welcome` (or carried by the close reason when no
   * welcome was ever received) plus `500..750 ms` of jitter.
   */
  staleDelayMs?: number;
  /** Diagnostics sink; defaults to stderr. */
  log?: (message: string) => void;
}

const TERMINAL_CLOSE_CODES = new Set([4401, 4403]);
const TERMINAL_MESSAGE = "enclave rejected: token invalid or revoked";
const DUPLICATE_CLOSE_CODE = 4409;
const DUPLICATE_LIMIT = 3;
const DUPLICATE_MESSAGE = "this binary appears to be a duplicate; another host holds the session";
const STALE_MS_IN_REASON = /(?:^|;)stale_ms=(\d+)(?:;|$)/;
/** Upper bound for a close-reason stale window; anything larger falls back. */
const MAX_CLOSE_REASON_STALE_MS = 86_400_000;
const DEFAULT_LIMITS: EnclaveLimits = {
  maxOpFrameBytes: 131_072,
  maxConcurrentOps: 4,
  opsPerWindow: 20,
  windowMs: 10_000,
  sessionStaleMs: 60_000,
};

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

/**
 * Reads the additive `stale_ms` carried by the `4409` close reason
 * (`session_conflict;stale_ms=<n>`). A client rejected before `welcome` has no
 * advertised limits, so the close reason is its only source for the stale
 * window. Malformed, absent or out-of-range values fall back to the caller.
 */
export function parseStaleFromCloseReason(reason: string): number | undefined {
  const match = STALE_MS_IN_REASON.exec(reason);
  if (!match) return undefined;

  const value = Number(match[1]);
  return Number.isInteger(value) && value >= 1 && value <= MAX_CLOSE_REASON_STALE_MS
    ? value
    : undefined;
}

export function createEnclaveSession(options: EnclaveSessionOptions): EnclaveSession {
  const backoff = options.backoff ?? createDefaultBackoff();
  const log = options.log ?? ((message: string) => console.error(message));
  const url = enclaveWsUrl(options.baseUrl);

  let state: EnclaveSessionState = "connecting";
  let sessionId: string | null = null;
  let protocolVersionValue: number | null = null;
  let capabilitiesValue: string[] = [];
  let limitsValue: EnclaveLimits = { ...DEFAULT_LIMITS };
  let duplicateCount = 0;
  let staleFromCloseMs: number | undefined;
  let stopped = false;
  let socket: WebSocket | undefined;
  let pingTimer: ReturnType<typeof setInterval> | undefined;
  let reconnectTimer: ReturnType<typeof setTimeout> | undefined;

  const messageCallbacks: Array<(payload: Record<string, unknown>) => void> = [];
  const stateCallbacks: Array<(change: EnclaveSessionStateChange) => void> = [];

  const setState = (next: EnclaveSessionState, closeCode?: number): void => {
    state = next;
    for (const callback of stateCallbacks) {
      try {
        callback({ state: next, closeCode });
      } catch {
        // A subscriber defect must not break the session's retry machinery.
      }
    }
  };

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
  const startPingTimer = (ws: WebSocket, intervalMs: number): void => {
    clearPingTimer();
    pingTimer = setInterval(() => {
      try {
        ws.send(JSON.stringify({ type: "ping", ts: Date.now() }));
      } catch {
        // A dead socket fires its close event; the retry policy takes over.
      }
    }, intervalMs);
  };

  /**
   * `4409` means another host owns the slot; retrying before the server's
   * advertised stale window elapses would just re-conflict. Wait it out plus
   * jitter. The close reason carries the window for clients that never saw a
   * `welcome`; once a `welcome` arrives its value is authoritative.
   */
  const duplicateDelay = (): number => {
    if (options.staleDelayMs !== undefined) return options.staleDelayMs;
    const staleMs = staleFromCloseMs ?? limitsValue.sessionStaleMs;
    return staleMs + 500 + Math.floor(Math.random() * 250);
  };

  const scheduleReconnect = (code: number, delayOverride?: number): void => {
    if (stopped) return;
    const delay = delayOverride ?? backoff();
    setState("backoff", code);
    log(`enclave websocket closed (${code}); reconnecting in ${delay}ms`);
    reconnectTimer = setTimeout(() => {
      reconnectTimer = undefined;
      connect();
    }, delay);
  };

  const connect = (): void => {
    if (stopped) return;
    setState("connecting");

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
      if (!payload) return;

      if (payload.type === "welcome") {
        if (
          typeof payload.sessionId !== "string" ||
          payload.sessionId === "" ||
          typeof payload.heartbeatIntervalMs !== "number" ||
          !Number.isFinite(payload.heartbeatIntervalMs) ||
          payload.heartbeatIntervalMs <= 0
        ) {
          // No zombie `connecting`: close so the close handler reconnects.
          ws.close(1002, "bad_welcome");
          return;
        }

        sessionId = payload.sessionId;
        // The welcome value is authoritative; a close-reason fallback captured
        // before this handshake must not outlive it.
        staleFromCloseMs = undefined;
        limitsValue = parseLimits(payload.limits);
        protocolVersionValue =
          typeof payload.protocolVersion === "number" &&
          Number.isInteger(payload.protocolVersion) &&
          payload.protocolVersion > 0
            ? payload.protocolVersion
            : null;
        capabilitiesValue = Array.isArray(payload.capabilities)
          ? payload.capabilities.filter((item): item is string => typeof item === "string")
          : [];
        duplicateCount = 0;
        setState("ready");
        startPingTimer(ws, payload.heartbeatIntervalMs);
        log(`enclave session ready (sessionId ${sessionId})`);
      }

      for (const callback of messageCallbacks) {
        try {
          callback(payload);
        } catch {
          // Subscribers (the WsApi) own their errors; ops fail by timeout.
        }
      }
    });

    ws.addEventListener("close", (event) => {
      clearPingTimer();
      if (socket !== ws || stopped) return;
      socket = undefined;

      if (TERMINAL_CLOSE_CODES.has(event.code)) {
        setState("terminal", event.code);
        log(TERMINAL_MESSAGE);
        return;
      }

      if (event.code === DUPLICATE_CLOSE_CODE) {
        const reasonStale = parseStaleFromCloseReason(event.reason);
        if (reasonStale !== undefined) staleFromCloseMs = reasonStale;
        duplicateCount += 1;
        if (duplicateCount >= DUPLICATE_LIMIT) {
          setState("terminal", event.code);
          log(DUPLICATE_MESSAGE);
          return;
        }
        scheduleReconnect(event.code, duplicateDelay());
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
    protocolVersion: () => protocolVersionValue,
    capabilities: () => [...capabilitiesValue],
    limits: () => ({ ...limitsValue }),
    hasSecretsProtocol: () => protocolVersionValue !== null && protocolVersionValue >= 1,
    send(payload) {
      const ws = socket;
      if (!ws || ws.readyState !== WebSocket.OPEN) return false;
      try {
        ws.send(JSON.stringify(payload));
        return true;
      } catch {
        return false;
      }
    },
    onMessage(callback) {
      messageCallbacks.push(callback);
    },
    onStateChange(callback) {
      stateCallbacks.push(callback);
    },
    stop() {
      if (stopped) return;
      stopped = true;
      clearPingTimer();
      clearReconnectTimer();
      const ws = socket;
      socket = undefined;
      setState("closed");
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

function positiveNumber(value: unknown, fallback: number): number {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? value : fallback;
}

/** Each advertised limit is validated independently; a bad field falls back. */
function parseLimits(raw: unknown): EnclaveLimits {
  const source =
    typeof raw === "object" && raw !== null && !Array.isArray(raw)
      ? (raw as Record<string, unknown>)
      : {};

  return {
    maxOpFrameBytes: positiveNumber(source.maxOpFrameBytes, DEFAULT_LIMITS.maxOpFrameBytes),
    maxConcurrentOps: positiveNumber(source.maxConcurrentOps, DEFAULT_LIMITS.maxConcurrentOps),
    opsPerWindow: positiveNumber(source.opsPerWindow, DEFAULT_LIMITS.opsPerWindow),
    windowMs: positiveNumber(source.windowMs, DEFAULT_LIMITS.windowMs),
    sessionStaleMs: positiveNumber(source.sessionStaleMs, DEFAULT_LIMITS.sessionStaleMs),
  };
}
