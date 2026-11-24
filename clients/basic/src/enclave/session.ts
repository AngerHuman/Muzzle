/**
 * Enclave session over the frozen v1 WS contract (docs/protocol-v1.md):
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

/** Server-advertised ops limits (docs/protocol-v1.md); defaults mirror the server. */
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

/** Captured once at creation; mutating the options object has no effect. */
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

/** Immutable per-session inputs, resolved once in `createEnclaveSession`. */
interface SessionRuntime {
  url: string;
  token: string;
  backoff: () => number;
  log: (message: string) => void;
  staleDelayMs?: number;
}

/** Mutable session state; every handler below takes it explicitly. */
interface SessionState {
  state: EnclaveSessionState;
  sessionId: string | null;
  protocolVersion: number | null;
  capabilities: string[];
  limits: EnclaveLimits;
  duplicateCount: number;
  staleFromCloseMs: number | undefined;
  stopped: boolean;
  socket: WebSocket | undefined;
  pingTimer: ReturnType<typeof setInterval> | undefined;
  reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  messageCallbacks: Array<(payload: Record<string, unknown>) => void>;
  stateCallbacks: Array<(change: EnclaveSessionStateChange) => void>;
}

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

function setState(state: SessionState, next: EnclaveSessionState, closeCode?: number): void {
  state.state = next;
  for (const callback of state.stateCallbacks) {
    try {
      callback({ state: next, closeCode });
    } catch {
      // A subscriber defect must not break the session's retry machinery.
    }
  }
}

function clearPingTimer(state: SessionState): void {
  if (state.pingTimer === undefined) return;
  clearInterval(state.pingTimer);
  state.pingTimer = undefined;
}

function clearReconnectTimer(state: SessionState): void {
  if (state.reconnectTimer === undefined) return;
  clearTimeout(state.reconnectTimer);
  state.reconnectTimer = undefined;
}

/**
 * Belt-and-suspenders on top of Bun's automatic protocol pong: an
 * app-level ping keeps the server's `last_heartbeat_at` fresh even through
 * intermediaries that eat protocol frames.
 */
function startPingTimer(state: SessionState, ws: WebSocket, intervalMs: number): void {
  clearPingTimer(state);
  state.pingTimer = setInterval(() => {
    try {
      ws.send(JSON.stringify({ type: "ping", ts: Date.now() }));
    } catch {
      // A dead socket fires its close event; the retry policy takes over.
    }
  }, intervalMs);
}

/**
 * `4409` means another host owns the slot; retrying before the server's
 * advertised stale window elapses would just re-conflict. Wait it out plus
 * jitter. The close reason carries the window for clients that never saw a
 * `welcome`; once a `welcome` arrives its value is authoritative.
 */
function duplicateDelay(state: SessionState, runtime: SessionRuntime): number {
  if (runtime.staleDelayMs !== undefined) return runtime.staleDelayMs;
  const staleMs = state.staleFromCloseMs ?? state.limits.sessionStaleMs;
  return staleMs + 500 + Math.floor(Math.random() * 250);
}

function scheduleReconnect(
  state: SessionState,
  runtime: SessionRuntime,
  code: number,
  delayOverride?: number,
): void {
  if (state.stopped) return;
  const delay = delayOverride ?? runtime.backoff();
  setState(state, "backoff", code);
  runtime.log(`enclave websocket closed (${code}); reconnecting in ${delay}ms`);
  state.reconnectTimer = setTimeout(() => {
    state.reconnectTimer = undefined;
    connect(state, runtime);
  }, delay);
}

function isValidWelcome(payload: Record<string, unknown>): boolean {
  return (
    typeof payload.sessionId === "string" &&
    payload.sessionId !== "" &&
    typeof payload.heartbeatIntervalMs === "number" &&
    Number.isFinite(payload.heartbeatIntervalMs) &&
    payload.heartbeatIntervalMs > 0
  );
}

function readProtocolVersion(payload: Record<string, unknown>): number | null {
  return typeof payload.protocolVersion === "number" &&
    Number.isInteger(payload.protocolVersion) &&
    payload.protocolVersion > 0
    ? payload.protocolVersion
    : null;
}

function readCapabilities(payload: Record<string, unknown>): string[] {
  return Array.isArray(payload.capabilities)
    ? payload.capabilities.filter((item): item is string => typeof item === "string")
    : [];
}

function handleWelcome(
  state: SessionState,
  runtime: SessionRuntime,
  ws: WebSocket,
  payload: Record<string, unknown>,
): boolean {
  if (!isValidWelcome(payload)) {
    // No zombie `connecting`: close so the close handler reconnects.
    ws.close(1002, "bad_welcome");
    return false;
  }

  state.sessionId = payload.sessionId as string;
  // The welcome value is authoritative; a close-reason fallback captured
  // before this handshake must not outlive it.
  state.staleFromCloseMs = undefined;
  state.limits = parseLimits(payload.limits);
  state.protocolVersion = readProtocolVersion(payload);
  state.capabilities = readCapabilities(payload);
  state.duplicateCount = 0;
  setState(state, "ready");
  startPingTimer(state, ws, payload.heartbeatIntervalMs as number);
  runtime.log(`enclave session ready (sessionId ${state.sessionId})`);
  return true;
}

function onSocketMessage(
  state: SessionState,
  runtime: SessionRuntime,
  ws: WebSocket,
  event: MessageEvent,
): void {
  const payload = parseObject(String(event.data));
  if (!payload) return;

  if (payload.type === "welcome" && !handleWelcome(state, runtime, ws, payload)) return;

  for (const callback of state.messageCallbacks) {
    try {
      callback(payload);
    } catch {
      // Subscribers (the WsApi) own their errors; ops fail by timeout.
    }
  }
}

function handleDuplicateClose(
  state: SessionState,
  runtime: SessionRuntime,
  event: CloseEvent,
): void {
  const reasonStale = parseStaleFromCloseReason(event.reason);
  if (reasonStale !== undefined) state.staleFromCloseMs = reasonStale;
  state.duplicateCount += 1;

  if (state.duplicateCount >= DUPLICATE_LIMIT) {
    setState(state, "terminal", event.code);
    runtime.log(DUPLICATE_MESSAGE);
    return;
  }

  scheduleReconnect(state, runtime, event.code, duplicateDelay(state, runtime));
}

function onSocketClose(
  state: SessionState,
  runtime: SessionRuntime,
  ws: WebSocket,
  event: CloseEvent,
): void {
  clearPingTimer(state);
  if (state.socket !== ws || state.stopped) return;
  state.socket = undefined;

  if (TERMINAL_CLOSE_CODES.has(event.code)) {
    setState(state, "terminal", event.code);
    runtime.log(TERMINAL_MESSAGE);
    return;
  }

  if (event.code === DUPLICATE_CLOSE_CODE) {
    handleDuplicateClose(state, runtime, event);
    return;
  }

  scheduleReconnect(state, runtime, event.code);
}

function connect(state: SessionState, runtime: SessionRuntime): void {
  if (state.stopped) return;
  setState(state, "connecting");

  let ws: WebSocket;
  try {
    ws = new WebSocket(runtime.url, { headers: { authorization: `Bearer ${runtime.token}` } });
  } catch (error) {
    runtime.log(
      `enclave websocket could not start: ${error instanceof Error ? error.message : String(error)}`,
    );
    scheduleReconnect(state, runtime, 0);
    return;
  }
  state.socket = ws;

  ws.addEventListener("message", (event) => onSocketMessage(state, runtime, ws, event));
  ws.addEventListener("close", (event) => onSocketClose(state, runtime, ws, event));
  ws.addEventListener("error", () => {
    // The close event follows and drives the retry policy.
  });
}

export function createEnclaveSession(options: EnclaveSessionOptions): EnclaveSession {
  const runtime: SessionRuntime = {
    url: enclaveWsUrl(options.baseUrl),
    token: options.token,
    backoff: options.backoff ?? createDefaultBackoff(),
    log: options.log ?? ((message: string) => console.error(message)),
    staleDelayMs: options.staleDelayMs,
  };
  const state: SessionState = {
    state: "connecting",
    sessionId: null,
    protocolVersion: null,
    capabilities: [],
    limits: { ...DEFAULT_LIMITS },
    duplicateCount: 0,
    staleFromCloseMs: undefined,
    stopped: false,
    socket: undefined,
    pingTimer: undefined,
    reconnectTimer: undefined,
    messageCallbacks: [],
    stateCallbacks: [],
  };

  connect(state, runtime);

  return {
    state: () => state.state,
    sessionId: () => state.sessionId,
    isReady: () => state.state === "ready",
    protocolVersion: () => state.protocolVersion,
    capabilities: () => [...state.capabilities],
    limits: () => ({ ...state.limits }),
    hasSecretsProtocol: () => state.protocolVersion !== null && state.protocolVersion >= 1,
    send(payload) {
      const ws = state.socket;
      if (!ws || ws.readyState !== WebSocket.OPEN) return false;
      try {
        ws.send(JSON.stringify(payload));
        return true;
      } catch {
        return false;
      }
    },
    onMessage(callback) {
      state.messageCallbacks.push(callback);
    },
    onStateChange(callback) {
      state.stateCallbacks.push(callback);
    },
    stop() {
      if (state.stopped) return;
      state.stopped = true;
      clearPingTimer(state);
      clearReconnectTimer(state);
      const ws = state.socket;
      state.socket = undefined;
      setState(state, "closed");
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
