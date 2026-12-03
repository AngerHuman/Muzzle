import { X509Certificate } from "node:crypto";
import {
  encodeFrame,
  FRAME_BYE,
  FrameParser,
  FrameTooLarge,
  frameTypeForPayload,
} from "@muzzle/protocol/frame";
import {
  normalizeFingerprint,
  pinsHashOfFingerprints,
  pinsOfPem,
  spkiPinOfCertificate,
  TLS_SIGALGS_WITH_MLDSA,
} from "@muzzle/protocol/x509";

/**
 * Exclave session over the Muzzle TCP contract (`docs/protocol-v1.md`,
 * `muzzle-tcp-v1`): a direct TLS connection to the server's dedicated exclave
 * port with mutual authentication — the binary presents its embedded
 * self-signed client certificate, and the server certificate is pinned
 * (embedded as the only trust anchor): a MITM/rogue server fails the
 * per-connection fingerprint check in `open` and lands in terminal `4402`.
 *
 * Server identity is deliberately name-agnostic: the anchor is the certificate
 * itself, not the hostname it is dialed by, so a binary works unchanged over
 * `http://muzzle`, a MagicDNS name or a bare IP. Chain/hostname verification
 * (`rejectUnauthorized`) is therefore off — see the comment in `connect` for
 * why Bun's built-in hostname check must never gate the handshake.
 *
 * After the handshake every message is a binary frame
 * (`uint32BE len | uint8 type | JSON`); a server-initiated close arrives as a
 * `bye` frame carrying the close code.
 *
 * Close-code retry policy:
 * - `4401`/`4402`/`4403` — terminal: bad/revoked client certificate or
 *   untrusted server identity; one stderr line, no retry.
 * - `4409` — another host holds the session; waits out the stale window +
 *   jitter, 3 consecutive conflicts → terminal ("duplicate binary").
 * - anything else (`4408`/`1001`/`1002`/`1006`/`1011`/…) — transient:
 *   reconnect with backoff.
 */

export type ExclaveSessionState = "connecting" | "ready" | "backoff" | "terminal" | "closed";

export interface ExclaveSessionStateChange {
  state: ExclaveSessionState;
  /** The observed close code for close-driven transitions. */
  closeCode?: number;
}

/** Server-advertised ops limits (docs/protocol-v1.md); defaults mirror the server. */
export interface ExclaveLimits {
  maxOpFrameBytes: number;
  maxConcurrentOps: number;
  opsPerWindow: number;
  windowMs: number;
  sessionStaleMs: number;
}

export interface ExclaveSession {
  state(): ExclaveSessionState;
  /** `sessionId` from the last `welcome`; null before the first one. */
  sessionId(): string | null;
  isReady(): boolean;
  /** Ops protocol version from `welcome`; null on pre-ops servers. */
  protocolVersion(): number | null;
  /** Methods advertised by `welcome.capabilities`; empty on pre-ops servers. */
  capabilities(): string[];
  /** Limits from the last `welcome`, or the server defaults before one arrives. */
  limits(): ExclaveLimits;
  /** True when the server advertised the M2 ops protocol. */
  hasSecretsProtocol(): boolean;
  /** Sends a JSON payload as one binary frame; false when the socket is gone. */
  send(payload: unknown): boolean;
  /** Writes an already-encoded frame (encodeFrame output); false when the socket is gone. */
  sendWire(wire: Buffer): boolean;
  /** Calls `callback` for every parsed JSON message from the server. */
  onMessage(callback: (payload: Record<string, unknown>) => void): void;
  /** Calls `callback` on every state transition. */
  onStateChange(callback: (change: ExclaveSessionStateChange) => void): void;
  /** Stops retries and closes the current socket; final state "closed". */
  stop(): void;
}

export interface ExclaveSessionOptions {
  baseUrl: string;
  /** Exclave mTLS TCP port on the server host. */
  tcpPort: number;
  /** Self-signed client certificate (PEM). */
  clientCert: string;
  /** Private key (PEM) matching `clientCert`. */
  clientKey: string;
  /** Primary server TLS certificate (PEM), pinned as a trust anchor. */
  serverCert: string;
  /** All trusted server certs (PEM); any fingerprint256 match is accepted. Defaults to `[serverCert]`. */
  serverCerts?: string[];
  /** Called before every reconnect; defaults to 1 s doubling, capped at 30 s. */
  backoff?: () => number;
  /**
   * Wait applied after a `4409` before reconnecting. Defaults to the stale
   * window advertised in `welcome` (or carried by the bye reason when no
   * welcome was ever received) plus `500..750 ms` of jitter.
   */
  staleDelayMs?: number;
  /**
   * Watchdog from dialing until the first server response bytes. Covers both
   * a hanging `connect` and a TCP-established socket whose TLS handshake
   * never completes — both would otherwise leave the session in
   * `connecting` forever with zero diagnostics. Defaults to 15 s.
   */
  welcomeTimeoutMs?: number;
  /** Diagnostics sink; defaults to stderr. */
  log?: (message: string) => void;
}

/**
 * sigalgs override when ML-DSA-65 is used on either side; else undefined. Bun 1.4.5
 * omits `mldsa65` from its default `signature_algorithms`, so an ML-DSA pin or client
 * cert requires the explicit list.
 */
function tlsSigalgsForPins(
  serverKeyTypes: Array<string | null>,
  clientCert: string,
): string | undefined {
  let clientType: string | null = null;
  try {
    clientType = new X509Certificate(clientCert).publicKey.asymmetricKeyType ?? null;
  } catch {
    clientType = null;
  }
  return serverKeyTypes.some((type) => type === "ml-dsa-65") || clientType === "ml-dsa-65"
    ? TLS_SIGALGS_WITH_MLDSA
    : undefined;
}

const TERMINAL_MESSAGE = "exclave rejected: client certificate invalid or revoked";
const UNTRUSTED_SERVER_CODE = 4402;
const UNTRUSTED_SERVER_MESSAGE =
  "exclave rejected server: TLS certificate pin check failed (possible MITM)";
const DUPLICATE_LIMIT = 3;
const DUPLICATE_MESSAGE = "this binary appears to be a duplicate; another host holds the session";

type CloseAction = "terminal" | "duplicate" | "transient";

/**
 * The whole close-code policy in one table. 4401/4402/4403 are terminal,
 * 4409 means another host holds the session, everything else is transient.
 * (4402 via a real pin mismatch is handled by `classifyClose`, not the table.)
 */
const CLOSE_POLICY: Record<number, { action: CloseAction; message?: string }> = {
  4401: { action: "terminal", message: TERMINAL_MESSAGE },
  4402: { action: "terminal", message: UNTRUSTED_SERVER_MESSAGE },
  4403: { action: "terminal", message: TERMINAL_MESSAGE },
  4409: { action: "duplicate" },
};

interface CloseVerdict {
  action: CloseAction;
  terminalCode?: number;
  message?: string;
}

/**
 * Single entry point for close classification: a pinned-cert mismatch is
 * always terminal 4402, otherwise the table decides, and a silent 1006 whose
 * error text looks like a certificate failure is treated as 4402 as well.
 */
function classifyClose(
  code: number,
  lastError: string | undefined,
  pinMismatch: boolean,
): CloseVerdict {
  if (pinMismatch) {
    return {
      action: "terminal",
      terminalCode: UNTRUSTED_SERVER_CODE,
      message: UNTRUSTED_SERVER_MESSAGE,
    };
  }
  const entry = Object.hasOwn(CLOSE_POLICY, code) ? CLOSE_POLICY[code] : undefined;
  if (entry) {
    return {
      action: entry.action,
      terminalCode: entry.action === "terminal" ? code : undefined,
      message: entry.message,
    };
  }
  if (code === 1006 && lastError !== undefined && isUntrustedServerError(lastError)) {
    return {
      action: "terminal",
      terminalCode: UNTRUSTED_SERVER_CODE,
      message: UNTRUSTED_SERVER_MESSAGE,
    };
  }
  return { action: "transient" };
}
const STALE_MS_IN_REASON = /(?:^|;)stale_ms=(\d+)(?:;|$)/;
/** Upper bound for a close-reason stale window; anything larger falls back. */
const MAX_CLOSE_REASON_STALE_MS = 86_400_000;
/** Wire-frame cap: inner cap + TLS/frame overhead headroom. */
const WIRE_FRAME_CAP = 524_288;
const DEFAULT_LIMITS: ExclaveLimits = {
  maxOpFrameBytes: 131_072,
  maxConcurrentOps: 4,
  opsPerWindow: 20,
  windowMs: 10_000,
  sessionStaleMs: 60_000,
};
/** Default for the `welcomeTimeoutMs` watchdog (see `ExclaveSessionOptions`). */
const DEFAULT_WELCOME_TIMEOUT_MS = 15_000;

type TcpSocket = Bun.Socket<undefined>;

/** Immutable per-session inputs, resolved once in `createExclaveSession`. */
interface SessionRuntime {
  host: string;
  tcpPort: number;
  clientCert: string;
  clientKey: string;
  /** All trusted server certs (PEM); used as the `ca` bundle for the handshake. */
  serverCerts: string[];
  /** The `ca` bundle built once from `serverCerts` (rebuilt per connect otherwise). */
  caBundle: string;
  /** sha256 fingerprints of every pinned server certificate (hex, normalized). */
  serverCertFingerprints: Set<string>;
  /** RFC 7469 SPKI pins (`sha256/<base64>`) of every pinned server cert. */
  serverSpkiPins: Set<string>;
  /**
   * sha256 over the sorted fingerprints of every pinned server cert, reported
   * in a `pins` frame after each `welcome` — the rotation-gate attestation
   * that this binary embeds the expected server certificates.
   */
  pinsHash: string;
  /** TLS sigalgs when an ML-DSA-65 pin is present; undefined = Bun default. */
  sigalgs: string | undefined;
  backoff: () => number;
  log: (message: string) => void;
  staleDelayMs?: number;
  /** Watchdog window from dialing to the first server bytes. */
  welcomeTimeoutMs: number;
}

/** Mutable session state; every handler below takes it explicitly. */
interface SessionState {
  state: ExclaveSessionState;
  sessionId: string | null;
  protocolVersion: number | null;
  capabilities: string[];
  limits: ExclaveLimits;
  duplicateCount: number;
  staleFromCloseMs: number | undefined;
  stopped: boolean;
  socket: TcpSocket | undefined;
  /**
   * Bumped by every connect attempt (and by the watchdog firing); socket
   * callbacks carry the generation they belong to, so a zombie socket from
   * a superseded attempt can never touch the live session state.
   */
  connectGen: number;
  /** First-server-bytes watchdog timer for the current attempt. */
  welcomeTimer: ReturnType<typeof setTimeout> | undefined;
  /** True once the current attempt received anything from the server. */
  receivedAny: boolean;
  /** Set in `open` when the peer certificate fingerprint != pinned server cert. */
  pinMismatch: boolean;
  /** Last socket error text (only a narrow certificate-related match means 4402). */
  lastError: string | undefined;
  parser: FrameParser;
  /** Close code/reason delivered by a `bye` frame before the socket closed. */
  byeCode: number | undefined;
  byeReason: string;
  pingTimer: ReturnType<typeof setInterval> | undefined;
  reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  messageCallbacks: Array<(payload: Record<string, unknown>) => void>;
  stateCallbacks: Array<(change: ExclaveSessionStateChange) => void>;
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
 * Reads the additive `stale_ms` carried by the `4409` bye reason
 * (`session_conflict;stale_ms=<n>`).
 */
export function parseStaleFromCloseReason(reason: string): number | undefined {
  const match = STALE_MS_IN_REASON.exec(reason);
  if (!match) return undefined;

  const value = Number(match[1]);
  return Number.isInteger(value) && value >= 1 && value <= MAX_CLOSE_REASON_STALE_MS
    ? value
    : undefined;
}

function setState(state: SessionState, next: ExclaveSessionState, closeCode?: number): void {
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
 * Watchdog for the current connect attempt: from dialing until the first
 * server bytes. Some failure modes are silent both ways — a hanging
 * `Bun.connect` or a TCP-established socket whose TLS handshake never
 * completes produce no error and no close — and would strand the session in
 * `connecting` forever. On expiry the attempt is detached (`connectGen`),
 * its socket is killed and the session retries with a clear log line.
 */
function startWelcomeTimer(state: SessionState, runtime: SessionRuntime, gen: number): void {
  clearWelcomeTimer(state);
  if (state.stopped) return;

  state.welcomeTimer = setTimeout(() => {
    state.welcomeTimer = undefined;
    // A zombie check first: a newer attempt (or close) already owns the state.
    if (state.stopped || gen !== state.connectGen) return;

    state.connectGen += 1; // detach the stalled attempt's socket callbacks
    clearWelcomeTimer(state);
    const socket = state.socket;
    state.socket = undefined;
    state.lastError = undefined;
    state.pinMismatch = false;

    if (socket) {
      try {
        socket.terminate();
      } catch {
        // Already gone.
      }
    }

    runtime.log(
      `exclave channel stalled: no server response from ${runtime.host}:${runtime.tcpPort} ` +
        `within ${runtime.welcomeTimeoutMs}ms — the TLS handshake did not complete ` +
        `(wrong address, silent drop, or a server-side failure); retrying`,
    );
    scheduleReconnect(state, runtime, 1006);
  }, runtime.welcomeTimeoutMs);
}

function clearWelcomeTimer(state: SessionState): void {
  if (state.welcomeTimer === undefined) return;
  clearTimeout(state.welcomeTimer);
  state.welcomeTimer = undefined;
}

function sendFrame(state: SessionState, payload: unknown): boolean {
  return sendWire(state, encodeFrame(frameTypeForPayload(payload), payload));
}

/** Writes an already-encoded frame without re-serializing it. */
function sendWire(state: SessionState, wire: Buffer): boolean {
  const socket = state.socket;
  if (!socket) return false;
  try {
    socket.write(wire);
    return true;
  } catch {
    return false;
  }
}

/** App-level ping keeps the server's `last_heartbeat_at` fresh. */
function startPingTimer(state: SessionState, intervalMs: number): void {
  clearPingTimer(state);
  state.pingTimer = setInterval(() => {
    sendFrame(state, { type: "ping", ts: Date.now() });
  }, intervalMs);
}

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
  runtime.log(`exclave channel closed (${code}); reconnecting in ${delay}ms`);
  state.reconnectTimer = setTimeout(() => {
    state.reconnectTimer = undefined;
    void connect(state, runtime);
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
  payload: Record<string, unknown>,
): boolean {
  if (!isValidWelcome(payload)) {
    // No zombie `connecting`: close so the close handler reconnects.
    closeSocket(state, 1002, "bad_welcome");
    return false;
  }

  state.sessionId = payload.sessionId as string;
  state.staleFromCloseMs = undefined;
  state.limits = parseLimits(payload.limits);
  state.protocolVersion = readProtocolVersion(payload);
  state.capabilities = readCapabilities(payload);
  state.duplicateCount = 0;
  setState(state, "ready");
  startPingTimer(state, payload.heartbeatIntervalMs as number);
  // Attest the embedded server-pin set on every (re)connect: the rotation
  // gate uses it to tell an upgraded binary from one that merely stays online.
  sendFrame(state, { type: "pins", pinsHash: runtime.pinsHash });
  runtime.log(`exclave session ready (sessionId ${state.sessionId})`);
  return true;
}

function dispatchMessage(
  state: SessionState,
  runtime: SessionRuntime,
  payload: Record<string, unknown>,
): void {
  if (payload.type === "welcome" && !handleWelcome(state, runtime, payload)) return;

  // Answer server-initiated pings (hub heartbeat) so the channel is not
  // one-way; our own app-level ping timer stays as the liveness fallback.
  if (payload.type === "ping") {
    sendFrame(state, {
      type: "pong",
      ts: typeof payload.ts === "number" ? payload.ts : null,
    });
    return;
  }

  for (const callback of state.messageCallbacks) {
    try {
      callback(payload);
    } catch {
      // Subscribers (the api) own their errors; ops fail by timeout.
    }
  }
}

function onData(state: SessionState, runtime: SessionRuntime, chunk: Buffer): void {
  if (state.stopped) return;

  // Any bytes mean the handshake completed and the server spoke; the watchdog
  // has done its job.
  if (!state.receivedAny) {
    state.receivedAny = true;
    clearWelcomeTimer(state);
  }

  let frames: ReturnType<FrameParser["push"]>;
  try {
    frames = state.parser.push(chunk);
  } catch (error) {
    if (error instanceof FrameTooLarge) {
      closeSocket(state, 1009, "frame_too_large");
      return;
    }
    throw error;
  }

  for (const frame of frames) {
    if (frame.type === FRAME_BYE) {
      let bye: { code?: unknown; reason?: unknown } = {};
      try {
        bye = JSON.parse(frame.payloadText) as { code?: unknown; reason?: unknown };
      } catch {
        // Malformed bye: fall through to a plain socket close.
      }
      state.byeCode = typeof bye.code === "number" ? bye.code : 1002;
      state.byeReason = typeof bye.reason === "string" ? bye.reason : "bye";
      const socket = state.socket;
      try {
        socket?.end();
      } catch {
        // Already closing.
      }
      return;
    }

    const payload = parseObject(frame.payloadText);
    if (!payload) {
      closeSocket(state, 1002, "protocol_error");
      return;
    }
    dispatchMessage(state, runtime, payload);
  }
}

function handleDuplicateClose(
  state: SessionState,
  runtime: SessionRuntime,
  code: number,
  reason: string,
): void {
  const reasonStale = parseStaleFromCloseReason(reason);
  if (reasonStale !== undefined) state.staleFromCloseMs = reasonStale;
  state.duplicateCount += 1;

  if (state.duplicateCount >= DUPLICATE_LIMIT) {
    setState(state, "terminal", code);
    runtime.log(DUPLICATE_MESSAGE);
    return;
  }

  scheduleReconnect(state, runtime, code, duplicateDelay(state, runtime));
}

function onSocketClose(state: SessionState, runtime: SessionRuntime): void {
  clearPingTimer(state);
  clearWelcomeTimer(state);
  if (state.stopped) return;
  const socket = state.socket;
  if (!socket) return;
  state.socket = undefined;

  const hadBye = state.byeCode !== undefined;
  const code = state.byeCode ?? 1006;
  const reason = state.byeReason;
  const silent = !hadBye && !state.receivedAny;
  state.byeCode = undefined;
  state.byeReason = "";
  const lastError = state.lastError;
  state.lastError = undefined;
  const pinMismatch = state.pinMismatch;
  state.pinMismatch = false;

  // A pinned-server-cert mismatch is terminal 4402 regardless of whether a
  // (possibly forged) bye frame arrived before the terminate took effect.
  const verdict = classifyClose(code, hadBye ? undefined : lastError, pinMismatch);
  if (verdict.action === "terminal") {
    setState(state, "terminal", verdict.terminalCode);
    runtime.log(verdict.message ?? TERMINAL_MESSAGE);
    return;
  }

  if (verdict.action === "duplicate") {
    handleDuplicateClose(state, runtime, code, reason);
    return;
  }

  // A close before any server bytes is the classic silent TLS failure: the
  // handshake was aborted and the server never spoke (or could not — an
  // interceptor dropped it). Say so instead of a bare `1006`.
  if (silent && !pinMismatch) {
    runtime.log(
      `exclave channel: ${runtime.host}:${runtime.tcpPort} closed the connection ` +
        `before sending any data — usually a failed TLS handshake; check the dial ` +
        `address and the server logs (server identity is the pinned certificate, ` +
        `not the hostname)`,
    );
  }

  scheduleReconnect(state, runtime, code);
}

function closeSocket(state: SessionState, code: number, reason: string): void {
  const socket = state.socket;
  if (!socket) return;
  state.byeCode = code;
  state.byeReason = reason;
  try {
    socket.write(encodeFrame(FRAME_BYE, { code, reason }));
  } catch {
    // Already gone.
  }
  try {
    socket.end();
  } catch {
    // Already gone; the close event drives the retry policy.
  }
}

/**
 * Only a real certificate/pin mismatch is terminal 4402. Generic network or
 * transient TLS errors (handshake resets, timeouts, resets mid-handshake)
 * must keep retrying, so they are deliberately NOT matched here.
 */
function isUntrustedServerError(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return /pin mismatch|certificate|self-signed/i.test(message);
}

/**
 * Server identity is pinned on every open by certificate fingerprint AND by
 * SPKI pin (RFC 7469): a certificate reissued with the same key still matches
 * its SPKI pin, so that rotation does not require rebuilding every binary.
 */
function serverCertMatches(
  socket: TcpSocket,
  trustedFingerprints: Set<string>,
  trustedSpkiPins: Set<string>,
): boolean {
  try {
    const peer = socket.getPeerX509Certificate();
    if (!peer) return false;
    if (trustedFingerprints.has(normalizeFingerprint(peer.fingerprint256))) return true;
    return trustedSpkiPins.has(spkiPinOfCertificate(peer));
  } catch {
    return false;
  }
}

async function connect(state: SessionState, runtime: SessionRuntime): Promise<void> {
  if (state.stopped) return;
  state.byeCode = undefined;
  state.byeReason = "";
  state.pinMismatch = false;
  state.receivedAny = false;
  setState(state, "connecting");

  // Supersede any previous attempt: its late socket callbacks become no-ops.
  state.connectGen += 1;
  const gen = state.connectGen;
  startWelcomeTimer(state, runtime, gen);

  let socket: TcpSocket;
  try {
    socket = await Bun.connect({
      hostname: runtime.host,
      port: runtime.tcpPort,
      tls: {
        cert: runtime.clientCert,
        key: runtime.clientKey,
        // Kept for handshake compatibility: BoringSSL only completes the
        // handshake against a known anchor when the embedded cert is offered.
        // All pinned certs go into the bundle joined with a newline plus a
        // trailing newline — fused PEM blocks parse as a single anchor.
        ca: runtime.caBundle,
        serverName: runtime.host,
        // Bun 1.4.5 does not offer mldsa65 unless asked — see tlsSigalgsForPins.
        ...(runtime.sigalgs !== undefined ? { sigalgs: runtime.sigalgs } : {}),
        // Identity is the embedded server certificate, verified by the
        // fingerprint pin in `open` below — deliberately NOT by X.509 chain
        // and hostname validation. On Linux, Bun's `rejectUnauthorized`
        // also enforces a SAN/hostname match, which would tie every binary
        // to whatever DNS name the server certificate happens to carry:
        // dialing the server by a name missing from the SAN (an IP, a
        // MagicDNS alias, a renamed host) aborts the handshake with zero
        // bytes and no error — silently. The pin is stricter than
        // CA+hostname verification (an exact-match certificate, not a
        // chain), so nothing is lost by turning the hostname check off.
        rejectUnauthorized: false,
      },
      socket: {
        open: (socket) => {
          if (state.stopped || gen !== state.connectGen) return;
          // Bun 1.4.x does not reliably enforce `ca` pinning on the client,
          // so the pinned server certificate is verified by fingerprint here.
          // terminate() (SO_LINGER=0) kills the socket immediately: end() would
          // only send FIN and let a rogue server slip a forged bye frame in.
          if (!serverCertMatches(socket, runtime.serverCertFingerprints, runtime.serverSpkiPins)) {
            state.pinMismatch = true;
            state.lastError = "TLS certificate pin mismatch (certificate verify failed)";
            try {
              socket.terminate();
            } catch {
              // Already gone.
            }
          }
        },
        data: (_socket, chunk) => {
          if (state.stopped || gen !== state.connectGen) return;
          // Defense-in-depth: terminate() in `open` does not currently let data
          // through, but a frame from a peer that failed the pin check must never
          // be parsed — a forged bye could otherwise drive the close policy.
          if (state.pinMismatch) return;
          onData(state, runtime, chunk);
        },
        close: () => {
          if (gen !== state.connectGen) return; // zombie socket from a superseded attempt
          clearWelcomeTimer(state);
          onSocketClose(state, runtime);
        },
        error: (_socket, error) => {
          if (state.stopped || gen !== state.connectGen) return;
          // The close event follows and drives the retry policy; remember the
          // error text so a TLS pin failure can be classified as 4402.
          state.lastError = error.message;
        },
      },
    });
  } catch (error) {
    if (state.stopped || gen !== state.connectGen) return;
    clearWelcomeTimer(state);
    if (isUntrustedServerError(error)) {
      setState(state, "terminal", UNTRUSTED_SERVER_CODE);
      runtime.log(UNTRUSTED_SERVER_MESSAGE);
      return;
    }
    runtime.log(
      `exclave channel could not connect: ${error instanceof Error ? error.message : String(error)}`,
    );
    scheduleReconnect(state, runtime, 0);
    return;
  }

  // The watchdog fired while `connect` was in flight: this socket belongs to
  // a superseded attempt — kill it and let the newer attempt own the session.
  if (state.stopped || gen !== state.connectGen) {
    try {
      socket.terminate();
    } catch {
      // Already gone.
    }
    return;
  }

  state.socket = socket;
}

export function createExclaveSession(options: ExclaveSessionOptions): ExclaveSession {
  const url = new URL(options.baseUrl);
  const serverCerts = options.serverCerts ?? [options.serverCert];
  // One X509Certificate parse per pinned cert; fingerprint, SPKI pin, key
  // type and the pinsHash all derive from it.
  const parsedPins = serverCerts.map((pem) => pinsOfPem(pem));
  const fingerprints = parsedPins.map((pins) => pins.fingerprint);
  const runtime: SessionRuntime = {
    host: url.hostname,
    tcpPort: options.tcpPort,
    clientCert: options.clientCert,
    clientKey: options.clientKey,
    serverCerts,
    caBundle: `${serverCerts.map((pem) => pem.trim()).join("\n")}\n`,
    serverCertFingerprints: new Set(fingerprints),
    serverSpkiPins: new Set(parsedPins.map((pins) => pins.spkiPin)),
    pinsHash: pinsHashOfFingerprints(fingerprints),
    sigalgs: tlsSigalgsForPins(
      parsedPins.map((pins) => pins.keyType),
      options.clientCert,
    ),
    backoff: options.backoff ?? createDefaultBackoff(),
    log: options.log ?? ((message: string) => console.error(message)),
    staleDelayMs: options.staleDelayMs,
    welcomeTimeoutMs: options.welcomeTimeoutMs ?? DEFAULT_WELCOME_TIMEOUT_MS,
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
    connectGen: 0,
    welcomeTimer: undefined,
    receivedAny: false,
    pinMismatch: false,
    lastError: undefined,
    parser: new FrameParser(Math.max(WIRE_FRAME_CAP, DEFAULT_LIMITS.maxOpFrameBytes * 3)),
    byeCode: undefined,
    byeReason: "",
    pingTimer: undefined,
    reconnectTimer: undefined,
    messageCallbacks: [],
    stateCallbacks: [],
  };

  void connect(state, runtime);

  return {
    state: () => state.state,
    sessionId: () => state.sessionId,
    isReady: () => state.state === "ready",
    protocolVersion: () => state.protocolVersion,
    capabilities: () => [...state.capabilities],
    limits: () => ({ ...state.limits }),
    hasSecretsProtocol: () => state.protocolVersion !== null && state.protocolVersion >= 1,
    send(payload) {
      return sendFrame(state, payload);
    },
    sendWire(wire) {
      return sendWire(state, wire);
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
      clearWelcomeTimer(state);
      const socket = state.socket;
      state.socket = undefined;
      setState(state, "closed");
      if (socket) {
        try {
          socket.write(encodeFrame(FRAME_BYE, { code: 1000, reason: "client_shutdown" }));
        } catch {
          // Already gone.
        }
        try {
          socket.end();
        } catch {
          // Already gone.
        }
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
function parseLimits(raw: unknown): ExclaveLimits {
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
