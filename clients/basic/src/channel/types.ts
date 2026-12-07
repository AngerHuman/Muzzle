import type { FrameParser } from "@muzzle/protocol/frame";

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
 * (`rejectUnauthorized`) is therefore off — see `connect` in `socket.ts`.
 *
 * This module holds the contract types and the mutable session shape only; the
 * implementation is split into limits/state/identity/close/heartbeat/
 * reconnect/wire/socket and assembled by `assemble.ts`.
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

type TcpSocket = Bun.Socket<undefined>;

/** Immutable per-session inputs, resolved once in `createExclaveSession`. */
export interface SessionRuntime {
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
/**
 * The outbound writer surface the session state depends on; the concrete
 * bounded writer lives in `socket.ts`. Declared here so this declaration-only
 * module never imports an implementation module.
 */
export interface OutboundWriter {
  readonly busy: boolean;
  write(bytes: Uint8Array): boolean;
  drain(): void;
  reset(): void;
}

export interface SessionState {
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
   * Bounded outbound writer for the current socket. `socket.write()` returns
   * the number of bytes the kernel accepted, so a short write is queued and
   * flushed from the socket's `drain` handler instead of being dropped — a
   * truncated frame would desynchronise the server's parser for good.
   */
  writer: OutboundWriter | undefined;
  /** A FIN that must wait for the writer's backlog to reach the kernel. */
  endPending: boolean;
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
  /**
   * Starts the next dial attempt. Set once by the assembler (`client.ts`) so
   * `reconnect.ts` can schedule a retry without importing the socket module.
   */
  connect: () => void;
  messageCallbacks: Array<(payload: Record<string, unknown>) => void>;
  stateCallbacks: Array<(change: ExclaveSessionStateChange) => void>;
}

export type CloseAction = "terminal" | "duplicate" | "transient";

export interface CloseVerdict {
  action: CloseAction;
  terminalCode?: number;
  message?: string;
}
