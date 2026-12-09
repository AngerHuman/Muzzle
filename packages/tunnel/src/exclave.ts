/**
 * Exclave session layer of `@muzzle/tunnel` (entrypoint `@muzzle/tunnel/exclave`).
 *
 * Step 4 will implement this host; the type is the contract. An `ExclaveSession` is the long-lived exclave-side host
 * of the kernel: it owns dial, TLS pin, connectGen, reconnect/backoff and
 * auto-renew, creates a fresh single-use `Tunnel` per connection attempt and
 * drives the exclave half of the protocol — it initiates the handshake and
 * dispatches inbound messages to typed handlers. The tunnel itself stays
 * symmetric and role-blind; everything protocol-shaped lives here.
 *
 * It knows nothing about Bun: dialling goes through `ExclaveDialer`.
 */

import type {
  Attest,
  ByteSocket,
  CertNext,
  Drain,
  Enroll,
  EnrollResult,
  ErrorMessage,
  Event,
  Hello,
  OpResult,
  Ready,
  Renew,
  SocketHooks,
  Tunnel,
  TunnelCloseCode,
  TunnelCloseInfo,
  TunnelTimingOptions,
  Welcome,
  WireMessage,
  WriterOptions,
} from "./types";

/** Opens one transport connection. The host attaches the returned hooks and starts the tunnel. */
export interface ExclaveDialer {
  dial(hooks: SocketHooks, signal: AbortSignal): Promise<{ socket: ByteSocket }>;
}

/** Session-level reconnect policy; the tunnel never reconnects on its own. */
export interface ReconnectPolicy {
  /** Delay in ms before the next attempt, or null when reconnect is forbidden (e.g. 4401/4403). */
  nextDelayMs(attempt: number, lastClose: TunnelCloseInfo): number | null;
}

/**
 * Session state, distinct from the transport state of a single tunnel: between
 * two attempts the tunnel is gone while the session keeps living.
 */
export type ExclaveSessionState = "idle" | "connecting" | "connected" | "backoff" | "stopped";

export interface ExclaveSessionHandlers {
  /**
   * Fires on every session transition. `gen` in the callbacks below is
   * `ExclaveSession.connectGen` at the time of the event, so the host can drop
   * events that belong to a superseded attempt.
   */
  onStateChange?(state: ExclaveSessionState): void;
  /** Admission succeeded: welcome and attest were exchanged and the hub sent ready. */
  onConnected?(tunnel: Tunnel, ready: Ready, gen: number): void;
  onDisconnected?(info: TunnelCloseInfo, gen: number): void;
  /** The hub's welcome; the session answers with attest right after this returns. */
  onWelcome?(welcome: Welcome, gen: number): void;
  onReady?(ready: Ready, gen: number): void;
  onResult?(result: OpResult): void;
  onOpError?(error: ErrorMessage): void;
  /** Resolve (or return) → the session sends `eventAck` for this event. */
  onEvent?(event: Event): void | Promise<void>;
  onDrain?(drain: Drain): void;
  onEnrollResult?(result: EnrollResult): void;
}

export interface ExclaveSessionOptions extends TunnelTimingOptions {
  /** Host-owned handshake deadline: the kernel has no protocol-phase knowledge. */
  handshakeTimeoutMs?: number;
  dialer: ExclaveDialer;
  /** Handshake initiator: the session sends this hello as soon as the tunnel opens. */
  buildHello: () => Hello | Promise<Hello>;
  buildAttest: (welcome: Welcome) => Attest | Promise<Attest>;
  enroll?: () => Enroll | Promise<Enroll>;
  reconnect?: ReconnectPolicy;
  autoRenew?: {
    shouldRenew: (ready: Ready) => boolean;
    buildRenew: () => Renew | Promise<Renew>;
    onCertNext: (certNext: CertNext) => Promise<void>;
  };
  writer?: WriterOptions;
  handlers: ExclaveSessionHandlers;
}

/**
 * One logical session: at most one live tunnel, but many over time.
 *
 * Per attempt the session dials, creates a tunnel, starts it and reads it with
 * `for await (const message of tunnel.listen())`, then dispatches each message
 * to the matching handler. Ordering, phase whitelist and the handshake
 * sequence are this layer's responsibility — the kernel only moves bytes.
 *
 * NOTE: the name intentionally matches the façade
 * `clients/basic/src/exclave/session.ts` — on adoption the host will
 * re-export this type from there.
 */
export interface ExclaveSession {
  readonly state: ExclaveSessionState;
  /** Increases on every connection attempt; identifies the current tunnel. */
  readonly connectGen: number;
  readonly currentTunnel: Tunnel | null;
  start(): void;
  stop(code?: TunnelCloseCode, reason?: string): Promise<void>;
  /** Sends one encoded message on the current tunnel; false when there is no live tunnel. */
  send(message: WireMessage): boolean;
}

// Step 4 declares the factory ambiently: no runtime code exists yet.
export declare function createExclaveSession(options: ExclaveSessionOptions): ExclaveSession;
