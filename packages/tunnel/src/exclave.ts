/**
 * Exclave session layer of `@muzzle/tunnel` (entrypoint `@muzzle/tunnel/exclave`).
 *
 * Step 0: types only. An `ExclaveSession` is the long-lived exclave-side host
 * of the kernel: it owns dial, TLS pin, connectGen, reconnect/backoff and
 * auto-renew, and creates a fresh single-use `ExclaveTunnel` per connection
 * attempt. It knows nothing about Bun: dialling goes through `ExclaveDialer`.
 */

import type {
  Attest,
  ByteSocket,
  CertNext,
  Drain,
  Enroll,
  EnrollResult,
  ErrorBody,
  EventBody,
  ExclaveTunnel,
  Hello,
  OpBody,
  Ready,
  Renew,
  ResultBody,
  SocketHooks,
  TunnelCloseCode,
  TunnelCloseInfo,
  Welcome,
  WriterOptions,
} from "./types";

/** Opens one transport connection. The host attaches the returned hooks and starts the tunnel. */
export interface ExclaveDialer {
  dial(hooks: SocketHooks, signal: AbortSignal): Promise<{ socket: ByteSocket }>;
}

/** Session-level reconnect policy; the kernel tunnel never reconnects on its own. */
export interface ReconnectPolicy {
  /** Delay in ms before the next attempt, or null when reconnect is forbidden (e.g. 4401/4403). */
  nextDelayMs(attempt: number, lastClose: TunnelCloseInfo): number | null;
}

export interface ExclaveSessionHandlers {
  /** `gen` in the callbacks below is `ExclaveSession.connectGen` at the time of the event. */
  onStateChange?(state: "idle" | "connecting" | "connected" | "backoff" | "stopped"): void;
  onConnected?(tunnel: ExclaveTunnel, ready: Ready, gen: number): void;
  onDisconnected?(info: TunnelCloseInfo, gen: number): void;
  onResult?(result: ResultBody, corr: number): void;
  onOpError?(error: ErrorBody, corr: number): void;
  onEvent?(event: EventBody, corr: number): void | Promise<void>;
  onDrain?(body: Drain): void;
  onEnrollResult?(body: EnrollResult): void;
}

export interface ExclaveSessionOptions {
  dialer: ExclaveDialer;
  buildHello: () => Hello | Promise<Hello>;
  buildAttest: (welcome: Welcome) => Attest | Promise<Attest>;
  enroll?: () => Enroll | Promise<Enroll>;
  reconnect?: ReconnectPolicy;
  autoRenew?: {
    shouldRenew: (ready: Ready) => boolean;
    buildRenew: () => Renew | Promise<Renew>;
    onCertNext: (certNext: CertNext) => Promise<void>;
  };
  handshakeTimeoutMs?: number;
  closeTimeoutMs?: number;
  heartbeatMs?: number;
  deadWindowMs?: number;
  writer?: WriterOptions;
  handlers: ExclaveSessionHandlers;
}

/**
 * One logical session: at most one live tunnel, but many over time.
 *
 * NOTE: the name intentionally matches the façade
 * `clients/basic/src/exclave/session.ts` — on adoption the host will
 * re-export this type from there.
 */
export interface ExclaveSession {
  readonly state: "idle" | "connecting" | "connected" | "backoff" | "stopped";
  /** Increases on every connection attempt; identifies the current `ExclaveTunnel`. */
  readonly connectGen: number;
  readonly currentTunnel: ExclaveTunnel | null;
  start(): void;
  stop(code?: TunnelCloseCode, reason?: string): Promise<void>;
  sendOp(body: OpBody): number | null;
}

// Step 0 declares the factory ambiently: no runtime code exists yet.
export declare function createExclaveSession(options: ExclaveSessionOptions): ExclaveSession;
