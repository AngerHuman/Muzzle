/**
 * Client session layer of `@muzzle/tunnel` (entrypoint `@muzzle/tunnel/client`).
 *
 * Step 0: types only. A `ClientSession` is the long-lived client-side host of
 * the kernel: it owns dial, TLS pin, connectGen, reconnect/backoff and
 * auto-renew, and creates a fresh single-use `ClientTunnel` per connection
 * attempt. It knows nothing about Bun: dialling goes through `ClientDialer`.
 */

import type {
  Attest,
  ByteSocket,
  CertNext,
  ClientTunnel,
  Drain,
  Enroll,
  EnrollResult,
  ErrorBody,
  EventBody,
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
export interface ClientDialer {
  dial(hooks: SocketHooks, signal: AbortSignal): Promise<{ socket: ByteSocket }>;
}

/** Session-level reconnect policy; the kernel tunnel never reconnects on its own. */
export interface ReconnectPolicy {
  /** Delay in ms before the next attempt, or null when reconnect is forbidden (e.g. 4401/4403). */
  nextDelayMs(attempt: number, lastClose: TunnelCloseInfo): number | null;
}

export interface ClientSessionHandlers {
  /** `gen` in the callbacks below is `ClientSession.connectGen` at the time of the event. */
  onStateChange?(state: "idle" | "connecting" | "connected" | "backoff" | "stopped"): void;
  onConnected?(tunnel: ClientTunnel, ready: Ready, gen: number): void;
  onDisconnected?(info: TunnelCloseInfo, gen: number): void;
  onResult?(result: ResultBody, corr: number): void;
  onOpError?(error: ErrorBody, corr: number): void;
  onEvent?(event: EventBody, corr: number): void | Promise<void>;
  onDrain?(body: Drain): void;
  onEnrollResult?(body: EnrollResult): void;
}

export interface ClientSessionOptions {
  dialer: ClientDialer;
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
  handlers: ClientSessionHandlers;
}

/** One logical session: at most one live tunnel, but many over time. */
export interface ClientSession {
  readonly state: "idle" | "connecting" | "connected" | "backoff" | "stopped";
  /** Increases on every connection attempt; identifies the current `ClientTunnel`. */
  readonly connectGen: number;
  readonly currentTunnel: ClientTunnel | null;
  start(): void;
  stop(code?: TunnelCloseCode, reason?: string): Promise<void>;
  sendOp(body: OpBody): number | null;
}

// Step 0 declares the factory ambiently: no runtime code exists yet.
export declare function createClientSession(options: ClientSessionOptions): ClientSession;
