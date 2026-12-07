/**
 * Public API types of the shared transport kernel ("exclave <-> hub" tunnel).
 *
 * Step 0 of @muzzle/tunnel: types and design only, no runtime logic. The wire
 * message shapes below are local placeholders — Step 2 replaces them with the
 * real types from `@muzzle/protocol/wire`.
 */

// ---------------------------------------------------------------------------
// Wire placeholders (Step 2: replace with the real types from @muzzle/protocol/wire)
// ---------------------------------------------------------------------------

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface WireFrame {
  type: number;
  seq: number;
  corr: number;
  body: unknown;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface Hello {
  version: number;
  identity: unknown;
  nonce: unknown;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface Welcome {
  sessionId: string;
  limits: TunnelLimits;
  heartbeatMs: number;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface Attest {
  posture: unknown;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface Ready {
  sudoEnabled: boolean;
  capabilities: unknown;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export type OpBody = unknown;

/** step 2: replace with the real type from @muzzle/protocol/wire */
export type ResultBody = unknown;

/** step 2: replace with the real type from @muzzle/protocol/wire */
export type ErrorBody = unknown;

/** step 2: replace with the real type from @muzzle/protocol/wire */
export type EventBody = unknown;

/** step 2: replace with the real type from @muzzle/protocol/wire */
export type Drain = unknown;

/** step 2: replace with the real type from @muzzle/protocol/wire */
export type DrainAck = unknown;

/** step 2: replace with the real type from @muzzle/protocol/wire */
export type Enroll = unknown;

/** step 2: replace with the real type from @muzzle/protocol/wire */
export type EnrollResult = unknown;

/** step 2: replace with the real type from @muzzle/protocol/wire */
export type Renew = unknown;

/** step 2: replace with the real type from @muzzle/protocol/wire */
export type CertNext = unknown;

// ---------------------------------------------------------------------------
// Byte socket seam (dependency injection point for tests and real transports)
// ---------------------------------------------------------------------------

/**
 * Minimal byte-socket seam the kernel writes to. `write` follows the Node/Bun
 * socket contract: it returns the number of bytes consumed, or `false`/`0`
 * when the kernel buffer is full and the rest must be queued (partial write).
 * The test in-memory implementation must deliver asynchronously and expose a
 * configurable `maxWindowBytes`.
 */
export interface ByteSocket {
  write(chunk: Uint8Array): number | boolean;
  end(): void;
  terminate(): void;
}

/** Hooks the kernel installs on the socket to receive inbound data and lifecycle signals. */
export interface SocketHooks {
  onData(chunk: Uint8Array): void;
  onDrain(): void;
  onClose(hadError: boolean): void;
  onError(err: Error): void;
}

// ---------------------------------------------------------------------------
// Close codes, states, limits
// ---------------------------------------------------------------------------

/**
 * Unified close-code table. 1000-1011 follow RFC 6455 semantics, 4408-4410 are
 * the Muzzle application codes (RFC 6455 reserves 4000-4999), 1006 is reserved
 * for transport-level abnormal closure and is never sent on the wire.
 */
export type TunnelCloseCode =
  | 1000
  | 1001
  | 1002
  | 1006
  | 1009
  | 1011
  | 4401
  | 4402
  | 4403
  | 4408
  | 4409
  | 4410;

/**
 * Kernel-owned lifecycle states of a single connection; transitions belong to
 * the kernel alone.
 *
 * There is no `"connecting"`: the socket is already established by the host
 * before the factory runs. Session-level connect/reconnect states live in
 * `ExclaveSession.state` (`@muzzle/tunnel/exclave`), not here.
 */
export type TunnelState = "idle" | "handshaking" | "ready" | "draining" | "closing" | "closed";

export interface TunnelCloseInfo {
  code: TunnelCloseCode;
  reason: string;
  retryAfterMs?: number;
  initiatedBy: "local" | "peer" | "transport";
  details?: Record<string, unknown>;
}

/** Limits negotiated in Welcome and enforced by both sides. */
export interface TunnelLimits {
  maxBody: number;
  maxInflight: number;
  opsPerWindow: number;
  windowMs: number;
  sendWindowBytes: number;
  eventWindow: number;
}

/** Writer tuning: backlog cap and flush timeout before the write is failed. */
export interface WriterOptions {
  maxBacklogBytes?: number;
  flushTimeoutMs?: number;
}

// ---------------------------------------------------------------------------
// Shared kernel interface
// ---------------------------------------------------------------------------

/**
 * One connection, from an already-established socket to its terminal close.
 *
 * A tunnel is single-use: it never reconnects, never owns slots and never
 * dials or listens. Those are host concerns (`ExclaveSession` in
 * `@muzzle/tunnel/exclave`, `HubTunnelServer` in `@muzzle/tunnel/hub`); hosts
 * create a fresh tunnel per connection attempt.
 */
export interface Tunnel {
  readonly role: "exclave" | "hub";
  readonly state: TunnelState;
  /** Aborted exactly once, on the terminal transition into "closed". */
  readonly signal: AbortSignal;
  /** Outbound sequence counter; wraps with `(seq + 1) >>> 0`. */
  readonly outSeq: number;
  /** Inbound sequence counter; strict, gaps and regressions close with 1002. */
  readonly inSeq: number;
  /**
   * Starts the handshake and the kernel timers.
   *
   * The host must attach `hooks` to the socket first (see `TunnelHandle`) and
   * call `start()` afterwards, so no inbound byte can arrive before the
   * handlers are wired. Calling it more than once is a no-op; a tunnel that is
   * never started stays `"idle"` until `close()`.
   */
  start(): void;
  send(type: number, body: unknown, opts?: { corr?: number; flags?: number }): boolean;
  sendPing(): boolean;
  close(code: TunnelCloseCode, reason: string, opts?: { retryAfterMs?: number }): void;
  hardClose(code: TunnelCloseCode, reason: string): void;
}

/**
 * Result of a kernel factory: the tunnel plus the hooks the host must attach to
 * the socket before calling `tunnel.start()`.
 */
export interface TunnelHandle<T extends Tunnel> {
  readonly tunnel: T;
  readonly hooks: SocketHooks;
}

export interface TunnelEvents {
  onFrame?(frame: WireFrame): void;
  onStateChange?(next: TunnelState, prev: TunnelState): void;
  /** Fires exactly once, on the terminal transition into "closed". */
  onClose?(info: TunnelCloseInfo): void;
  onError?(err: Error): void;
  /** Socket writable again after backpressure (transport-level, no payload). */
  onWritable?(): void;
  onActivity?(atMs: number): void;
}

// ---------------------------------------------------------------------------
// Exclave adapter (client side of the connection)
// ---------------------------------------------------------------------------

export interface ExclaveTunnelHandlers extends TunnelEvents {
  onWelcome?(welcome: Welcome): void;
  onReady?(ready: Ready): void;
  onResult?(result: ResultBody, corr: number): void;
  onOpError?(error: ErrorBody, corr: number): void;
  /** Resolve (or return) → the kernel sends EVENT_ACK for this corr. */
  onEvent?(event: EventBody, corr: number): void | Promise<void>;
  onDrain?(body: Drain): void;
  onEnrollResult?(body: EnrollResult): void;
  onCertNext?(body: CertNext): void;
}

export interface ExclaveTunnelOptions {
  socket: ByteSocket;
  hello: Hello;
  buildAttest: (welcome: Welcome) => Attest | Promise<Attest>;
  enroll?: Enroll;
  handshakeTimeoutMs?: number;
  closeTimeoutMs?: number;
  heartbeatMs?: number;
  deadWindowMs?: number;
  writer?: WriterOptions;
  handlers: ExclaveTunnelHandlers;
}

export interface ExclaveTunnel extends Tunnel {
  role: "exclave";
  welcome?: Welcome;
  ready?: Ready;
  sendOp(body: OpBody): number | null;
  sendRenew(body: Renew): boolean;
  sendDrainAck(body: DrainAck): boolean;
}

// Step 0 declares the factories ambiently: no runtime code exists yet.
export declare function createExclaveTunnel(
  options: ExclaveTunnelOptions,
): TunnelHandle<ExclaveTunnel>;

// ---------------------------------------------------------------------------
// Hub adapter (server side of the connection)
// ---------------------------------------------------------------------------

export type HelloDecision =
  | { ok: true; welcome: Welcome }
  | {
      ok: false;
      code: TunnelCloseCode;
      errorCode: string;
      reason: string;
      retryAfterMs?: number;
    };

export type AttestDecision =
  | { ok: true; ready: Ready }
  | { ok: false; code: TunnelCloseCode; reason: string; retryAfterMs?: number };

/**
 * Handshake decisions may be async: auth and admission can consult stores or
 * the network before answering.
 */
export interface HubTunnelHandlers extends TunnelEvents {
  onHello(hello: Hello): HelloDecision | Promise<HelloDecision>;
  onAttest(attest: Attest): AttestDecision | Promise<AttestDecision>;
  onEnroll?(
    enroll: Enroll,
  ): Promise<{ ok: true; result: EnrollResult } | { ok: false; errorCode: string; reason: string }>;
  onOp(op: OpBody, corr: number): void;
  onEventAck?(eventId: number): void;
  onDrainAck?(body: DrainAck): void;
  onRenew?(
    renew: Renew,
  ): Promise<{ ok: true; certNext: CertNext } | { ok: false; errorCode: string; reason: string }>;
}

export interface HubTunnelOptions {
  socket: ByteSocket;
  handshakeTimeoutMs?: number;
  closeTimeoutMs?: number;
  deadWindowMs?: number;
  writer?: WriterOptions;
  handlers: HubTunnelHandlers;
}

export interface HubTunnel extends Tunnel {
  role: "hub";
  sendResult(corr: number, body: ResultBody): boolean;
  sendOpError(corr: number, body: ErrorBody): boolean;
  sendEvent(eventId: number, body: EventBody): boolean;
  sendDrain(body: Drain): boolean;
}

export declare function createHubTunnel(options: HubTunnelOptions): TunnelHandle<HubTunnel>;
