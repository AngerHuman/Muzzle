/**
 * Public API types of the shared transport kernel ("exclave <-> server" tunnel).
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

/** Kernel-owned lifecycle states; transitions belong to the kernel alone. */
export type TunnelState =
  | "connecting"
  | "handshaking"
  | "ready"
  | "draining"
  | "closing"
  | "closed";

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

export interface Tunnel {
  readonly role: "client" | "server";
  readonly state: TunnelState;
  /** Aborted exactly once, on the terminal transition into "closed". */
  readonly signal: AbortSignal;
  /** Outbound sequence counter; wraps with `(seq + 1) >>> 0`. */
  readonly outSeq: number;
  /** Inbound sequence counter; strict, gaps and regressions close with 1002. */
  readonly inSeq: number;
  send(type: number, body: unknown, opts?: { corr?: number; flags?: number }): boolean;
  sendPing(): boolean;
  close(code: TunnelCloseCode, reason: string, opts?: { retryAfterMs?: number }): void;
  hardClose(code: TunnelCloseCode, reason: string): void;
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
// Client adapter
// ---------------------------------------------------------------------------

export interface ClientTunnelHandlers extends TunnelEvents {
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

export interface ClientTunnelOptions {
  socket: ByteSocket;
  hello: Hello;
  buildAttest: (welcome: Welcome) => Attest | Promise<Attest>;
  enroll?: Enroll;
  handshakeTimeoutMs?: number;
  closeTimeoutMs?: number;
  heartbeatMs?: number;
  deadWindowMs?: number;
  writer?: WriterOptions;
  handlers: ClientTunnelHandlers;
}

export interface ClientTunnel extends Tunnel {
  role: "client";
  welcome?: Welcome;
  ready?: Ready;
  sendOp(body: OpBody): number | null;
  sendRenew(body: Renew): boolean;
  sendDrainAck(body: DrainAck): boolean;
}

// Step 0 declares the factories ambiently: no runtime code exists yet.
export declare function createClientTunnel(options: ClientTunnelOptions): {
  tunnel: ClientTunnel;
  hooks: SocketHooks;
};

// ---------------------------------------------------------------------------
// Server adapter
// ---------------------------------------------------------------------------

export interface ServerTunnelHandlers extends TunnelEvents {
  onHello(hello: Hello):
    | { ok: true; welcome: Welcome }
    | {
        ok: false;
        code: TunnelCloseCode;
        errorCode: string;
        reason: string;
        retryAfterMs?: number;
      };
  onAttest(
    attest: Attest,
  ):
    | { ok: true; ready: Ready }
    | { ok: false; code: TunnelCloseCode; reason: string; retryAfterMs?: number };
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

export interface ServerTunnelOptions {
  socket: ByteSocket;
  handshakeTimeoutMs?: number;
  closeTimeoutMs?: number;
  deadWindowMs?: number;
  writer?: WriterOptions;
  handlers: ServerTunnelHandlers;
}

export interface ServerTunnel extends Tunnel {
  role: "server";
  sendResult(corr: number, body: ResultBody): boolean;
  sendOpError(corr: number, body: ErrorBody): boolean;
  sendEvent(eventId: number, body: EventBody): boolean;
  sendDrain(body: Drain): boolean;
}

export declare function createServerTunnel(options: ServerTunnelOptions): {
  tunnel: ServerTunnel;
  hooks: SocketHooks;
};
