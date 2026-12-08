/**
 * Public API types of the shared transport kernel (the "exclave <-> hub" tunnel).
 *
 * Step 0 of @muzzle/tunnel: types and design only, no runtime logic.
 *
 * The tunnel is symmetric, like a WebSocket: both sides hold the same `Tunnel`
 * type and use the same surface — `send`, `listen`, `state`, `close` — and the
 * kernel never learns which side it is on. Protocol operations are message
 * *types*, not methods: there is no `sendOp`/`sendResult`/`sendEvent`, the host
 * encodes the message it means and calls `send`. The role lives in the host
 * (`ExclaveSession` in `@muzzle/tunnel/exclave`, `HubServer` in
 * `@muzzle/tunnel/hub`), which also owns the protocol phase and the set of
 * messages allowed in it.
 *
 * The wire message shapes below are local placeholders — Step 2 replaces them
 * with the real types from `@muzzle/protocol/wire`.
 */

// ---------------------------------------------------------------------------
// Wire messages (step 2: replace with @muzzle/protocol/wire)
// ---------------------------------------------------------------------------
//
// Framing is kernel-owned: the outbound sequence counter, the atomic frame
// write, keepalive (ping/pong/ack/window) and close handling never surface
// here. A message carries only what its sender and receiver care about.

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface HelloMessage {
  type: "hello";
  version: number;
  identity: unknown;
  nonce: unknown;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface WelcomeMessage {
  type: "welcome";
  sessionId: string;
  limits: TunnelLimits;
  heartbeatMs: number;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface AttestMessage {
  type: "attest";
  posture: unknown;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface ReadyMessage {
  type: "ready";
  sudoEnabled: boolean;
  capabilities: unknown;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface OpMessage {
  type: "op";
  /** Correlation id echoed by the peer's `result`/`error`. */
  corr: number;
  body: unknown;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface ResultMessage {
  type: "result";
  corr: number;
  body: unknown;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface ErrorMessage {
  type: "error";
  corr: number;
  code: string;
  reason: string;
  details?: Record<string, unknown>;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface EventMessage {
  type: "event";
  eventId: number;
  body: unknown;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface EventAckMessage {
  type: "eventAck";
  eventId: number;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface DrainMessage {
  type: "drain";
  reason?: string;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface DrainAckMessage {
  type: "drainAck";
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface EnrollMessage {
  type: "enroll";
  csr: unknown;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface EnrollResultMessage {
  type: "enrollResult";
  cert?: unknown;
  errorCode?: string;
  reason?: string;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface RenewMessage {
  type: "renew";
  csr: unknown;
}

/** step 2: replace with the real type from @muzzle/protocol/wire */
export interface CertNextMessage {
  type: "certNext";
  cert: unknown;
  notAfterMs: number;
}

/**
 * Everything the hosts may send or receive through the tunnel, from either
 * side. The kernel treats this union as opaque payload: it encodes it, frames
 * it and delivers it.
 *
 * Kernel-plane frames (`ping`, `pong`, `bye`) are deliberately NOT here: the
 * kernel encodes and consumes them itself, and `listen()` never yields them.
 * `ack`/`window` are reserved slots in the type registry and are not
 * implemented in v2.
 */
export type WireMessage =
  | HelloMessage
  | WelcomeMessage
  | AttestMessage
  | ReadyMessage
  | OpMessage
  | ResultMessage
  | ErrorMessage
  | EventMessage
  | EventAckMessage
  | DrainMessage
  | DrainAckMessage
  | EnrollMessage
  | EnrollResultMessage
  | RenewMessage
  | CertNextMessage;

/**
 * Discriminant of `WireMessage`. Hosts build their per-phase whitelists from
 * it; the kernel never filters by message type.
 */
export type WireMessageType = WireMessage["type"];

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
 * Transport-only lifecycle of a single connection. The kernel knows nothing
 * about the protocol phase: `"open"` means the socket is usable, not that the
 * handshake finished. Phase (`handshaking`/`ready`/`draining`) and the
 * connect/reconnect states belong to the hosts — `ExclaveSession.state` in
 * `@muzzle/tunnel/exclave`, the hub's own bookkeeping in `@muzzle/tunnel/hub`.
 *
 * There is no `"connecting"`: the socket is already established by the host
 * before the factory runs.
 */
export type TunnelState = "idle" | "open" | "closing" | "closed";

export interface TunnelCloseInfo {
  code: TunnelCloseCode;
  reason: string;
  retryAfterMs?: number;
  initiatedBy: "local" | "peer" | "transport";
  details?: Record<string, unknown>;
}

/**
 * Limits negotiated in `welcome` (a domain message) and enforced by the hosts.
 *
 * These never reach the kernel: it does not parse `welcome`. In particular the
 * inbound queue bound is the kernel-owned `TunnelOptions.inboundQueueBytes`,
 * not `maxInflight`.
 */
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

/**
 * Kernel timeouts, shared by the hosts' options so that both entrypoints can
 * forward them to `createTunnel` unchanged.
 *
 * The handshake deadline is deliberately NOT here: the kernel tracks transport
 * state only (`idle`/`open`/`closing`/`closed`) and cannot know when the
 * protocol handshake reaches its ready point. Each host owns its own
 * `handshakeTimeoutMs`.
 */
export interface TunnelTimingOptions {
  /** How long a graceful close waits for the peer and for the backlog to drain. */
  closeTimeoutMs?: number;
  /** No inbound byte for this long → the peer is considered gone. */
  deadWindowMs?: number;
}

// ---------------------------------------------------------------------------
// Kernel interface
// ---------------------------------------------------------------------------

/**
 * One connection, from an already-established socket to its terminal close.
 *
 * A tunnel is single-use and symmetric: it never reconnects, never owns slots,
 * never dials or listens, and never dispatches protocol messages. Those are
 * host concerns — hosts create a fresh tunnel per connection attempt and read
 * it with `listen()`.
 */
export interface Tunnel {
  /** Transport state only; protocol phase is not tracked here. */
  readonly state: TunnelState;
  /** Resolves exactly once, on the terminal transition into "closed". */
  readonly closed: Promise<TunnelCloseInfo>;
  /**
   * Starts the kernel after the host attached `hooks` to the socket.
   *
   * The host must attach `hooks` (see `TunnelHandle`) before calling `start()`,
   * so no inbound byte can arrive before the handlers are wired. Calling it
   * more than once is a no-op; a tunnel that is never started stays `"idle"`
   * until `close()`.
   */
  start(): void;
  /**
   * Encodes one message and writes it atomically; false when the socket is
   * gone or the backlog overflowed. Framing, sequencing and partial-write
   * handling stay inside the kernel.
   */
  send(message: WireMessage): boolean;
  /**
   * Single-consumer inbound stream of decoded messages; ends when the tunnel
   * closes. Consuming it twice is a programming error. Inbound is a bounded
   * queue: a consumer slower than the peer eventually overflows it and the
   * kernel closes with 1009 instead of growing without limit.
   */
  listen(): AsyncIterable<WireMessage>;
  /** Graceful by default (CLOSE + FIN after the backlog); `opts.hard` terminates immediately. */
  close(
    code: TunnelCloseCode,
    reason: string,
    opts?: { hard?: boolean; retryAfterMs?: number },
  ): void;
}

export interface TunnelOptions extends TunnelTimingOptions {
  socket: ByteSocket;
  writer?: WriterOptions;
  /**
   * Hard cap on the bytes buffered for the inbound async iterator. Owned by the
   * kernel because the negotiated limits arrive in `welcome`, which the kernel
   * never parses. Overflow means a consumer slower than the peer: the kernel
   * closes with 1009 instead of growing without limit. Default ~8 MiB.
   */
  inboundQueueBytes?: number;
}

/**
 * Result of the kernel factory: the tunnel plus the hooks the host must attach
 * to the socket before calling `tunnel.start()`.
 */
export interface TunnelHandle {
  readonly tunnel: Tunnel;
  readonly hooks: SocketHooks;
}

// Step 0 declares the factory ambiently: no runtime code exists yet.
export declare function createTunnel(options: TunnelOptions): TunnelHandle;
