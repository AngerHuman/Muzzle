/**
 * Public API types of the shared transport kernel (the "exclave <-> hub" tunnel).
 *
 * The tunnel is symmetric, like a WebSocket: both sides hold the same `Tunnel`
 * type and use the same surface — `send`, `listen`, `state`, `close` — and the
 * kernel never learns which side it is on. Protocol operations are message
 * *types*, not methods: the host encodes the message it means and calls `send`.
 * The role lives in the host (`ExclaveSession` in `@muzzle/tunnel/exclave`,
 * `HubServer` in `@muzzle/tunnel/hub`), which also owns the protocol phase and
 * the set of messages allowed in it.
 *
 * Message shapes live in `@muzzle/wire`. This package re-exports only the
 * domain half: kernel-plane frames (`ping`/`pong`/`bye`) never surface through
 * `send`/`listen`.
 */

import type { DomainMessage, WireCloseCode } from "@muzzle/wire";

/** Everything the hosts may send or receive through the tunnel. */
export type WireMessage = DomainMessage;

/**
 * Discriminant of `WireMessage`. Hosts build their inline per-phase checks
 * from it; the kernel never filters by message type.
 */
export type WireMessageType = WireMessage["type"];

// ---------------------------------------------------------------------------
// Byte socket seam (dependency injection point for tests and real transports)
// ---------------------------------------------------------------------------

/**
 * Minimal byte-socket seam the kernel writes to. `write` follows the Node/Bun
 * socket contract: it returns the number of bytes consumed, or `false`/`0`
 * when the kernel buffer is full and the rest must be queued (partial write).
 *
 * Contract: `write`, `end` and `terminate` must never invoke the `SocketHooks`
 * synchronously. The kernel writes and reads under its own state, so a
 * synchronous `onData`/`onDrain` would re-enter the kernel mid-write. Real
 * sockets deliver on a later tick; the in-memory test socket does the same via
 * `queueMicrotask`.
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
 * Close codes the kernel may report. 1000-1011 follow RFC 6455 semantics and
 * 4401-4410 are the Muzzle application codes; the wire table lives in
 * `@muzzle/wire`. 1006 is transport-local ("the socket died without a close
 * handshake") and by definition never travels on the wire.
 */
export type TunnelCloseCode = WireCloseCode | 1006;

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

/**
 * Protocol phase of one connection; the kernel never reads it.
 *
 * This is not a transport state: `TunnelState` above says whether the socket
 * is usable, while the phase says how far the protocol has progressed —
 * handshake in flight, admitted, or draining. Each host owns its own copy
 * (the hub tracks it per tunnel, the exclave session per attempt) and
 * enforces the messages allowed in it inline in its read loop.
 */
export type ProtocolPhase = "handshaking" | "ready" | "draining";

export interface TunnelCloseInfo {
  code: TunnelCloseCode;
  reason: string;
  retryAfterMs?: number;
  initiatedBy: "local" | "peer" | "transport";
  details?: Record<string, unknown>;
}

/**
 * Message shapes re-exported for the hosts, so they import from one place
 * (`./types`) instead of reaching into `@muzzle/wire` for every handler
 * signature.
 */
export type {
  Attest,
  CertNext,
  Drain,
  DrainAck,
  Enroll,
  EnrollResult,
  ErrorMessage,
  Event,
  EventAck,
  Hello,
  Op,
  OpResult,
  Ready,
  Renew,
  Welcome,
} from "@muzzle/wire";

/** Writer tuning: the backlog cap before the write is failed. */
export interface WriterOptions {
  maxBacklogBytes?: number;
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
  /**
   * Kernel-owned keepalive interval: how often this side sends a `ping`.
   * The negotiated `welcome.heartbeatMs` never reaches the kernel, because the
   * kernel does not parse `welcome`. Default 15 000.
   */
  heartbeatMs?: number;
  /**
   * Hard cap on the bytes buffered for the inbound async iterator. Owned by the
   * kernel because the negotiated limits arrive in `welcome`, which the kernel
   * never parses. Overflow means a consumer slower than the peer: the kernel
   * closes with 1009 instead of growing without limit. Default ~8 MiB.
   */
  inboundQueueBytes?: number;
}

/**
 * Default handshake deadline, shared by both hosts. Host-owned: the kernel
 * tracks transport state only and never learns the protocol phase, so it
 * cannot enforce this itself. Hosts may override it per instance (the server
 * adapter does, keeping the deadline one constant across the stack).
 */
export const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;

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
  /**
   * Wall-clock ms of the last inbound frame (any plane, including ping/pong).
   * Hosts use it for presence/heartbeat bookkeeping; the kernel uses the same
   * clock for the dead window.
   */
  readonly lastActivityAt: number;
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
   * gone or the backlog overflowed. Framing and partial-write handling stay
   * inside the kernel.
   *
   * `encoded` (SpeedUp Phase 1): optional pre-encoded wire bytes for THIS
   * message, skipping the kernel's own encodeWireMessage call — a caller
   * that already encoded the message (e.g. to measure the frame size before
   * sending) passes its bytes here so the same message is never encoded
   * twice. The bytes MUST come from encodeWireMessage(message) for the same
   * message object; the kernel does not re-validate them.
   */
  send(message: WireMessage, encoded?: Uint8Array): boolean;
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
}

/**
 * Result of the kernel factory: the tunnel plus the hooks the host must attach
 * to the socket before calling `tunnel.start()`.
 */
export interface TunnelHandle {
  readonly tunnel: Tunnel;
  readonly hooks: SocketHooks;
}
