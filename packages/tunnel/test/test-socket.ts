/**
 * In-memory `ByteSocket` pair for kernel tests (`docs/design/muzzle-tunnel.md`,
 * "Five mandatory fixes" (e)): two sockets wired to each other, with a
 * configurable `maxWindowBytes` and asynchronous delivery.
 *
 * Contract the kernel relies on:
 * - `write` accepts at most `maxWindowBytes` bytes per call and returns the
 *   accepted count; `0` when the window is full (the caller queues the tail
 *   and retries from `drain`), `false` once the socket is gone.
 * - Delivery to the peer's `onData` is asynchronous (`queueMicrotask`), never
 *   synchronous inside `write`.
 * - Each side's `onDrain` fires after its queued bytes were delivered, which
 *   is what opens the window for the next partial write.
 * - `end()` flushes the accepted bytes and then delivers EOF (`onClose(false)`)
 *   to the peer; the ending side's own `onClose` comes from the peer's end.
 * - `terminate()` drops undelivered bytes and delivers `onClose(true)` to both
 *   sides.
 */

import type { SocketHooks } from "../src/types";

const DEFAULT_MAX_WINDOW_BYTES = 64 * 1024;

export class MemorySocket {
  private peer: MemorySocket | null = null;
  private hooks: SocketHooks | null = null;
  private pending: Uint8Array[] = [];
  private pendingBytes = 0;
  private flushing = false;
  private ended = false;
  private terminated = false;
  private peerCloseDelivered = false;
  private selfCloseDelivered = false;

  /** How many bytes one `write` call may accept. */
  readonly maxWindowBytes: number;

  constructor(maxWindowBytes: number = DEFAULT_MAX_WINDOW_BYTES) {
    this.maxWindowBytes = maxWindowBytes;
  }

  /** Accepted but not yet delivered bytes. */
  get queuedBytes(): number {
    return this.pendingBytes;
  }

  /** True once `end()` or `terminate()` was called on this side. */
  get done(): boolean {
    return this.ended || this.terminated;
  }

  write(chunk: Uint8Array): number | boolean {
    if (this.ended || this.terminated) return false;
    const space = this.maxWindowBytes - this.pendingBytes;
    if (space <= 0) return 0;
    const take = Math.min(chunk.length, space);
    if (take > 0) {
      this.pending.push(chunk.subarray(0, take));
      this.pendingBytes += take;
    }
    this.scheduleFlush();
    return take;
  }

  end(): void {
    if (this.ended || this.terminated) return;
    this.ended = true;
    this.scheduleFlush();
  }

  terminate(): void {
    if (this.terminated) return;
    this.terminated = true;
    this.pending = [];
    this.pendingBytes = 0;
    this.deliverPeerClose(true);
    this.deliverSelfClose(true);
  }

  /** @internal Wiring used by `MemorySocketPair`. */
  link(peer: MemorySocket, hooks: SocketHooks): void {
    this.peer = peer;
    this.hooks = hooks;
  }

  private scheduleFlush(): void {
    if (this.flushing) return;
    this.flushing = true;
    queueMicrotask(() => this.flush());
  }

  private flush(): void {
    this.flushing = false;
    while (this.pending.length > 0) {
      const chunk = this.pending.shift() as Uint8Array;
      this.pendingBytes -= chunk.length;
      // Delivery crosses the wire: the peer's hooks receive what this side
      // wrote; only `onDrain` (this side's window opened) stays local.
      this.peer?.hooks?.onData(chunk);
    }
    this.hooks?.onDrain();
    if (this.ended) this.deliverPeerClose(false);
  }

  private deliverPeerClose(hadError: boolean): void {
    if (this.peerCloseDelivered) return;
    this.peerCloseDelivered = true;
    this.peer?.hooks?.onClose(hadError);
  }

  private deliverSelfClose(hadError: boolean): void {
    if (this.selfCloseDelivered) return;
    this.selfCloseDelivered = true;
    this.hooks?.onClose(hadError);
  }
}

export interface MemorySocketPairOptions {
  /**
   * Max bytes a single `write` accepts on both sockets; beyond that the write
   * is partial (`0` until a `drain` opens the window). Default 64 KiB.
   */
  readonly maxWindowBytes?: number;
}

/** Two `MemorySocket`s connected to each other; hooks attach via `connect`. */
export class MemorySocketPair {
  readonly socketA: MemorySocket;
  readonly socketB: MemorySocket;

  constructor(options: MemorySocketPairOptions = {}) {
    const maxWindowBytes = options.maxWindowBytes ?? DEFAULT_MAX_WINDOW_BYTES;
    this.socketA = new MemorySocket(maxWindowBytes);
    this.socketB = new MemorySocket(maxWindowBytes);
  }

  connect(hooksA: SocketHooks, hooksB: SocketHooks): void {
    this.socketA.link(this.socketB, hooksA);
    this.socketB.link(this.socketA, hooksB);
  }
}
