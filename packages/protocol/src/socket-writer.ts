/**
 * Bounded outbound writer for one Bun socket on the client side of the
 * exclave channel. It enforces the frame-atomicity rule (the server keeps
 * its own write path for now, see transport-tcp-exclave.ts):
 *
 * a frame is either handed to the kernel whole, or its unwritten tail is kept
 * and flushed from the socket's `drain` handler; when the bounded queue
 * overflows, the socket is terminated immediately. A partial write is never
 * silently dropped and never spliced with the next frame — that would
 * desynchronise the peer's frame parser for the rest of the connection.
 *
 * `socket.write()` in Bun returns the number of bytes the kernel accepted
 * (0..len), not a boolean; a short count means the peer's send window is full.
 */

/** Default cap on queued outbound bytes (~2 MiB). */
export const MAX_OUTBOUND_BYTES = 2 * 1024 * 1024;

/**
 * The slice of `Bun.Socket` this writer needs. Kept structural so the writer
 * is unit-testable with a fake socket and works with any `Bun.Socket<T>`.
 */
export interface BoundedSocket {
  write(
    data: string | NodeJS.TypedArray<ArrayBufferLike> | DataView<ArrayBufferLike> | ArrayBufferLike,
    byteOffset?: number,
    byteLength?: number,
  ): number;
  terminate(): void;
}

export class BoundedSocketWriter {
  private queue: Uint8Array[] = [];
  private queuedBytes = 0;
  private dead = false;

  constructor(
    private readonly socket: BoundedSocket,
    private readonly maxOutboundBytes: number = MAX_OUTBOUND_BYTES,
  ) {}

  /** True while earlier writes still have unwritten bytes queued. */
  get busy(): boolean {
    return this.queue.length > 0;
  }

  /** Queued bytes not yet accepted by the kernel. */
  get pendingBytes(): number {
    return this.queuedBytes;
  }

  /**
   * True after the queue overflowed and the socket was terminated; every
   * later write is a no-op returning false.
   */
  get terminated(): boolean {
    return this.dead;
  }

  /** Writes text; false only when the socket is gone or the cap was hit. */
  writeText(text: string): boolean {
    return this.write(Buffer.from(text, "utf8"));
  }

  /**
   * Hands bytes to the socket and queues the unwritten tail. Once any byte of
   * an earlier frame is queued, later writes are appended — `drain()` is the
   * only writer until the queue empties, so frames never interleave.
   *
   * Returns false when the socket refused the write or the bounded queue
   * overflowed (in which case the socket is terminated: a slow consumer gets
   * a clean reconnect, not a corrupt stream).
   */
  write(bytes: Uint8Array): boolean {
    if (this.dead) return false;
    if (bytes.length === 0) return true;
    if (this.queue.length > 0) {
      if (this.queuedBytes + bytes.length > this.maxOutboundBytes) {
        this.overflow();
        return false;
      }
      this.queue.push(bytes);
      this.queuedBytes += bytes.length;
      return true;
    }
    let written: number;
    try {
      written = this.socket.write(bytes);
    } catch {
      this.dead = true;
      return false;
    }
    if (written < 0) {
      this.dead = true;
      return false;
    }
    if (written < bytes.length) {
      if (bytes.length - written > this.maxOutboundBytes) {
        this.overflow();
        return false;
      }
      this.queue.push(bytes.subarray(written));
      this.queuedBytes += bytes.length - written;
    }
    return true;
  }

  /**
   * Flushes the backlog; must be called from the socket's `drain` handler.
   * Stops at the first still-partial write — the next `drain` continues.
   */
  drain(): void {
    if (this.dead) return;
    while (this.queue.length > 0) {
      const head = this.queue[0];
      if (head === undefined || head.length === 0) {
        this.queue.shift();
        continue;
      }
      let written: number;
      try {
        written = this.socket.write(head);
      } catch {
        this.reset();
        this.dead = true;
        return;
      }
      if (written < 0) {
        this.reset();
        this.dead = true;
        return;
      }
      if (written < head.length) {
        this.queue[0] = head.subarray(written);
        this.queuedBytes -= written;
        if (this.queuedBytes > this.maxOutboundBytes) {
          this.overflow();
          return;
        }
        return;
      }
      this.queuedBytes -= head.length;
      this.queue.shift();
    }
  }

  /** Drops the backlog (the peer is gone; the close handler owns cleanup). */
  reset(): void {
    this.queue = [];
    this.queuedBytes = 0;
  }

  /** Cap exceeded: the frame stream can no longer be trusted — kill it. */
  private overflow(): void {
    this.reset();
    this.dead = true;
    try {
      this.socket.terminate();
    } catch {
      // Already gone.
    }
  }
}
