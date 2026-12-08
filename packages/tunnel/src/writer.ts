import type { ByteSocket } from "./types";

/** Default backlog cap: 2 MiB, matching the v1 client-side socket writer. */
export const DEFAULT_MAX_BACKLOG_BYTES = 2 * 1024 * 1024;

/**
 * Bounded outbound writer for one socket.
 *
 * A frame is either handed to the socket whole, or its unwritten tail is kept
 * and flushed from the socket's `drain` handler. Frames never interleave: once
 * any byte of an earlier frame is queued, later writes are appended and only
 * `drain()` writes until the queue empties.
 */
export interface BoundedWriterOptions {
  /** Cap on queued (not yet accepted by the kernel) bytes. Default 2 MiB. */
  readonly maxBacklogBytes?: number;
  /** Called once when the backlog cap is exceeded; the writer is dead after. */
  readonly onOverflow: () => void;
}

export class BoundedWriter {
  private readonly socket: ByteSocket;
  private readonly maxBacklogBytes: number;
  private readonly onOverflow: () => void;

  private queue: Uint8Array[] = [];
  private queuedBytes = 0;
  private dead = false;
  private overflowedFlag = false;

  constructor(socket: ByteSocket, options: BoundedWriterOptions) {
    this.socket = socket;
    this.maxBacklogBytes = options.maxBacklogBytes ?? DEFAULT_MAX_BACKLOG_BYTES;
    this.onOverflow = options.onOverflow;
  }

  /** True while earlier writes still have unwritten bytes queued. */
  get busy(): boolean {
    return this.queue.length > 0;
  }

  /** Queued bytes not yet accepted by the kernel. */
  get pendingBytes(): number {
    return this.queuedBytes;
  }

  /** True once the writer is dead: the socket threw or the cap was hit. */
  get failed(): boolean {
    return this.dead;
  }

  /**
   * True only when the writer died because the backlog cap was exceeded. A
   * dead socket is `failed` but not `overflowed`: the kernel maps the two to
   * different close codes (1009 vs 1006).
   */
  get overflowed(): boolean {
    return this.overflowedFlag;
  }

  /**
   * Hands bytes to the socket and queues the unwritten tail. Returns false
   * only when the socket is gone or the backlog cap was hit.
   */
  write(bytes: Uint8Array): boolean {
    if (this.dead) return false;
    if (bytes.length === 0) return true;
    if (this.queue.length > 0) {
      // The queue is non-empty: this frame is appended whole — it must never
      // interleave with the unwritten tail of an earlier frame.
      if (this.queuedBytes + bytes.length > this.maxBacklogBytes) {
        this.overflow();
        return false;
      }
      this.queue.push(bytes);
      this.queuedBytes += bytes.length;
      return true;
    }
    const accepted = this.socketWrite(bytes);
    if (accepted === null) {
      // The socket threw: it is gone, and so is this writer.
      this.dead = true;
      return false;
    }
    if (accepted < bytes.length) {
      const tail = bytes.subarray(accepted);
      if (tail.length > this.maxBacklogBytes) {
        this.overflow();
        return false;
      }
      this.queue.push(tail);
      this.queuedBytes += tail.length;
    }
    return true;
  }

  /** Flushes the backlog; call from the socket's `drain` handler. */
  drain(): void {
    if (this.dead) return;
    while (this.queue.length > 0) {
      const head = this.queue[0];
      if (head === undefined) return; // defensive: unreachable while non-empty
      const accepted = this.socketWrite(head);
      if (accepted === null) {
        // The socket died mid-flush: the backlog dies with it.
        this.dead = true;
        this.reset();
        return;
      }
      if (accepted >= head.length) {
        this.queuedBytes -= head.length;
        this.queue.shift();
        continue;
      }
      if (accepted > 0) {
        this.queue[0] = head.subarray(accepted);
        this.queuedBytes -= accepted;
      }
      // Partial (or fully refused) write: stop — the next drain() continues.
      return;
    }
  }

  /** Drops the backlog (the peer is gone; close handling owns cleanup). */
  reset(): void {
    this.queue = [];
    this.queuedBytes = 0;
  }

  /**
   * Writes one chunk and normalises the socket's `number | boolean` answer
   * into an accepted-byte count: `true` → everything was accepted, `false` or
   * `0` → nothing was, a number → exactly that many (clamped to the chunk).
   * `null` means the socket threw.
   */
  private socketWrite(chunk: Uint8Array): number | null {
    let result: number | boolean;
    try {
      result = this.socket.write(chunk);
    } catch {
      return null;
    }
    if (result === true) return chunk.length;
    if (result === false) return 0;
    if (!Number.isFinite(result) || result <= 0) return 0;
    return Math.min(result, chunk.length);
  }

  /**
   * Cap exceeded: the backlog can no longer be trusted, so it is dropped and
   * the writer never revives. `onOverflow` fires exactly once — every entry
   * point checks `dead` first.
   */
  private overflow(): void {
    this.dead = true;
    this.overflowedFlag = true;
    this.reset();
    try {
      this.onOverflow();
    } catch {
      // The host's overflow handler is best-effort.
    }
  }
}
