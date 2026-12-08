import type { WireMessage } from "./types";

/**
 * Bounded inbound queue behind `Tunnel.listen()`.
 *
 * Single consumer: the async iterator may be taken exactly once. `end()`
 * completes the iteration without throwing; a consumer waiting on `next()`
 * is woken up. Queued messages are never dropped: `end()` only finishes the
 * iteration once the queue has drained.
 */
export interface InboundQueueOptions {
  /** Cap on queued body bytes; exceeding it is an inbound overflow. */
  readonly maxBytes: number;
}

interface QueuedMessage {
  readonly message: WireMessage;
  /** Body bytes this message occupies against the cap. */
  readonly bytes: number;
}

export class InboundQueue {
  private readonly maxBytes: number;

  private readonly items: QueuedMessage[] = [];
  private queuedBytes = 0;
  private ended = false;
  private iterated = false;
  private consumerLeft = false;
  /** Resolvers of `next()` calls parked on an empty, not-ended queue. */
  private readonly waiters: Array<() => void> = [];

  constructor(options: InboundQueueOptions) {
    this.maxBytes = options.maxBytes;
  }

  /** Body bytes currently queued. */
  get sizeBytes(): number {
    return this.queuedBytes;
  }

  /** Number of queued messages. */
  get size(): number {
    return this.items.length;
  }

  /**
   * True once the consumer abandoned the iterator (`for await` early exit).
   * The tunnel maps the next rejected push to `consumer_gone`, not to an
   * `inbound_overflow` it did not cause.
   */
  get consumerGone(): boolean {
    return this.consumerLeft;
  }

  /** Returns false when the cap would be exceeded; the message is not queued. */
  push(message: WireMessage, bytes: number): boolean {
    if (this.ended) return false;
    if (this.queuedBytes + bytes > this.maxBytes) return false;
    this.items.push({ message, bytes });
    this.queuedBytes += bytes;
    this.wake();
    return true;
  }

  /** Ends the iteration and wakes a waiting consumer. */
  end(): void {
    this.ended = true;
    this.wake();
  }

  /** Single consumer: the second call throws. */
  [Symbol.asyncIterator](): AsyncIterator<WireMessage> {
    if (this.iterated) {
      throw new Error("InboundQueue is single-consumer: the async iterator was already taken");
    }
    this.iterated = true;
    const queue = this;
    return {
      next(): Promise<IteratorResult<WireMessage>> {
        return queue.nextMessage();
      },
      /** `for await` early exit: the consumer is gone, so nothing more lands. */
      return(): Promise<IteratorResult<WireMessage>> {
        queue.consumerLeft = true;
        queue.ended = true;
        queue.wake();
        return Promise.resolve({ done: true, value: undefined });
      },
    };
  }

  /**
   * One delivery: the head message, or — when the queue is empty and not
   * ended — a promise parked until `push` or `end` wakes it. A message is
   * removed from the queue exactly when it is handed out, so it frees its
   * bytes and can never be delivered twice.
   */
  private async nextMessage(): Promise<IteratorResult<WireMessage>> {
    for (;;) {
      const item = this.items.shift();
      if (item !== undefined) {
        this.queuedBytes -= item.bytes;
        return { done: false, value: item.message };
      }
      if (this.ended) return { done: true, value: undefined };
      await new Promise<void>((resolve) => {
        this.waiters.push(resolve);
      });
    }
  }

  /** Resolves every parked `next()` so it can re-check the queue. */
  private wake(): void {
    const waiters = this.waiters.splice(0);
    for (const resolve of waiters) resolve();
  }
}
