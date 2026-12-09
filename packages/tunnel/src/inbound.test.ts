import { describe, expect, test } from "bun:test";
import { MESSAGE_TYPE } from "@muzzle/wire";
import { InboundQueue } from "./inbound";
import type { WireMessage } from "./types";

/** A minimal `WireMessage` whose `reason` identifies it in assertions. */
function msg(reason: string): WireMessage {
  return { type: MESSAGE_TYPE.DRAIN, deadlineMs: 0, reason };
}

describe("InboundQueue", () => {
  test("delivers messages in FIFO order, exactly once, and frees their bytes", async () => {
    const queue = new InboundQueue({ maxBytes: 100 });
    expect(queue.push(msg("a"), 2)).toBe(true);
    expect(queue.push(msg("b"), 3)).toBe(true);
    expect(queue.push(msg("c"), 5)).toBe(true);
    expect(queue.size).toBe(3);
    expect(queue.sizeBytes).toBe(10);

    const iter = queue[Symbol.asyncIterator]();
    const first = await iter.next();
    expect(first.done).toBe(false);
    expect(first.value).toEqual(msg("a"));
    expect(queue.size).toBe(2);
    expect(queue.sizeBytes).toBe(8); // "a"'s bytes freed on delivery

    const second = await iter.next();
    expect(second.value).toEqual(msg("b"));
    expect(queue.sizeBytes).toBe(5);

    const third = await iter.next();
    expect(third.value).toEqual(msg("c"));
    expect(queue.size).toBe(0);
    expect(queue.sizeBytes).toBe(0);

    // Nothing is queued: end() finishes the iteration, and done stays done.
    queue.end();
    expect((await iter.next()).done).toBe(true);
    expect((await iter.next()).done).toBe(true);
  });

  test("a consumer waiting on an empty queue is woken by a later push", async () => {
    const queue = new InboundQueue({ maxBytes: 10 });
    const iter = queue[Symbol.asyncIterator]();
    const pending = iter.next(); // parks: nothing queued, no end yet

    expect(queue.push(msg("late"), 4)).toBe(true);
    const result = await pending;
    expect(result.done).toBe(false);
    expect(result.value).toEqual(msg("late"));
    expect(queue.sizeBytes).toBe(0);
  });

  test("end() wakes a parked consumer and completes the iteration without throwing", async () => {
    const queue = new InboundQueue({ maxBytes: 10 });
    const iter = queue[Symbol.asyncIterator]();
    const pending = iter.next(); // parked on the empty queue

    queue.end();
    queue.end(); // a second end is a no-op

    const result = await pending;
    expect(result.done).toBe(true);
    expect((await iter.next()).done).toBe(true); // done stays done
  });

  test("end() lets queued messages out before finishing the iteration", async () => {
    const queue = new InboundQueue({ maxBytes: 10 });
    expect(queue.push(msg("a"), 1)).toBe(true);
    expect(queue.push(msg("b"), 1)).toBe(true);
    queue.end();

    const seen: WireMessage[] = [];
    for await (const message of queue) seen.push(message);

    expect(seen).toEqual([msg("a"), msg("b")]); // nothing lost, nothing doubled
    expect(queue.size).toBe(0);
    expect(queue.sizeBytes).toBe(0);
  });

  test("an ended queue with nothing queued finishes immediately", async () => {
    const queue = new InboundQueue({ maxBytes: 10 });
    queue.end();
    const result = await queue[Symbol.asyncIterator]().next();
    expect(result.done).toBe(true);
  });

  test("a second iterator is a programming error; the first keeps working", async () => {
    const queue = new InboundQueue({ maxBytes: 10 });
    expect(queue.push(msg("a"), 1)).toBe(true);
    const first = queue[Symbol.asyncIterator]();

    expect(() => queue[Symbol.asyncIterator]()).toThrow(Error);

    const result = await first.next();
    expect(result.value).toEqual(msg("a"));
  });

  test("push past the cap is refused; the message is not queued and the room is reusable", async () => {
    const queue = new InboundQueue({ maxBytes: 5 });
    expect(queue.push(msg("a"), 3)).toBe(true);
    expect(queue.push(msg("b"), 2)).toBe(true); // exactly at the cap
    expect(queue.push(msg("c"), 1)).toBe(false); // 3+2+1 > 5 → refused

    expect(queue.size).toBe(2); // "c" never landed
    expect(queue.sizeBytes).toBe(5);

    const iter = queue[Symbol.asyncIterator]();
    expect((await iter.next()).value).toEqual(msg("a"));
    expect(queue.sizeBytes).toBe(2);
    expect((await iter.next()).value).toEqual(msg("b"));
    expect(queue.sizeBytes).toBe(0);

    // Consumption frees the cap: the refusal was about the bound, not corruption.
    expect(queue.push(msg("d"), 5)).toBe(true);
    expect(queue.sizeBytes).toBe(5);
    expect((await iter.next()).value).toEqual(msg("d")); // "c" never appears
  });

  test("push after end() is refused", () => {
    const queue = new InboundQueue({ maxBytes: 10 });
    expect(queue.push(msg("a"), 1)).toBe(true);
    queue.end();

    expect(queue.push(msg("b"), 1)).toBe(false);
    expect(queue.size).toBe(1); // only "a" remains; "b" never landed
    expect(queue.sizeBytes).toBe(1);
  });

  test("a slow consumer under a tight cap still sees every message in order", async () => {
    const queue = new InboundQueue({ maxBytes: 4 }); // at most 4 one-byte messages
    const total = 50;
    const seen: string[] = [];

    const consuming = (async () => {
      for await (const message of queue) {
        if (message.type === MESSAGE_TYPE.DRAIN) seen.push(message.reason);
      }
    })();

    for (let i = 0; i < total; i += 1) {
      while (!queue.push(msg(String(i)), 1)) await Promise.resolve();
    }
    queue.end();
    await consuming;

    expect(seen).toEqual(Array.from({ length: total }, (_, i) => String(i)));
    expect(queue.size).toBe(0);
    expect(queue.sizeBytes).toBe(0);
  });
});
