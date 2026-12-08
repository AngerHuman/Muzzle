import { describe, expect, test } from "bun:test";
import type { ByteSocket } from "./types";
import { BoundedWriter } from "./writer";

/** The fake socket's answer to one `write` call. */
type Accept = (chunk: Uint8Array) => number | boolean;

function concat(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((n, chunk) => n + chunk.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function bytes(...values: number[]): Uint8Array {
  return Uint8Array.from(values);
}

/**
 * A fake `ByteSocket` recording every accepted chunk. `accept` is swappable so
 * a test can flip a socket from refusing to accepting mid-flight.
 */
function fakeSocket(initial: Accept = (chunk) => chunk.length) {
  const accepted: Uint8Array[] = [];
  let accept = initial;
  let writeCalls = 0;
  const socket: ByteSocket = {
    write(chunk) {
      writeCalls += 1;
      const result = accept(chunk);
      if (result === true) {
        accepted.push(chunk);
      } else if (typeof result === "number" && result > 0) {
        accepted.push(chunk.subarray(0, result));
      }
      return result;
    },
    end() {},
    terminate() {},
  };
  return {
    socket,
    setAccept(next: Accept): void {
      accept = next;
    },
    get writeCalls(): number {
      return writeCalls;
    },
    get received(): Uint8Array {
      return concat(accepted);
    },
  };
}

/** Drains until the queue empties; the guard turns a drain bug into a failure. */
function drainAll(writer: BoundedWriter): void {
  let guard = 0;
  while (writer.busy && guard < 100) {
    writer.drain();
    guard += 1;
  }
}

describe("BoundedWriter", () => {
  test("a socket answering `true` accepts the whole frame at once", () => {
    const fake = fakeSocket(() => true);
    const writer = new BoundedWriter(fake.socket, { onOverflow: () => {} });
    const frame = bytes(1, 2, 3, 4, 5);

    expect(writer.write(frame)).toBe(true);
    expect(fake.received).toEqual(frame);
    expect(writer.busy).toBe(false);
    expect(writer.pendingBytes).toBe(0);
  });

  test("a byte count equal to the frame length accepts it whole", () => {
    const fake = fakeSocket((chunk) => chunk.length);
    const writer = new BoundedWriter(fake.socket, { onOverflow: () => {} });
    const frame = bytes(7, 8, 9);

    expect(writer.write(frame)).toBe(true);
    expect(fake.received).toEqual(frame);
    expect(writer.busy).toBe(false);
    expect(writer.pendingBytes).toBe(0);
  });

  test("a partial write queues the tail; drain() completes the stream in frame order", () => {
    const fake = fakeSocket((chunk) => Math.min(chunk.length, 4));
    const writer = new BoundedWriter(fake.socket, { onOverflow: () => {} });
    const first = bytes(1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
    const second = bytes(11, 12, 13, 14, 15, 16);

    expect(writer.write(first)).toBe(true);
    expect(fake.received).toEqual(first.subarray(0, 4));
    expect(writer.busy).toBe(true);
    expect(writer.pendingBytes).toBe(6);

    // The queue is non-empty: the second frame is appended whole, never
    // spliced into the first frame's unwritten tail.
    expect(writer.write(second)).toBe(true);
    expect(fake.received.length).toBe(4);
    expect(writer.pendingBytes).toBe(12);

    drainAll(writer);
    expect(writer.busy).toBe(false);
    expect(writer.pendingBytes).toBe(0);
    expect(fake.received).toEqual(concat([first, second]));
  });

  test("drain() stops at the first still-partial write; the next drain continues", () => {
    const fake = fakeSocket((chunk) => Math.min(chunk.length, 4));
    const writer = new BoundedWriter(fake.socket, { onOverflow: () => {} });
    const frame = Uint8Array.from({ length: 10 }, (_, i) => i + 1);

    expect(writer.write(frame)).toBe(true); // 4 accepted, 6 queued
    writer.drain(); // 4 more accepted, then the write goes partial → stop
    expect(fake.received).toEqual(frame.subarray(0, 8));
    expect(writer.busy).toBe(true);
    writer.drain(); // the remaining 2 go out, the queue empties
    expect(fake.received).toEqual(frame);
    expect(writer.busy).toBe(false);
  });

  test("frames appended behind a backlog keep their order byte for byte", () => {
    const fake = fakeSocket((chunk) => Math.min(chunk.length, 2));
    const writer = new BoundedWriter(fake.socket, { onOverflow: () => {} });
    const first = bytes(10, 11, 12, 13);
    const second = bytes(20, 21);

    expect(writer.write(first)).toBe(true); // 2 accepted, [10..13] queued
    expect(writer.write(second)).toBe(true); // appended behind the backlog
    drainAll(writer);

    // A naive implementation would interleave the second frame's head with the
    // queued tail of the first and corrupt the peer's frame parser.
    expect(fake.received).toEqual(concat([first, second]));
  });

  test("a refused write (`false` or `0`) queues the whole frame instead of dropping it", () => {
    for (const refuse of [false, 0] as const) {
      const fake = fakeSocket(() => refuse);
      const writer = new BoundedWriter(fake.socket, { onOverflow: () => {} });
      const frame = bytes(1, 2, 3);

      expect(writer.write(frame)).toBe(true); // queued, not lost
      expect(fake.received.length).toBe(0);
      expect(writer.busy).toBe(true);
      expect(writer.pendingBytes).toBe(3);

      fake.setAccept((chunk) => chunk.length);
      writer.drain();
      expect(fake.received).toEqual(frame);
      expect(writer.busy).toBe(false);
    }
  });

  test("overflow fires onOverflow exactly once and kills every later write", () => {
    let overflows = 0;
    const fake = fakeSocket(() => 0); // nothing is ever accepted
    const writer = new BoundedWriter(fake.socket, {
      maxBacklogBytes: 100,
      onOverflow: () => {
        overflows += 1;
      },
    });

    expect(writer.write(new Uint8Array(60))).toBe(true); // queued: 60 ≤ 100
    expect(writer.busy).toBe(true);
    expect(writer.write(new Uint8Array(50))).toBe(false); // 110 > 100 → overflow
    expect(overflows).toBe(1);
    expect(writer.busy).toBe(false);
    expect(writer.pendingBytes).toBe(0);

    expect(writer.write(new Uint8Array(10))).toBe(false); // dead: no buffering
    writer.drain(); // dead: no-op, must not throw or fire again
    expect(overflows).toBe(1);
    expect(fake.received.length).toBe(0);
  });

  test("a first write larger than the cap overflows without buffering", () => {
    let overflows = 0;
    const fake = fakeSocket(() => 0);
    const writer = new BoundedWriter(fake.socket, {
      maxBacklogBytes: 10,
      onOverflow: () => {
        overflows += 1;
      },
    });

    expect(writer.write(new Uint8Array(11))).toBe(false);
    expect(overflows).toBe(1);
    expect(writer.busy).toBe(false);
    expect(writer.pendingBytes).toBe(0);
  });

  test("the unwritten tail of a partial write counts against the cap", () => {
    let overflows = 0;
    const fake = fakeSocket((chunk) => Math.min(chunk.length, 5));
    const writer = new BoundedWriter(fake.socket, {
      maxBacklogBytes: 10,
      onOverflow: () => {
        overflows += 1;
      },
    });

    expect(writer.write(new Uint8Array(20))).toBe(false); // 5 accepted, tail 15 > 10
    expect(overflows).toBe(1);
    expect(writer.pendingBytes).toBe(0);
    expect(fake.received.length).toBe(5); // the accepted head stays on the wire
  });

  test("the default cap is 2 MiB", () => {
    let overflows = 0;
    const fake = fakeSocket(() => 0);
    const writer = new BoundedWriter(fake.socket, {
      onOverflow: () => {
        overflows += 1;
      },
    });

    expect(writer.write(new Uint8Array(2 * 1024 * 1024))).toBe(true); // exactly at the cap
    expect(writer.busy).toBe(true);
    expect(writer.write(new Uint8Array(1))).toBe(false); // one byte over → overflow
    expect(overflows).toBe(1);
  });

  test("a socket that throws in write kills the writer without throwing", () => {
    const socket: ByteSocket = {
      write() {
        throw new Error("EPIPE");
      },
      end() {},
      terminate() {},
    };
    const writer = new BoundedWriter(socket, { onOverflow: () => {} });

    expect(writer.write(bytes(1, 2, 3))).toBe(false);
    expect(writer.write(bytes(4))).toBe(false);
    expect(() => writer.drain()).not.toThrow();
    expect(writer.busy).toBe(false);
    expect(writer.pendingBytes).toBe(0);
  });

  test("a socket that throws mid-drain drops the backlog and dies", () => {
    let broken = false;
    const socket: ByteSocket = {
      write(chunk) {
        if (broken) throw new Error("EPIPE");
        return Math.min(1, chunk.length); // one byte at a time: a backlog forms
      },
      end() {},
      terminate() {},
    };
    const writer = new BoundedWriter(socket, { onOverflow: () => {} });

    expect(writer.write(bytes(1, 2, 3))).toBe(true); // 1 accepted, 2 queued
    expect(writer.busy).toBe(true);
    broken = true;

    expect(() => writer.drain()).not.toThrow();
    expect(writer.busy).toBe(false);
    expect(writer.pendingBytes).toBe(0);
    expect(writer.write(bytes(9))).toBe(false); // dead
  });

  test("reset() drops the backlog without killing a live writer", () => {
    const fake = fakeSocket((chunk) => Math.min(chunk.length, 2));
    const writer = new BoundedWriter(fake.socket, { onOverflow: () => {} });

    writer.write(new Uint8Array(10)); // 2 accepted, 8 queued
    expect(writer.busy).toBe(true);
    writer.reset();
    expect(writer.busy).toBe(false);
    expect(writer.pendingBytes).toBe(0);

    expect(writer.write(bytes(1, 2))).toBe(true); // still alive
    // reset() drops only the backlog: the 2 bytes already on the wire stay.
    expect(fake.received).toEqual(bytes(0, 0, 1, 2));
  });

  test("reset() does not revive a dead writer", () => {
    let overflows = 0;
    const fake = fakeSocket(() => 0);
    const writer = new BoundedWriter(fake.socket, {
      maxBacklogBytes: 1,
      onOverflow: () => {
        overflows += 1;
      },
    });

    expect(writer.write(new Uint8Array(5))).toBe(false); // overflow
    expect(overflows).toBe(1);
    writer.reset();
    expect(writer.write(new Uint8Array(1))).toBe(false); // still dead
    expect(overflows).toBe(1);
  });

  test("a zero-length write is a no-op returning true", () => {
    const fake = fakeSocket(() => 0); // would queue if the write ever landed
    const writer = new BoundedWriter(fake.socket, { onOverflow: () => {} });

    expect(writer.write(new Uint8Array(0))).toBe(true);
    expect(fake.writeCalls).toBe(0);
    expect(writer.busy).toBe(false);
    expect(writer.pendingBytes).toBe(0);
  });
});
