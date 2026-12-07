import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { encodeFrame, FRAME_OK } from "@muzzle/protocol/frame";
import { type BoundedSocket, BoundedSocketWriter } from "./socket";

const dir = mkdtempSync(join(tmpdir(), "muzzle-socket-writer-"));
process.on("exit", () => rmSync(dir, { recursive: true, force: true }));

/** The fake sockets below accept any of `Bun.Socket.write`'s input shapes. */
function toBytes(data: Parameters<BoundedSocket["write"]>[0]): Buffer {
  if (typeof data === "string") return Buffer.from(data, "utf8");
  if (ArrayBuffer.isView(data)) return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  return Buffer.from(data as ArrayBuffer);
}

/** A fake socket that accepts at most `capacity` bytes per write (backpressure). */
function fakeSocket(capacity: number) {
  const written: Uint8Array[] = [];
  let terminated = false;
  const socket: BoundedSocket = {
    write(data) {
      const view = toBytes(data);
      const accepted = Math.min(capacity, view.length);
      if (accepted > 0) written.push(view.subarray(0, accepted));
      return accepted;
    },
    terminate() {
      terminated = true;
    },
  };
  return {
    socket,
    get terminated(): boolean {
      return terminated;
    },
    get received(): Buffer {
      return Buffer.concat(written.map((chunk) => Buffer.from(chunk)));
    },
  };
}

describe("BoundedSocketWriter", () => {
  test("a write larger than the kernel buffer is queued and flushed completely on drain", () => {
    const fake = fakeSocket(1_000); // tiny "kernel buffer" to force backpressure
    const writer = new BoundedSocketWriter(fake.socket);
    const payload = Buffer.alloc(10_000, "x");

    expect(writer.write(payload)).toBe(true);
    // Only the first 1000 bytes went out; the tail is queued, never dropped.
    expect(fake.received.length).toBe(1_000);
    expect(writer.busy).toBe(true);
    expect(writer.pendingBytes).toBe(9_000);

    for (let i = 0; i < 20 && writer.busy; i += 1) writer.drain();

    expect(writer.busy).toBe(false);
    expect(fake.received.length).toBe(10_000);
    expect(fake.received.equals(payload)).toBe(true);
  });

  test("drain stops at a still-partial write and the next drain continues", () => {
    const fake = fakeSocket(4_000);
    const writer = new BoundedSocketWriter(fake.socket);
    const payload = Buffer.alloc(10_000, "y");

    writer.write(payload);
    expect(fake.received.length).toBe(4_000);
    writer.drain(); // accepts 4000, then only 2000 of the remaining 6000
    expect(fake.received.length).toBe(8_000);
    expect(writer.busy).toBe(true);
    writer.drain();
    expect(fake.received.length).toBe(10_000);
    expect(writer.busy).toBe(false);
  });

  test("a second frame while the queue is non-empty is appended, never spliced", () => {
    const fake = fakeSocket(1_000);
    const writer = new BoundedSocketWriter(fake.socket);
    const first = encodeFrame(FRAME_OK, { type: "ok", body: "a".repeat(3_000) });
    const second = encodeFrame(FRAME_OK, { type: "ok", body: "b".repeat(3_000) });

    expect(writer.write(first)).toBe(true);
    expect(writer.busy).toBe(true);
    // A naive `socket.write()` here would interleave the second frame's head
    // with the queued tail of the first and corrupt the peer's parser.
    expect(writer.write(second)).toBe(true);
    expect(fake.received.length).toBe(1_000);
    expect(writer.pendingBytes).toBe(first.length + second.length - 1_000);

    for (let i = 0; i < 20 && writer.busy; i += 1) writer.drain();

    // Two whole frames, in order, byte for byte — nothing interleaved.
    expect(fake.received.equals(Buffer.concat([first, second]))).toBe(true);
    expect(fake.terminated).toBe(false);
  });

  test("a partial write of an empty frame is a no-op", () => {
    const fake = fakeSocket(0);
    const writer = new BoundedSocketWriter(fake.socket);

    expect(writer.write(new Uint8Array(0))).toBe(true);
    expect(writer.busy).toBe(false);
    expect(fake.received.length).toBe(0);
  });

  test("a failed write reports false and drain drops the backlog instead of looping", () => {
    let broken = false;
    const socket: BoundedSocket = {
      write(data) {
        if (broken) throw new Error("EPIPE");
        const view = toBytes(data);
        if (view[0] === 0xff) return -1; // a refused write kills the writer
        return Math.min(1, view.length); // partial write: the tail is queued
      },
      terminate() {},
    };

    // A refused write (-1) marks the writer dead immediately.
    const refused = new BoundedSocketWriter(socket);
    expect(refused.write(new Uint8Array([0xff]))).toBe(false);
    expect(refused.terminated).toBe(true);

    // A live writer with a backlog: the next drain hits EPIPE, drops the
    // backlog and dies — the catch branch must run, not an early `dead` return.
    const writer = new BoundedSocketWriter(socket);
    expect(writer.write(new Uint8Array([1, 2, 3]))).toBe(true); // 1 of 3 accepted
    expect(writer.busy).toBe(true);
    writer.write(new Uint8Array(100).fill(7)); // queued behind the backlog
    writer.writeText("hello");
    broken = true;
    writer.drain(); // must not throw or loop forever
    expect(writer.busy).toBe(false);
    expect(writer.terminated).toBe(true);
    expect(writer.write(new Uint8Array(10))).toBe(false);
  });

  test("overflowing the bounded queue terminates the socket: frame atomicity over memory", () => {
    const fake = fakeSocket(0); // nothing is ever accepted
    const writer = new BoundedSocketWriter(fake.socket, 1_000);

    expect(writer.write(new Uint8Array(600))).toBe(true); // queued (600 ≤ cap)
    expect(writer.busy).toBe(true);
    // The next frame would push the queue past the cap: terminate, don't buffer.
    expect(writer.write(new Uint8Array(500))).toBe(false);
    expect(fake.terminated).toBe(true);
    expect(writer.terminated).toBe(true);
    expect(writer.busy).toBe(false);
    // After termination every write is a no-op.
    expect(writer.write(new Uint8Array(10))).toBe(false);
    expect(fake.received.length).toBe(0);
  });

  test("a first write larger than the cap on a stuck socket is refused, not buffered", () => {
    const fake = fakeSocket(0);
    const writer = new BoundedSocketWriter(fake.socket, 1_000);

    expect(writer.write(new Uint8Array(2_000))).toBe(false);
    expect(fake.terminated).toBe(true);
    expect(writer.pendingBytes).toBe(0);
  });

  test("reset drops the backlog without touching the socket", () => {
    const fake = fakeSocket(10);
    const writer = new BoundedSocketWriter(fake.socket);

    writer.write(new Uint8Array(100));
    expect(writer.busy).toBe(true);
    writer.reset();
    expect(writer.busy).toBe(false);
    expect(writer.pendingBytes).toBe(0);
    expect(writer.terminated).toBe(false);
    expect(fake.terminated).toBe(false);
  });

  test("over a real UDS pair a >256 KiB single write arrives complete", async () => {
    const socketPath = join(dir, "big.sock");
    const payload = Buffer.alloc(512 * 1024, "z"); // 512 KiB > the UDS kernel buffer
    const received: Buffer[] = [];
    let writer: BoundedSocketWriter | undefined;
    let done: () => void = () => {};
    const allReceived = new Promise<void>((resolve) => {
      done = resolve;
    });

    const listener = Bun.listen({
      unix: socketPath,
      socket: {
        open(socket) {
          writer = new BoundedSocketWriter(socket);
          // One giant write — the partial-write scenario that used to drop
          // the tail silently.
          writer.write(payload);
        },
        drain() {
          writer?.drain();
        },
        close() {
          done();
        },
      },
    });

    const client = await Bun.connect({
      unix: socketPath,
      socket: {
        data(_socket, chunk) {
          received.push(Buffer.from(chunk));
          if (received.reduce((n, c) => n + c.length, 0) >= payload.length) {
            client.end();
            done();
          }
        },
        close() {
          done();
        },
      },
    });

    await allReceived;
    listener.stop(true);
    const total = Buffer.concat(received);
    expect(total.length).toBe(payload.length);
    expect(total.equals(payload)).toBe(true);
  });
});
