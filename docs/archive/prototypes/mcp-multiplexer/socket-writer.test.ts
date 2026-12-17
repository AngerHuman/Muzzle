import { describe, expect, test } from "bun:test";
import { type BoundedSocket, BoundedSocketWriter } from "./socket-writer";

/** A simple mock socket: accepts at most `capacity` bytes per write. */
function mockSocket(capacity: number) {
  const written: Uint8Array[] = [];
  let terminateCalls = 0;
  const socket: BoundedSocket = {
    write(data) {
      const view =
        typeof data === "string"
          ? Buffer.from(data, "utf8")
          : new Uint8Array(data as unknown as ArrayBuffer);
      const accepted = Math.min(capacity, view.length);
      if (accepted > 0) written.push(view.subarray(0, accepted));
      return accepted;
    },
    terminate() {
      terminateCalls += 1;
    },
  };
  return {
    socket,
    get terminateCalls(): number {
      return terminateCalls;
    },
    get received(): Buffer {
      return Buffer.concat(written.map((chunk) => Buffer.from(chunk)));
    },
  };
}

describe("BoundedSocketWriter", () => {
  test("writeText delivers the full text to the socket", () => {
    const mock = mockSocket(1_000);
    const writer = new BoundedSocketWriter(mock.socket);

    expect(writer.writeText("hello ")).toBe(true);
    expect(writer.writeText("world")).toBe(true);

    expect(mock.received.toString("utf8")).toBe("hello world");
    expect(writer.busy).toBe(false);
    expect(writer.terminated).toBe(false);
  });

  test("a partial write queues the tail and drain() finishes it", () => {
    const mock = mockSocket(3); // tiny kernel buffer: every write is partial
    const writer = new BoundedSocketWriter(mock.socket);
    const text = "0123456789";

    expect(writer.writeText(text)).toBe(true);
    expect(mock.received.toString("utf8")).toBe("012");
    expect(writer.busy).toBe(true);
    expect(writer.pendingBytes).toBe(text.length - 3);

    for (let i = 0; i < 10 && writer.busy; i += 1) writer.drain();

    expect(writer.busy).toBe(false);
    expect(mock.received.toString("utf8")).toBe(text);
    expect(writer.terminated).toBe(false);
  });

  test("overflowing maxOutboundBytes terminates the socket", () => {
    const mock = mockSocket(0); // nothing is ever accepted
    const writer = new BoundedSocketWriter(mock.socket, 20);

    expect(writer.writeText("0123456789")).toBe(true); // queued whole (10 ≤ 20)
    expect(writer.busy).toBe(true);
    // The next frame would push the queue past the cap: terminate, don't buffer.
    expect(writer.writeText("0123456789abcdefgh")).toBe(false); // 10 + 16 > 20

    expect(mock.terminateCalls).toBe(1);
    expect(writer.terminated).toBe(true);
    expect(writer.busy).toBe(false);
    expect(mock.received.length).toBe(0);
    // After termination every write is a no-op.
    expect(writer.writeText("later")).toBe(false);
  });

  test("reset() drops the backlog without touching the socket", () => {
    const mock = mockSocket(2);
    const writer = new BoundedSocketWriter(mock.socket);

    expect(writer.writeText("0123456789")).toBe(true);
    expect(writer.busy).toBe(true);

    writer.reset();

    expect(writer.busy).toBe(false);
    expect(writer.pendingBytes).toBe(0);
    expect(writer.terminated).toBe(false);
    expect(mock.terminateCalls).toBe(0);
    // Nothing queued was flushed on drain; only the initial partial write went out.
    writer.drain();
    expect(mock.received.toString("utf8")).toBe("01");
  });
});
