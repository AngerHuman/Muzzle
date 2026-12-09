import { describe, expect, test } from "bun:test";
import {
  decodeFrame,
  encodeWireMessage,
  HEADER_BYTES,
  type WireFrame,
  WireFrameReader,
  type WireMessage,
} from "./index";

const hex = (bytes: Uint8Array): string =>
  Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

function decodeFirst(frames: WireFrame[]): WireMessage {
  const frame = frames[0];
  if (frame === undefined) throw new Error("reader emitted no frame");
  return decodeFrame(frame);
}

const hello: WireMessage = {
  type: "hello",
  min: 2,
  max: 2,
  tenant: "t",
  agentId: "a",
  instanceId: "i",
  bootId: "b",
  nonce: "n",
  resume: null,
  capabilities: ["x"],
  clientTime: "now",
};

describe("golden frames (10-byte header, big-endian)", () => {
  test("hello", () => {
    const frame = encodeWireMessage(hello);
    expect(hex(frame)).toBe(
      "4d5a3200" + // magic
        "02" + // version
        "01" + // type HELLO
        "0000008c" + // bodyLen 140
        "7b226d696e223a322c226d6178223a322c2274656e616e74223a2274222c226167656e744964223a2261222c22696e7374616e63654964223a2269222c22626f6f744964223a2262222c226e6f6e6365223a226e222c22726573756d65223a6e756c6c2c226361706162696c6974696573223a5b2278225d2c22636c69656e7454696d65223a226e6f77227d",
    );
    expect(decodeFirst(new WireFrameReader().push(frame))).toEqual(hello);
  });

  test("op", () => {
    const frame = encodeWireMessage({
      type: "op",
      opId: 7,
      method: "ping",
      params: { k: 1 },
      deadlineMs: 1000,
    });
    expect(hex(frame)).toBe(
      "4d5a3200" +
        "02" +
        "10" + // type OP
        "0000003d" + // bodyLen 61
        "7b226f704964223a372c226d6574686f64223a2270696e67222c22706172616d73223a7b226b223a317d2c22646561646c696e654d73223a313030307d",
    );
  });

  test("ping", () => {
    const frame = encodeWireMessage({ type: "ping", ts: 123 });
    expect(hex(frame)).toBe(
      "4d5a3200" +
        "02" +
        "30" + // type PING
        "0000000a" + // bodyLen 10
        "7b227473223a3132337d",
    );
  });

  test("bye", () => {
    const frame = encodeWireMessage({ type: "bye", code: 1001, reason: "shutdown" });
    expect(hex(frame)).toBe(
      "4d5a3200" +
        "02" +
        "7f" + // type BYE
        "00000021" + // bodyLen 33
        "7b22636f6465223a313030312c22726561736f6e223a2273687574646f776e227d",
    );
  });

  test("the discriminant travels in the header only, never in the body", () => {
    for (const message of [
      hello,
      { type: "ping", ts: 123 } as const,
      { type: "bye", code: 1001, reason: "shutdown" } as const,
    ]) {
      const frame = encodeWireMessage(message);
      const body = new TextDecoder().decode(frame.subarray(HEADER_BYTES));
      expect(body).not.toContain('"type"');
      expect(Object.hasOwn(JSON.parse(body) as Record<string, unknown>, "type")).toBe(false);
    }
  });
});

describe("handcrafted frames", () => {
  /**
   * Bytes written by hand, not by the encoder: header `4d5a3200 02 30 0000000a`
   * (magic, v2, PING, bodyLen 10) followed by `{"ts":123}`. The decoder must
   * accept them on their own merits.
   */
  const PING_BYTES = new Uint8Array([
    0x4d,
    0x5a,
    0x32,
    0x00, // magic
    0x02, // version
    0x30, // type PING
    0x00,
    0x00,
    0x00,
    0x0a, // bodyLen 10
    0x7b,
    0x22,
    0x74,
    0x73,
    0x22,
    0x3a,
    0x31,
    0x32,
    0x33,
    0x7d, // {"ts":123}
  ]);

  test("a byte-literal ping frame decodes to the expected message", () => {
    expect(hex(PING_BYTES.subarray(0, HEADER_BYTES))).toBe("4d5a320002300000000a");
    const frames = new WireFrameReader().push(PING_BYTES);
    expect(frames.length).toBe(1);
    expect(decodeFirst(frames)).toEqual({ type: "ping", ts: 123 });
  });

  test("a byte-literal bye frame with details decodes strictly", () => {
    // {"code":4401,"reason":"unauthorized","retryAfterMs":1000}
    const body = new TextEncoder().encode(
      '{"code":4401,"reason":"unauthorized","retryAfterMs":1000}',
    );
    const frame = new Uint8Array(HEADER_BYTES + body.length);
    frame.set([0x4d, 0x5a, 0x32, 0x00, 0x02, 0x7f], 0);
    const view = new DataView(frame.buffer);
    view.setUint32(6, body.length, false);
    frame.set(body, HEADER_BYTES);

    const message = decodeFirst(new WireFrameReader().push(frame));
    expect(message).toEqual({
      type: "bye",
      code: 4401,
      reason: "unauthorized",
      retryAfterMs: 1000,
    });
  });
});
