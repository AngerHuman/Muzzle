import { describe, expect, test } from "bun:test";
import { codeOf, entryOf } from "../test/test-helpers";
import {
  decodeFrame,
  encodeHeader,
  encodeWireFrame,
  encodeWireMessage,
  HEADER_BYTES,
  MESSAGE_TYPE,
  WIRE_MAX_BODY,
  WireError,
  WireFrameReader,
  type WireMessage,
} from "./index";

const hello: WireMessage = {
  type: MESSAGE_TYPE.HELLO,
  tenant: "t",
  agentId: "a",
  instanceId: "i",
  bootId: "b",
  nonce: "n",
  resume: null,
  capabilities: ["x"],
  clientTime: "now",
};

const encoder = new TextEncoder();

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function pushAll(reader: WireFrameReader, bytes: Uint8Array, chunkSize: number): unknown[] {
  const frames: unknown[] = [];
  for (let i = 0; i < bytes.length; i += chunkSize) {
    frames.push(...reader.push(bytes.subarray(i, Math.min(i + chunkSize, bytes.length))));
  }
  return frames;
}

describe("WireFrameReader", () => {
  test("chunked input of any size yields the same stream as one piece", () => {
    const a = encodeWireMessage(hello);
    const b = encodeWireMessage({ type: MESSAGE_TYPE.PING, ts: 1 });
    const c = encodeWireMessage({ type: MESSAGE_TYPE.BYE, code: 1001, reason: "bye" });
    const stream = concat(a, b, c);

    const whole = pushAll(new WireFrameReader(), stream, stream.length);
    for (const chunkSize of [1, 2, 3, 5, 7, 9, 10, 11, 31, 64]) {
      const chunked = pushAll(new WireFrameReader(), stream, chunkSize);
      expect(chunked).toEqual(whole);
    }
    expect(whole.length).toBe(3);
  });

  test("garbage fails with bad_frame without hanging or growing memory", () => {
    const reader = new WireFrameReader();
    const garbage = new Uint8Array(4096).map((_, i) => (i * 31) % 256);
    expect(() => reader.push(garbage)).toThrow(WireError);
    expect(codeOf(() => new WireFrameReader().push(garbage))).toBe("bad_frame");
    expect(new WireFrameReader().bufferedBytes).toBe(0);
  });

  test("unknown critical type (0x00..0x7F) throws unknown_type", () => {
    for (const type of [0x00, 0x05, 0x22, 0x32, 0x33, 0x54, 0x7e]) {
      const frame = encodeWireFrame({ type }, encoder.encode("{}"));
      expect(codeOf(() => new WireFrameReader().push(frame))).toBe("unknown_type");
    }
  });

  test("unknown optional type (0x80..0xFF) is skipped by length and counted", () => {
    const reader = new WireFrameReader();
    const ext = encodeWireFrame({ type: 0x80 }, encoder.encode("opaque-ext-payload"));
    const ping = encodeWireMessage({ type: MESSAGE_TYPE.PING, ts: 7 });

    // Split the extension body across pushes: still skipped, never surfaced.
    expect(reader.push(ext.subarray(0, 14))).toEqual([]);
    expect(reader.push(ext.subarray(14))).toEqual([]);
    expect(reader.unknownExtensions).toBe(1);
    expect(reader.push(ping)).toEqual([expect.objectContaining({ type: 0x30 })]);
  });

  test("an unknown optional frame in the middle of a stream changes nothing", () => {
    const first = encodeWireMessage({ type: MESSAGE_TYPE.PING, ts: 1 });
    const ext = encodeWireFrame({ type: 0x83 }, encoder.encode("extension"));
    const second = encodeWireMessage({ type: MESSAGE_TYPE.PING, ts: 2 });

    const reader = new WireFrameReader();
    const frames = reader.push(concat(first, ext, second));

    expect(frames.length).toBe(2);
    expect(frames.map(decodeFrame)).toEqual([
      { type: MESSAGE_TYPE.PING, ts: 1 },
      { type: MESSAGE_TYPE.PING, ts: 2 },
    ]);
    expect(reader.unknownExtensions).toBe(1);
    expect(reader.unknownExtensionBytes).toBe(9);
  });

  test("an unknown optional frame with bodyLen 0 is skipped and counted", () => {
    const reader = new WireFrameReader();
    const empty = encodeWireFrame({ type: 0x82 }, new Uint8Array(0));
    expect(reader.push(empty)).toEqual([]);
    expect(reader.unknownExtensions).toBe(1);
    expect(reader.unknownExtensionBytes).toBe(0);
    const ping = encodeWireMessage({ type: MESSAGE_TYPE.PING, ts: 5 });
    expect(reader.push(ping).length).toBe(1);
  });

  test("unknown optional frames are metered over the reader's life", () => {
    const reader = new WireFrameReader();
    const empty = encodeWireFrame({ type: 0x83 }, new Uint8Array(0));
    for (let i = 0; i < 64; i++) expect(reader.push(empty)).toEqual([]);
    expect(reader.unknownExtensions).toBe(64);
    try {
      reader.push(empty);
      expect.unreachable();
    } catch (error) {
      const err = error as WireError;
      expect(err.code).toBe("unknown_type");
      expect(err.details?.maxUnknownFrames).toBe(64);
      expect(err.details?.unknownFrames).toBe(65);
    }

    const one = new WireFrameReader({ maxUnknownFrames: 1 });
    expect(one.push(empty)).toEqual([]);
    expect(codeOf(() => one.push(empty))).toBe("unknown_type");
  });

  test("unknown optional bytes are capped too", () => {
    const reader = new WireFrameReader({ maxUnknownBytes: 100 });
    expect(reader.push(encodeWireFrame({ type: 0x84 }, new Uint8Array(100)))).toEqual([]);
    expect(reader.unknownExtensionBytes).toBe(100);
    try {
      reader.push(encodeWireFrame({ type: 0x84 }, new Uint8Array(1)));
      expect.unreachable();
    } catch (error) {
      const err = error as WireError;
      expect(err.code).toBe("unknown_type");
      expect(err.details?.maxUnknownBytes).toBe(100);
    }
  });

  test("bodyLen above the global cap is too_large before any body byte is read", () => {
    const reader = new WireFrameReader();
    // Header only: bodyLen = WIRE_MAX_BODY + 1, body never pushed.
    const header = encodeHeader({ type: 0x10, bodyLen: WIRE_MAX_BODY + 1 });
    expect(codeOf(() => reader.push(header))).toBe("too_large");
    // Nothing was buffered for a body.
    expect(reader.bufferedBytes).toBeLessThanOrEqual(header.length);
  });

  test("bodyLen above the per-type maxBody is too_large before the body is buffered", () => {
    const reader = new WireFrameReader();
    // PING maxBody is 1 KiB; claim 2 KiB and push only the header.
    const header = encodeHeader({ type: 0x30, bodyLen: 2048 });
    try {
      reader.push(header);
      expect.unreachable();
    } catch (error) {
      const err = error as WireError;
      expect(err.code).toBe("too_large");
      expect(err.details?.maxBody).toBe(1024);
    }
    // 0.10.4 T8: the header is validated BEFORE the chunk is buffered, so
    // not even the 10 header bytes are held — no byte of the rejected push
    // was ever copied into the reader.
    expect(reader.bufferedBytes).toBe(0);
  });

  test("0.10.4 T8: a lying header fails before a huge chunk is buffered", () => {
    // Regression: push() appended the whole chunk before parse() validated
    // the header, so one huge push cost a huge copy before being rejected.
    const reader = new WireFrameReader();
    const header = encodeHeader({ type: 0x30, bodyLen: 2048 }); // PING cap is 1 KiB
    const huge = new Uint8Array(8 * 1024 * 1024);
    huge.set(header, 0);
    expect(codeOf(() => reader.push(huge))).toBe("too_large");
    expect(reader.bufferedBytes).toBe(0);
    expect(reader.capacityBytes).toBe(0);
  });

  test("0.10.4 T8: the pre-buffer header check keeps valid streams byte-identical", () => {
    // A valid frame pushed whole still decodes, and a partial header still
    // waits for the rest (the pre-check only runs at a frame boundary with a
    // full header in the chunk).
    const reader = new WireFrameReader();
    const frame = encodeWireFrame({ type: 0x30 }, new TextEncoder().encode("{}"));
    const half = Math.floor(frame.length / 2);
    expect(reader.push(frame.subarray(0, half))).toEqual([]);
    const frames = reader.push(frame.subarray(half));
    expect(frames).toHaveLength(1);
    expect(frames[0]?.type).toBe(0x30);
  });

  test("a zero-length body is bad_frame for every known type", () => {
    // Kernel-plane and domain alike: the schema has no defaults to fall back
    // on, so no known type accepts an empty body.
    for (const type of [0x01, 0x10, 0x30, 0x31, 0x40, 0x7f]) {
      const frame = encodeWireFrame({ type }, new Uint8Array(0));
      expect(codeOf(() => new WireFrameReader().push(frame))).toBe("bad_frame");
    }
  });

  test("partial frames are held without emitting until complete", () => {
    const reader = new WireFrameReader();
    const frame = encodeWireMessage({ type: MESSAGE_TYPE.PING, ts: 99 });
    for (let i = 0; i < frame.length - 1; i++) {
      expect(reader.push(frame.subarray(i, i + 1))).toEqual([]);
    }
    const frames = reader.push(frame.subarray(frame.length - 1));
    expect(frames.length).toBe(1);
    expect(frames[0]).toEqual(expect.objectContaining({ type: 0x30 }));
    expect(frames[0]?.body.length).toBe(frame.length - HEADER_BYTES);
  });

  test("two frames plus the head of a third in one chunk", () => {
    const a = encodeWireMessage({ type: MESSAGE_TYPE.PING, ts: 1 });
    const b = encodeWireMessage({ type: MESSAGE_TYPE.PING, ts: 2 });
    const c = encodeWireMessage({ type: MESSAGE_TYPE.PING, ts: 3 });

    const reader = new WireFrameReader();
    const frames = reader.push(concat(a, b, c.subarray(0, 4)));

    expect(frames.map(decodeFrame)).toEqual([
      { type: MESSAGE_TYPE.PING, ts: 1 },
      { type: MESSAGE_TYPE.PING, ts: 2 },
    ]);
    // The third frame's head is buffered, not emitted: not even a full header.
    expect(reader.bufferedBytes).toBe(4);
    expect(reader.push(c.subarray(4)).map(decodeFrame)).toEqual([
      { type: MESSAGE_TYPE.PING, ts: 3 },
    ]);
  });

  test("bufferedBytes excludes the bytes still owed to a skipped unknown body", () => {
    const reader = new WireFrameReader();
    const ext = encodeWireFrame({ type: 0x85 }, new Uint8Array(100));
    reader.push(ext.subarray(0, 60)); // header + 50 body bytes
    expect(reader.bufferedBytes).toBe(0);
    expect(reader.pendingSkipBytes).toBe(50);
    expect(reader.unknownExtensions).toBe(0);
    reader.push(ext.subarray(60));
    expect(reader.pendingSkipBytes).toBe(0);
    expect(reader.unknownExtensions).toBe(1);
    expect(reader.unknownExtensionBytes).toBe(100);
  });

  test("reset clears the buffer, the counters and the pending skip", () => {
    const reader = new WireFrameReader();
    const ext = encodeWireFrame({ type: 0x86 }, new Uint8Array(10));
    reader.push(ext);
    expect(reader.unknownExtensions).toBe(1);

    const partialSkip = encodeWireFrame({ type: 0x87 }, new Uint8Array(100));
    reader.push(partialSkip.subarray(0, 60));
    expect(reader.pendingSkipBytes).toBe(50);

    reader.reset();
    expect(reader.bufferedBytes).toBe(0);
    expect(reader.pendingSkipBytes).toBe(0);
    expect(reader.capacityBytes).toBe(0);
    expect(reader.unknownExtensions).toBe(0);
    expect(reader.unknownExtensionBytes).toBe(0);

    // A partial real frame is dropped as well, and the stream restarts clean.
    const ping = encodeWireMessage({ type: MESSAGE_TYPE.PING, ts: 1 });
    reader.push(ping.subarray(0, 5));
    expect(reader.bufferedBytes).toBe(5);
    reader.reset();
    expect(reader.bufferedBytes).toBe(0);
    expect(reader.push(ping).map(decodeFrame)).toEqual([{ type: MESSAGE_TYPE.PING, ts: 1 }]);
  });

  test("the buffer is released after a large frame is consumed", () => {
    // Well under the OP maxBody (128 KiB), big enough to force a grow.
    const big: WireMessage = {
      type: MESSAGE_TYPE.OP,
      opId: 1,
      method: "m",
      params: { a: "x".repeat(100 * 1024) },
      deadlineMs: 1000,
    };
    const frame = encodeWireMessage(big);
    expect(frame.length).toBeGreaterThan(100 * 1024);

    const reader = new WireFrameReader();
    // Hold everything but the last byte: the reader had to grow for the body.
    reader.push(frame.subarray(0, frame.length - 1));
    expect(reader.bufferedBytes).toBe(frame.length - 1);
    expect(reader.capacityBytes).toBeGreaterThanOrEqual(100 * 1024);

    const frames = reader.push(frame.subarray(frame.length - 1));
    expect(frames.length).toBe(1);
    // Peak size is not pinned: the drained buffer goes away.
    expect(reader.bufferedBytes).toBe(0);
    expect(reader.capacityBytes).toBe(0);
    expect(reader.capacityBytes).toBeLessThan(100 * 1024);
  });

  test("registry entries name the type bytes the reader validates against", () => {
    expect(entryOf(MESSAGE_TYPE.PING).type).toBe(0x30);
    expect(entryOf(MESSAGE_TYPE.HELLO).type).toBe(0x01);
  });
});
