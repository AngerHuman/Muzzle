import { describe, expect, test } from "bun:test";
import {
  byeSpec,
  encodeHeader,
  encodeMessage,
  encodeWireFrame,
  helloSpec,
  pingSpec,
  WIRE_MAX_BODY,
  WireError,
  WireFrameReader,
} from "./index";

const hello = {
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

function pushAll(reader: WireFrameReader, bytes: Uint8Array, chunkSize: number): unknown[] {
  const frames: unknown[] = [];
  for (let i = 0; i < bytes.length; i += chunkSize) {
    frames.push(...reader.push(bytes.subarray(i, Math.min(i + chunkSize, bytes.length))));
  }
  return frames;
}

describe("WireFrameReader", () => {
  test("chunked input of any size yields the same stream as one piece", () => {
    const a = encodeMessage(helloSpec, hello, { seq: 0 });
    const b = encodeMessage(pingSpec, { ts: 1 }, { seq: 1 });
    const c = encodeMessage(byeSpec, { code: 1001, reason: "bye" }, { seq: 2 });
    const stream = new Uint8Array([...a, ...b, ...c]);

    const whole = pushAll(new WireFrameReader(), stream, stream.length);
    for (const chunkSize of [1, 2, 3, 5, 7, 15, 16, 17, 31, 64]) {
      const chunked = pushAll(new WireFrameReader(), stream, chunkSize);
      expect(chunked).toEqual(whole);
    }
    expect(whole.length).toBe(3);
  });

  test("garbage fails with bad_frame without hanging or growing memory", () => {
    const reader = new WireFrameReader();
    const garbage = new Uint8Array(4096).map((_, i) => (i * 31) % 256);
    expect(() => reader.push(garbage)).toThrow(WireError);
    try {
      new WireFrameReader().push(garbage);
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_frame");
    }
    expect(new WireFrameReader().bufferedBytes).toBe(0);
  });

  test("unknown critical type (0x00..0x7F) throws unknown_type", () => {
    for (const type of [0x00, 0x05, 0x22, 0x32, 0x33, 0x54, 0x7e]) {
      const frame = encodeWireFrame({ type, seq: 0 }, new TextEncoder().encode("{}"));
      try {
        new WireFrameReader().push(frame);
        expect.unreachable(`type 0x${type.toString(16)} should be unknown_type`);
      } catch (error) {
        expect((error as WireError).code).toBe("unknown_type");
      }
    }
  });

  test("unknown optional type (0x80..0xFF) is skipped by length and counted", () => {
    const reader = new WireFrameReader();
    const payload = new TextEncoder().encode("opaque-ext-payload");
    const ext = encodeWireFrame({ type: 0x80, seq: 0 }, payload);
    const ping = encodeMessage(pingSpec, { ts: 7 }, { seq: 1 });

    // Split the extension body across pushes: still skipped, never surfaced.
    expect(reader.push(ext.subarray(0, 20))).toEqual([]);
    expect(reader.push(ext.subarray(20))).toEqual([]);
    expect(reader.unknownExtensions).toBe(1);
    expect(reader.push(ping)).toEqual([expect.objectContaining({ type: 0x30, seq: 1 })]);
  });

  test("bodyLen above the global cap is too_large before any body byte is read", () => {
    const reader = new WireFrameReader();
    // Header only: bodyLen = WIRE_MAX_BODY + 1, body never pushed.
    const header = encodeHeader({ type: 0x10, seq: 0, bodyLen: WIRE_MAX_BODY + 1 });
    try {
      reader.push(header);
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("too_large");
    }
    // Nothing was buffered for a body.
    expect(reader.bufferedBytes).toBeLessThanOrEqual(header.length);
  });

  test("bodyLen above the per-type maxBody is too_large before the body is buffered", () => {
    const reader = new WireFrameReader();
    // PING maxBody is 1 KiB; claim 2 KiB and push only the header.
    const header = encodeHeader({ type: 0x30, seq: 0, bodyLen: 2048 });
    try {
      reader.push(header);
      expect.unreachable();
    } catch (error) {
      const err = error as WireError;
      expect(err.code).toBe("too_large");
      expect(err.details?.maxBody).toBe(1024);
    }
    // Only the 16 header bytes are held; no body byte was ever buffered.
    expect(reader.bufferedBytes).toBe(16);
  });

  test("empty body is legal only for ping/pong; bye and domain messages require a body", () => {
    for (const [spec, name] of [
      [pingSpec, "ping"],
      [{ type: 0x31, name: "pong" }, "pong"],
    ] as const) {
      const frame = encodeWireFrame({ type: spec.type, seq: 0 }, new Uint8Array(0));
      expect(new WireFrameReader().push(frame).length).toBe(1);
      void name;
    }

    for (const type of [0x7f, 0x01, 0x10, 0x40]) {
      const frame = encodeWireFrame({ type, seq: 0 }, new Uint8Array(0));
      try {
        new WireFrameReader().push(frame);
        expect.unreachable(`type 0x${type.toString(16)} must require a body`);
      } catch (error) {
        expect((error as WireError).code).toBe("bad_frame");
      }
    }
  });

  test("partial frames are held without emitting until complete", () => {
    const reader = new WireFrameReader();
    const frame = encodeMessage(pingSpec, { ts: 99 }, { seq: 3 });
    for (let i = 0; i < frame.length - 1; i++) {
      expect(reader.push(frame.subarray(i, i + 1))).toEqual([]);
    }
    const frames = reader.push(frame.subarray(frame.length - 1));
    expect(frames.length).toBe(1);
    expect(frames[0]).toEqual(expect.objectContaining({ type: 0x30, seq: 3 }));
  });
});
