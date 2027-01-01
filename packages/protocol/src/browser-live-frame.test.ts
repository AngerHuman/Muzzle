import { describe, expect, test } from "bun:test";
import * as viaBrowserDto from "./browser-dto";
import {
  decodeLiveFrame,
  decodeLiveFrameHeader,
  encodeLiveFrame,
  LIVE_FRAME_HEADER_BYTES,
  MAX_OPERATOR_WHEEL_DELTA,
  OPERATOR_TEXT_MAX_LENGTH,
} from "./browser-live-frame";

/**
 * SSOT identity: ./browser-dto re-exports this module's surface so existing
 * consumers stay unchanged — the re-exports must be the SAME bindings, not
 * copies that can drift.
 */
describe("browser-live-frame SSOT (re-export identity)", () => {
  test("browser-dto re-exports the exact same bindings", () => {
    expect(viaBrowserDto.encodeLiveFrame).toBe(encodeLiveFrame);
    expect(viaBrowserDto.decodeLiveFrameHeader).toBe(decodeLiveFrameHeader);
    expect(viaBrowserDto.decodeLiveFrame).toBe(decodeLiveFrame);
    expect(viaBrowserDto.LIVE_FRAME_HEADER_BYTES).toBe(LIVE_FRAME_HEADER_BYTES);
    expect(viaBrowserDto.MAX_OPERATOR_WHEEL_DELTA).toBe(MAX_OPERATOR_WHEEL_DELTA);
    expect(viaBrowserDto.OPERATOR_TEXT_MAX_LENGTH).toBe(OPERATOR_TEXT_MAX_LENGTH);
  });
});

describe("binary live-frame codec (direct module use)", () => {
  const JPEG = new Uint8Array([0xff, 0xd8, 0xff, 0xd9]);

  test("encode → decode round-trips header and JPEG payload", () => {
    const frame = encodeLiveFrame({ seq: 7, width: 1280, height: 720 }, JPEG);
    expect(frame.length).toBe(LIVE_FRAME_HEADER_BYTES + JPEG.length);
    const decoded = decodeLiveFrame(frame);
    expect(decoded.header).toEqual({ seq: 7, width: 1280, height: 720 });
    expect([...decoded.jpeg]).toEqual([...JPEG]);
  });

  test("the header is big-endian with reserved = 0", () => {
    const frame = encodeLiveFrame({ seq: 0x01020304, width: 0x0506, height: 0x0708 }, JPEG);
    expect([...frame.slice(0, LIVE_FRAME_HEADER_BYTES)]).toEqual([
      0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0, 0, 0, 0,
    ]);
  });

  test("decode rejects truncated buffers, non-zero reserved and zero dimensions", () => {
    expect(() => decodeLiveFrameHeader(new Uint8Array(4))).toThrow(/at least 12/);
    const badReserved = encodeLiveFrame({ seq: 1, width: 10, height: 10 }, JPEG);
    new DataView(badReserved.buffer).setUint32(8, 1);
    expect(() => decodeLiveFrameHeader(badReserved)).toThrow(/reserved/);
    const zeroWidth = encodeLiveFrame({ seq: 1, width: 10, height: 10 }, JPEG);
    new DataView(zeroWidth.buffer).setUint16(4, 0);
    expect(() => decodeLiveFrameHeader(zeroWidth)).toThrow(/width/);
  });

  test("encode rejects out-of-range headers", () => {
    expect(() => encodeLiveFrame({ seq: -1, width: 10, height: 10 }, JPEG)).toThrow(RangeError);
    expect(() => encodeLiveFrame({ seq: 1, width: 0, height: 10 }, JPEG)).toThrow(RangeError);
    expect(() => encodeLiveFrame({ seq: 1, width: 10, height: 0x10000 }, JPEG)).toThrow(RangeError);
  });

  test("the class-free bounds keep their wire values", () => {
    expect(LIVE_FRAME_HEADER_BYTES).toBe(12);
    expect(MAX_OPERATOR_WHEEL_DELTA).toBe(10_000);
    expect(OPERATOR_TEXT_MAX_LENGTH).toBe(512);
  });
});
