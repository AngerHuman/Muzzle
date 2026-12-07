import { describe, expect, test } from "bun:test";
import { encodeFrame, FRAME_HEADER_BYTES, FRAME_OK, FrameParser, FrameTooLarge } from "./frame";
import * as protocol from "./index";

describe("@muzzle/protocol barrel", () => {
  test("re-exports the frame and x509 helpers", () => {
    expect(typeof protocol.encodeFrame).toBe("function");
    expect(typeof protocol.FrameParser).toBe("function");
    expect(typeof protocol.createSelfSignedEd25519Cert).toBe("function");
    expect(protocol.FRAME_WELCOME).toBe(0x01);
  });

  test("re-exports the bounded socket writer", () => {
    expect(typeof protocol.BoundedSocketWriter).toBe("function");
    expect(protocol.MAX_OUTBOUND_BYTES).toBeGreaterThan(0);
  });
});

describe("FrameParser.setMaxFrameBytes", () => {
  const frameOf = (padding: number) =>
    encodeFrame(FRAME_OK, { type: "ok", pad: "x".repeat(padding) });

  test("raising the cap accepts a frame the old cap rejected", () => {
    const parser = new FrameParser(FRAME_HEADER_BYTES + 50);
    const wire = frameOf(200);
    // The header alone declares a size past the old cap, so the parser throws
    // before the body arrives.
    expect(() => parser.push(wire.subarray(0, FRAME_HEADER_BYTES))).toThrow(FrameTooLarge);
    parser.setMaxFrameBytes(wire.length);
    expect(parser.push(wire.subarray(FRAME_HEADER_BYTES))).toHaveLength(1);
  });

  test("lowering the cap is a no-op (raise-only)", () => {
    const wire = frameOf(200);
    const parser = new FrameParser(wire.length);

    parser.setMaxFrameBytes(FRAME_HEADER_BYTES);
    expect(parser.push(wire)).toHaveLength(1);
  });

  test("rejects non-integer, non-finite and impossibly small values", () => {
    const parser = new FrameParser(FRAME_HEADER_BYTES + 10);
    for (const value of [
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      -1,
      0,
      1.5,
      FRAME_HEADER_BYTES - 1,
      Number.MAX_SAFE_INTEGER + 1,
    ]) {
      expect(() => parser.setMaxFrameBytes(value)).toThrow(RangeError);
    }
  });

  test("a rejected value leaves the cap untouched", () => {
    const wire = frameOf(200);
    const parser = new FrameParser(FRAME_HEADER_BYTES + 50);

    expect(() => parser.setMaxFrameBytes(Number.NaN)).toThrow(RangeError);
    expect(() => parser.push(wire)).toThrow(FrameTooLarge);
  });
});
