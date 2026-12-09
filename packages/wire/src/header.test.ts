import { describe, expect, test } from "bun:test";
import { WireError } from "./errors";
import { decodeHeader, encodeHeader, HEADER_BYTES, WIRE_MAX_BODY, wireMagicBytes } from "./header";

describe("header", () => {
  test("encodes exactly 10 bytes with the contract layout", () => {
    const bytes = encodeHeader({ type: 0x10, bodyLen: 0x00000a0b });
    expect(bytes.length).toBe(10);
    expect(HEADER_BYTES).toBe(10);

    // magic at 0..3, present in every frame
    expect(Array.from(bytes.subarray(0, 4))).toEqual([0x4d, 0x5a, 0x32, 0x00]);
    expect(Array.from(wireMagicBytes())).toEqual([0x4d, 0x5a, 0x32, 0x00]);
    // version 0x02 at 4
    expect(bytes[4]).toBe(0x02);
    // type at 5
    expect(bytes[5]).toBe(0x10);
    // bodyLen u32 BE at 6..9 — no flags, no seq
    expect(Array.from(bytes.subarray(6, 10))).toEqual([0x00, 0x00, 0x0a, 0x0b]);
  });

  test("golden bytes for a full field set", () => {
    const bytes = encodeHeader({ type: 0x7f, bodyLen: WIRE_MAX_BODY });
    expect(
      Array.from(bytes)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join(""),
    ).toBe("4d5a3200027f00080000");
  });

  test("round-trips every field through decodeHeader", () => {
    const header = decodeHeader(encodeHeader({ type: 0x30, bodyLen: 1024 }));
    expect(header).toEqual({ version: 2, type: 0x30, bodyLen: 1024 });
  });

  test("rejects version != 2 on encode and decode", () => {
    expect(() => encodeHeader({ version: 1, type: 0x01, bodyLen: 0 })).toThrow(WireError);
    try {
      encodeHeader({ version: 3, type: 0x01, bodyLen: 0 });
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_version");
    }

    const bytes = encodeHeader({ type: 0x01, bodyLen: 0 });
    bytes[4] = 0x01;
    try {
      decodeHeader(bytes);
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_version");
    }
  });

  test("the magic is handed out as a copy, never as a shared mutable view", () => {
    const first = wireMagicBytes();
    first[0] = 0x00;
    expect(Array.from(wireMagicBytes())).toEqual([0x4d, 0x5a, 0x32, 0x00]);
    expect(wireMagicBytes()).not.toBe(wireMagicBytes());
    // The encoder still writes the real magic after a caller mutated its copy.
    expect(encodeHeader({ type: 0x01, bodyLen: 0 })[0]).toBe(0x4d);
  });

  test("rejects bad magic in every frame, not only the first", () => {
    const bytes = encodeHeader({ type: 0x01, bodyLen: 0 });
    bytes[0] = 0x00;
    try {
      decodeHeader(bytes);
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_frame");
    }
  });

  test("bodyLen boundaries: 0 and 0xffffffff accepted structurally, negatives rejected", () => {
    expect(decodeHeader(encodeHeader({ type: 0x01, bodyLen: 0 })).bodyLen).toBe(0);
    expect(decodeHeader(encodeHeader({ type: 0x01, bodyLen: 0xffffffff })).bodyLen).toBe(
      0xffffffff,
    );
    expect(() => encodeHeader({ type: 0x01, bodyLen: -1 })).toThrow(WireError);
  });

  test("type must be a u8", () => {
    for (const type of [-1, 256, 1.5, Number.NaN]) {
      expect(() => encodeHeader({ type, bodyLen: 0 })).toThrow(WireError);
    }
  });

  test("truncated header is bad_frame", () => {
    for (const size of [0, 9]) {
      try {
        decodeHeader(new Uint8Array(size));
        expect.unreachable();
      } catch (error) {
        expect((error as WireError).code).toBe("bad_frame");
      }
    }
  });
});
