import { describe, expect, test } from "bun:test";
import { WireError } from "./errors";
import { decodeHeader, encodeHeader, HEADER_BYTES, WIRE_MAX_BODY, wireMagicBytes } from "./header";

describe("header", () => {
  test("encodes exactly 16 bytes with the contract layout", () => {
    const bytes = encodeHeader({ type: 0x10, seq: 0x01020304, bodyLen: 0x00000a0b });
    expect(bytes.length).toBe(16);
    expect(HEADER_BYTES).toBe(16);

    // magic at 0..3, present in every frame
    expect(Array.from(bytes.subarray(0, 4))).toEqual([0x4d, 0x5a, 0x32, 0x00]);
    expect(Array.from(wireMagicBytes())).toEqual([0x4d, 0x5a, 0x32, 0x00]);
    // version 0x02 at 4
    expect(bytes[4]).toBe(0x02);
    // type at 5
    expect(bytes[5]).toBe(0x10);
    // flags u16 BE at 6..7
    expect(bytes[6]).toBe(0);
    expect(bytes[7]).toBe(0);
    // seq u32 BE at 8..11
    expect(Array.from(bytes.subarray(8, 12))).toEqual([0x01, 0x02, 0x03, 0x04]);
    // bodyLen u32 BE at 12..15
    expect(Array.from(bytes.subarray(12, 16))).toEqual([0x00, 0x00, 0x0a, 0x0b]);
  });

  test("golden bytes for a full field set", () => {
    const bytes = encodeHeader({ type: 0x7f, seq: 0xffffffff, bodyLen: WIRE_MAX_BODY });
    expect(
      Array.from(bytes)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join(""),
    ).toBe("4d5a32000 27f0000ffffffff0008000 0".replace(/ /g, ""));
  });

  test("round-trips every field through decodeHeader", () => {
    const header = decodeHeader(encodeHeader({ type: 0x30, seq: 42, bodyLen: 1024 }));
    expect(header).toEqual({ version: 2, type: 0x30, flags: 0, seq: 42, bodyLen: 1024 });
  });

  test("seq 0 and 0xffffffff are both valid", () => {
    expect(decodeHeader(encodeHeader({ type: 0x01, seq: 0, bodyLen: 0 })).seq).toBe(0);
    expect(decodeHeader(encodeHeader({ type: 0x01, seq: 0xffffffff, bodyLen: 0 })).seq).toBe(
      0xffffffff,
    );
  });

  test("rejects seq outside u32", () => {
    for (const seq of [-1, 0x100000000, 1.5, Number.NaN]) {
      expect(() => encodeHeader({ type: 0x01, seq, bodyLen: 0 })).toThrow(WireError);
      try {
        encodeHeader({ type: 0x01, seq, bodyLen: 0 });
        expect.unreachable();
      } catch (error) {
        expect((error as WireError).code).toBe("bad_seq");
      }
    }
  });

  test("rejects version != 2 on encode and decode", () => {
    expect(() => encodeHeader({ version: 1, type: 0x01, seq: 0, bodyLen: 0 })).toThrow(WireError);
    try {
      encodeHeader({ version: 3, type: 0x01, seq: 0, bodyLen: 0 });
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_version");
    }

    const bytes = encodeHeader({ type: 0x01, seq: 0, bodyLen: 0 });
    bytes[4] = 0x01;
    try {
      decodeHeader(bytes);
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_version");
    }
  });

  test("rejects flags != 0 as bad_frame", () => {
    expect(() => encodeHeader({ type: 0x01, seq: 0, flags: 1, bodyLen: 0 })).toThrow(WireError);
    const bytes = encodeHeader({ type: 0x01, seq: 0, bodyLen: 0 });
    bytes[6] = 0x00;
    bytes[7] = 0x01;
    try {
      decodeHeader(bytes);
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_frame");
    }
  });

  test("the magic is handed out as a copy, never as a shared mutable view", () => {
    const first = wireMagicBytes();
    first[0] = 0x00;
    expect(Array.from(wireMagicBytes())).toEqual([0x4d, 0x5a, 0x32, 0x00]);
    expect(wireMagicBytes()).not.toBe(wireMagicBytes());
    // The encoder still writes the real magic after a caller mutated its copy.
    expect(encodeHeader({ type: 0x01, seq: 0, bodyLen: 0 })[0]).toBe(0x4d);
  });

  test("rejects bad magic in every frame, not only the first", () => {
    const bytes = encodeHeader({ type: 0x01, seq: 0, bodyLen: 0 });
    bytes[0] = 0x00;
    try {
      decodeHeader(bytes);
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_frame");
    }
  });

  test("bodyLen boundaries: 0 and 0xffffffff accepted structurally, negatives rejected", () => {
    expect(decodeHeader(encodeHeader({ type: 0x01, seq: 0, bodyLen: 0 })).bodyLen).toBe(0);
    expect(decodeHeader(encodeHeader({ type: 0x01, seq: 0, bodyLen: 0xffffffff })).bodyLen).toBe(
      0xffffffff,
    );
    expect(() => encodeHeader({ type: 0x01, seq: 0, bodyLen: -1 })).toThrow(WireError);
  });

  test("truncated header is bad_frame", () => {
    try {
      decodeHeader(new Uint8Array(15));
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_frame");
    }
  });
});
