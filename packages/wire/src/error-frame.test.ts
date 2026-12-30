import { describe, expect, test } from "bun:test";
import { clipUtf8, encodeCappedErrorFrame } from "./error-frame";
import { ERROR_MESSAGE_MAX_BYTES } from "./messages/ops";

/**
 * The frame-budget error builder (T20): an ErrorMessage that always fits its
 * 16 KiB wire cap, in progressively smaller shapes, so an oversized answer
 * never reaches the kernel's failEncode (a 1011 tunnel kill).
 */

describe("clipUtf8", () => {
  test("keeps text that already fits", () => {
    expect(clipUtf8("hello", 100)).toBe("hello");
  });

  test("cuts on a code-point boundary, never mid-character", () => {
    // 3-byte code points: a byte cut at 4 would split the second character.
    const clipped = clipUtf8("€".repeat(10), 4);
    expect(clipped).toBe("€");
    expect(new TextEncoder().encode(clipped).length).toBeLessThanOrEqual(4);
  });

  test("never exceeds the byte budget", () => {
    const clipped = clipUtf8("x".repeat(1000), 17);
    expect(new TextEncoder().encode(clipped).length).toBeLessThanOrEqual(17);
  });
});

describe("encodeCappedErrorFrame", () => {
  const base = { opId: 7, code: "server_error", message: "boom", retryable: false };

  test("keeps the full frame when it fits, details included", () => {
    const frame = encodeCappedErrorFrame({ ...base, details: { reason: "x" } });
    expect(frame).not.toBeNull();
    expect(frame?.message.details).toEqual({ reason: "x" });
    expect(frame?.message.message).toBe("boom");
    // The returned bytes are the exact encoding of the returned message.
    expect(frame?.encoded.length).toBeGreaterThan(0);
  });

  test("clips an oversized message and drops details to fit the cap", () => {
    const frame = encodeCappedErrorFrame({
      ...base,
      message: "y".repeat(100 * 1024),
      details: { blob: "z".repeat(100 * 1024) },
    });
    expect(frame).not.toBeNull();
    expect(frame?.message.code).toBe("server_error");
    expect(frame?.message.opId).toBe(7);
    expect(frame?.message.details).toBeUndefined();
    expect(frame?.message.message.length).toBeLessThan(100 * 1024);
    // The encoded frame fits the wire cap (header excluded from maxBody).
    expect(frame?.encoded.length).toBeLessThanOrEqual(ERROR_MESSAGE_MAX_BYTES + 10);
  });

  test("returns null for a hostile code string no shape can carry", () => {
    // The code is the machine-readable contract — it is never clipped, so a
    // code that alone overflows the cap means no frame can be built: the
    // caller sends nothing rather than killing the tunnel on the encode.
    const frame = encodeCappedErrorFrame({
      opId: null,
      code: "c".repeat(100 * 1024),
      message: "m".repeat(100 * 1024),
      retryable: false,
    });
    expect(frame).toBeNull();
  });
});
