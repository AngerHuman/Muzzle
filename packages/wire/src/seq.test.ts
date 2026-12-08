import { describe, expect, test } from "bun:test";
import { WireError } from "./errors";
import { advanceSeq, checkSeq, isValidSeq } from "./seq";

describe("seq", () => {
  test("advanceSeq(0) = 1", () => {
    expect(advanceSeq(0)).toBe(1);
  });

  test("wraps: advanceSeq(0xffffffff) = 0", () => {
    expect(advanceSeq(0xffffffff)).toBe(0);
  });

  test("plain increment", () => {
    expect(advanceSeq(41)).toBe(42);
  });

  test("rejects negative, fractional and > u32 input", () => {
    for (const seq of [-1, 1.5, 0x100000000, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => advanceSeq(seq)).toThrow(WireError);
      expect(isValidSeq(seq)).toBe(false);
    }
  });

  test("isValidSeq accepts 0 and 0xffffffff", () => {
    expect(isValidSeq(0)).toBe(true);
    expect(isValidSeq(0xffffffff)).toBe(true);
    expect(isValidSeq("0")).toBe(false);
    expect(isValidSeq(undefined)).toBe(false);
  });

  test("checkSeq validates without advancing", () => {
    expect(() => checkSeq(0)).not.toThrow();
    expect(() => checkSeq(0xffffffff)).not.toThrow();
    expect(() => checkSeq(-1)).toThrow(WireError);
  });
});
