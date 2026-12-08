import { describe, expect, test } from "bun:test";
import { WireError } from "./errors";
import { advanceSeq, checkSeq, expectSeq, isValidSeq, SeqTracker } from "./seq";

function seqError(fn: () => unknown): WireError {
  try {
    fn();
  } catch (error) {
    if (error instanceof WireError) return error;
    throw error;
  }
  throw new Error("expected a WireError");
}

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

describe("expectSeq", () => {
  test("the first frame may carry any u32, including 0 and 0xffffffff", () => {
    expect(expectSeq(undefined, 0)).toBe(1);
    expect(expectSeq(undefined, 0xffffffff)).toBe(0);
    expect(expectSeq(undefined, 1234)).toBe(1235);
  });

  test("the expected number is accepted and advances", () => {
    expect(expectSeq(0, 0)).toBe(1);
    expect(expectSeq(1, 1)).toBe(2);
    expect(expectSeq(0xfffffffe, 0xfffffffe)).toBe(0xffffffff);
    expect(expectSeq(0xffffffff, 0xffffffff)).toBe(0);
  });

  test("a duplicate is bad_seq and names both numbers", () => {
    const err = seqError(() => expectSeq(3, 2));
    expect(err.code).toBe("bad_seq");
    expect(err.details).toEqual({ expected: 3, incoming: 2 });
  });

  test("a gap is bad_seq", () => {
    const err = seqError(() => expectSeq(3, 5));
    expect(err.code).toBe("bad_seq");
    expect(err.details).toEqual({ expected: 3, incoming: 5 });
  });

  test("a regression is bad_seq", () => {
    expect(seqError(() => expectSeq(10, 9)).code).toBe("bad_seq");
  });

  test("an invalid incoming seq is bad_seq even before the first frame", () => {
    for (const incoming of [-1, 1.5, 0x100000000, Number.NaN]) {
      expect(seqError(() => expectSeq(undefined, incoming)).code).toBe("bad_seq");
    }
  });
});

describe("SeqTracker", () => {
  test("starts with no expectation", () => {
    expect(new SeqTracker().expected).toBeUndefined();
  });

  test("accepts 0, 1, 2 in order", () => {
    const tracker = new SeqTracker();
    for (const seq of [0, 1, 2]) tracker.accept(seq);
    expect(tracker.expected).toBe(3);
  });

  test("wraps from 0xffffffff to 0", () => {
    const tracker = new SeqTracker();
    tracker.accept(0xfffffffe);
    tracker.accept(0xffffffff);
    expect(tracker.expected).toBe(0);
    tracker.accept(0);
    expect(tracker.expected).toBe(1);
  });

  test("first frame 0xffffffff makes 0 the next expectation", () => {
    const tracker = new SeqTracker();
    tracker.accept(0xffffffff);
    expect(tracker.expected).toBe(0);
    tracker.accept(0);
    expect(tracker.expected).toBe(1);
  });

  test("a duplicate throws and leaves the expectation intact", () => {
    const tracker = new SeqTracker();
    tracker.accept(7);
    expect(seqError(() => tracker.accept(7)).code).toBe("bad_seq");
    expect(tracker.expected).toBe(8);
  });

  test("a gap throws", () => {
    const tracker = new SeqTracker();
    tracker.accept(7);
    const err = seqError(() => tracker.accept(9));
    expect(err.code).toBe("bad_seq");
    expect(err.details).toEqual({ expected: 8, incoming: 9 });
    expect(tracker.expected).toBe(8);
  });

  test("reset forgets the expectation so a renumbered stream starts over", () => {
    const tracker = new SeqTracker();
    tracker.accept(5);
    tracker.reset();
    expect(tracker.expected).toBeUndefined();
    tracker.accept(0);
    expect(tracker.expected).toBe(1);
  });
});
