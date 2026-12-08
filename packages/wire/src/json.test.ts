import { describe, expect, test } from "bun:test";
import {
  decodeJsonBody,
  encodeJsonBody,
  encodeWireMessage,
  WireError,
  type WireMessage,
} from "./index";

const enc = (text: string) => new TextEncoder().encode(text);
const dec = (bytes: Uint8Array) => new TextDecoder().decode(bytes);

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    if (error instanceof WireError) return error.code;
    throw error;
  }
  throw new Error("expected a WireError");
}

describe("JSON string escapes", () => {
  test("a lone high surrogate escape is bad_frame", () => {
    expect(codeOf(() => decodeJsonBody(enc('"\\uD800"')))).toBe("bad_frame");
    expect(codeOf(() => decodeJsonBody(enc('"a\\uD83Db"')))).toBe("bad_frame");
    // High half followed by a plain escape, not by the low half.
    expect(codeOf(() => decodeJsonBody(enc('"\\uD83D\\u0041"')))).toBe("bad_frame");
  });

  test("a lone low surrogate escape is bad_frame", () => {
    expect(codeOf(() => decodeJsonBody(enc('"\\uDE00"')))).toBe("bad_frame");
    expect(codeOf(() => decodeJsonBody(enc('"\\uDC00\\uD83D"')))).toBe("bad_frame");
  });

  test("an escaped surrogate pair is valid and decodes to one code point", () => {
    expect(decodeJsonBody(enc('"\\uD83D\\uDE00"'))).toBe("😀");
    expect(decodeJsonBody(enc('"a\\uD83D\\uDE00b"'))).toBe("a😀b");
  });

  test("a pair counts as 12 raw bytes against the string cap", () => {
    // 5461 pairs + 4 single escapes = 5461*12 + 4*6 = 65556 bytes > 65536.
    const overCap = `"${"\\uD83D\\uDE00".repeat(5461)}${"\\u0041".repeat(4)}"`;
    expect(codeOf(() => decodeJsonBody(enc(overCap)))).toBe("bad_schema");
  });
});

describe("encode guards", () => {
  test("non-finite numbers throw bad_schema instead of turning into null", () => {
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(codeOf(() => encodeJsonBody({ value: bad }))).toBe("bad_schema");
      expect(codeOf(() => encodeJsonBody({ deep: [{ deeper: bad }] }))).toBe("bad_schema");
      expect(codeOf(() => encodeJsonBody([1, bad]))).toBe("bad_schema");
      const ping: WireMessage = { type: "ping", ts: bad };
      expect(codeOf(() => encodeWireMessage(ping, { seq: 0 }))).toBe("bad_schema");
    }
  });

  test("-0 is normalized to 0 on the wire and never comes back", () => {
    const message: WireMessage = { type: "result", opId: 1, result: -0, durationMs: -0 };
    const bytes = encodeWireMessage(message, { seq: 0 });
    const text = dec(bytes.subarray(16));
    expect(text).toBe('{"opId":1,"result":0,"durationMs":0}');
    const parsed = decodeJsonBody(bytes.subarray(16)) as { result: number; durationMs: number };
    expect(Object.is(parsed.result, 0)).toBe(true);
    expect(Object.is(parsed.durationMs, 0)).toBe(true);
  });

  test("undefined fields are dropped, not rejected", () => {
    const pong: WireMessage = { type: "pong", ts: 5, echo: undefined };
    const text = dec(encodeWireMessage(pong, { seq: 0 }).subarray(16));
    expect(text).toBe('{"ts":5}');
  });

  test("unknown extra fields survive the round-trip", () => {
    const body = enc('{"ts":5,"futureField":{"x":1}}');
    const value = decodeJsonBody(body) as { futureField: unknown };
    expect(value.futureField).toEqual({ x: 1 });
  });
});
