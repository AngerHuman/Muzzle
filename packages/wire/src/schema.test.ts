import { describe, expect, test } from "bun:test";
import {
  byeSpec,
  decodeMessage,
  drainAckSpec,
  eventSpec,
  isWireCloseCode,
  type MessageSpec,
  opSpec,
  pingSpec,
  pongSpec,
  resultSpec,
  WIRE_CLOSE_CODES,
  WIRE_CLOSE_REASON_MAX_BYTES,
  type WireCloseCode,
  WireError,
} from "./index";

const encoder = new TextEncoder();

/** Decodes a handcrafted body for `spec`, bypassing the encoder. */
function decodeBody<T>(spec: MessageSpec<T>, body: string): T {
  return decodeMessage(spec, { type: spec.type, flags: 0, seq: 0, body: encoder.encode(body) });
}

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    if (error instanceof WireError) return error.code;
    throw error;
  }
  throw new Error("expected a WireError");
}

describe("wire close codes", () => {
  test("the table is frozen and excludes 1006", () => {
    expect(WIRE_CLOSE_CODES).toEqual([
      1000, 1001, 1002, 1009, 1011, 4401, 4402, 4403, 4408, 4409, 4410,
    ]);
    expect(WIRE_CLOSE_CODES).not.toContain(1006);
    expect(() => (WIRE_CLOSE_CODES as unknown as number[]).push(1006)).toThrow();
  });

  test("isWireCloseCode accepts exactly the table", () => {
    for (const code of WIRE_CLOSE_CODES) expect(isWireCloseCode(code)).toBe(true);
    for (const code of [1006, 1003, 1004, 1005, 1007, 1008, 1010, 4000, 5000, -1]) {
      expect(isWireCloseCode(code)).toBe(false);
    }
    expect(isWireCloseCode("1000")).toBe(false);
    expect(isWireCloseCode(undefined)).toBe(false);
  });

  test("every table code decodes in a bye", () => {
    for (const code of WIRE_CLOSE_CODES) {
      expect(decodeBody(byeSpec, `{"code":${code},"reason":"ok"}`)).toEqual({
        type: "bye",
        code,
        reason: "ok",
      });
    }
  });

  test("a code outside the table is bad_schema", () => {
    for (const code of [1006, 1005, 4000, 0, 5000]) {
      expect(codeOf(() => decodeBody(byeSpec, `{"code":${code},"reason":"x"}`))).toBe("bad_schema");
    }
    expect(codeOf(() => decodeBody(byeSpec, '{"code":"1001","reason":"x"}'))).toBe("bad_schema");
    expect(codeOf(() => decodeBody(byeSpec, '{"reason":"x"}'))).toBe("bad_schema");
  });

  test("bye reason is capped at 1024 UTF-8 bytes", () => {
    expect(WIRE_CLOSE_REASON_MAX_BYTES).toBe(1024);
    const atLimit = "a".repeat(1024);
    expect(decodeBody(byeSpec, `{"code":1000,"reason":"${atLimit}"}`).reason.length).toBe(1024);
    expect(codeOf(() => decodeBody(byeSpec, `{"code":1000,"reason":"${"a".repeat(1025)}"}`))).toBe(
      "bad_schema",
    );
    // Bytes, not code units: 512 two-byte characters fill the cap, 513 do not fit.
    const wide = "\u044f".repeat(512);
    expect(decodeBody(byeSpec, `{"code":1000,"reason":"${wide}"}`).reason.length).toBe(512);
    expect(codeOf(() => decodeBody(byeSpec, `{"code":1000,"reason":"${wide}\u044f"}`))).toBe(
      "bad_schema",
    );
    expect(codeOf(() => decodeBody(byeSpec, '{"code":1000}'))).toBe("bad_schema");
  });

  test("bye retryAfterMs must be non-negative", () => {
    expect(codeOf(() => decodeBody(byeSpec, '{"code":1001,"reason":"x","retryAfterMs":-1}'))).toBe(
      "bad_schema",
    );
    expect(decodeBody(byeSpec, '{"code":1001,"reason":"x","retryAfterMs":0}')).toEqual({
      type: "bye",
      code: 1001,
      reason: "x",
      retryAfterMs: 0,
    });
  });

  test("WireCloseCode has no member outside the table", () => {
    const codes: WireCloseCode[] = [...WIRE_CLOSE_CODES];
    expect(new Set(codes).size).toBe(WIRE_CLOSE_CODES.length);
  });
});

describe("numeric field ranges", () => {
  test("ping.ts and pong.ts reject negative values", () => {
    const specs: MessageSpec<unknown>[] = [pingSpec, pongSpec];
    for (const spec of specs) {
      expect(codeOf(() => decodeBody(spec, '{"ts":-1}'))).toBe("bad_schema");
      expect(codeOf(() => decodeBody(spec, '{"ts":"1"}'))).toBe("bad_schema");
    }
    expect(decodeBody(pingSpec, '{"ts":0}')).toEqual({ type: "ping", ts: 0 });
  });

  test("-0 arrives as 0: the reader never hands out a negative zero", () => {
    const ping = decodeBody(pingSpec, '{"ts":-0,"lastSeq":-0}');
    expect(Object.is(ping.ts, 0)).toBe(true);
    expect(Object.is(ping.lastSeq, 0)).toBe(true);
    const result = decodeBody(resultSpec, '{"opId":1,"result":-0,"durationMs":-0}');
    expect(Object.is(result.durationMs, 0)).toBe(true);
  });

  test("ping.lastSeq is a u32", () => {
    expect(decodeBody(pingSpec, '{"ts":1,"lastSeq":4294967295}')).toEqual({
      type: "ping",
      ts: 1,
      lastSeq: 0xffffffff,
    });
    for (const lastSeq of [4294967296, -1, 1.5]) {
      expect(codeOf(() => decodeBody(pingSpec, `{"ts":1,"lastSeq":${lastSeq}}`))).toBe(
        "bad_schema",
      );
    }
  });

  test("result.durationMs rejects negatives", () => {
    expect(codeOf(() => decodeBody(resultSpec, '{"opId":1,"result":1,"durationMs":-1}'))).toBe(
      "bad_schema",
    );
    expect(decodeBody(resultSpec, '{"opId":1,"result":1,"durationMs":0}').durationMs).toBe(0);
  });

  test("u32 fields have an upper bound", () => {
    expect(
      codeOf(() =>
        decodeBody(opSpec, '{"opId":1,"method":"m","params":{},"deadlineMs":4294967296}'),
      ),
    ).toBe("bad_schema");
    expect(
      decodeBody(opSpec, '{"opId":1,"method":"m","params":{},"deadlineMs":4294967295}'),
    ).toEqual({
      type: "op",
      opId: 1,
      method: "m",
      params: {},
      deadlineMs: 0xffffffff,
    });
    expect(codeOf(() => decodeBody(drainAckSpec, '{"inFlight":4294967296}'))).toBe("bad_schema");
    expect(
      codeOf(() => decodeBody(eventSpec, '{"eventId":2147483648,"kind":"k","payload":1}')),
    ).toBe("bad_schema");
  });
});
