import { describe, expect, test } from "bun:test";
import {
  decodeJsonBody,
  encodeJsonBody,
  encodeWireMessage,
  HEADER_BYTES,
  JSON_MAX_DEPTH,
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

describe("UTF-8", () => {
  test("invalid UTF-8 is bad_frame, not a replacement character", () => {
    // 0xff never appears in UTF-8; overlong "/" and an encoded surrogate are
    // invalid too, so a fatal decoder rejects all three.
    const bodies = [
      new Uint8Array([0x22, 0xff, 0x22]),
      new Uint8Array([0x22, 0xc0, 0xaf, 0x22]),
      new Uint8Array([0x22, 0xed, 0xa0, 0x80, 0x22]),
      new Uint8Array([0x22, 0xe2, 0x82]), // truncated 3-byte sequence
    ];
    for (const body of bodies) expect(codeOf(() => decodeJsonBody(body))).toBe("bad_frame");
  });

  test("valid multi-byte UTF-8 round-trips", () => {
    const text = '{"s":"привет 😀"}';
    expect(decodeJsonBody(enc(text))).toEqual(JSON.parse(text));
  });
});

describe("JSON syntax", () => {
  test("malformed JSON is bad_frame", () => {
    for (const text of ["{", '{"a":}', "nul", "[,]", '{"a":1,}', ""]) {
      expect(codeOf(() => decodeJsonBody(enc(text)))).toBe("bad_frame");
    }
  });

  test("valid JSON of any shape parses", () => {
    for (const text of ["0", "null", "[]", "{}", '{"a":[1,{"b":null}]}']) {
      expect(decodeJsonBody(enc(text))).toEqual(JSON.parse(text));
    }
  });
});

describe("depth", () => {
  const nested = (levels: number): string => "[".repeat(levels) + "]".repeat(levels);

  test(`${JSON_MAX_DEPTH} levels pass, one more is bad_schema`, () => {
    expect(decodeJsonBody(enc(nested(JSON_MAX_DEPTH)))).toEqual(JSON.parse(nested(JSON_MAX_DEPTH)));
    expect(codeOf(() => decodeJsonBody(enc(nested(JSON_MAX_DEPTH + 1))))).toBe("bad_schema");
    expect(codeOf(() => decodeJsonBody(enc(nested(10_000))))).toBe("bad_schema");
  });

  test("mixed objects and arrays count the same way", () => {
    const open = '{"a":';
    const close = "}";
    const mixed = (levels: number): string => `${open.repeat(levels)}1${close.repeat(levels)}`;
    expect(decodeJsonBody(enc(mixed(JSON_MAX_DEPTH)))).toEqual(JSON.parse(mixed(JSON_MAX_DEPTH)));
    expect(codeOf(() => decodeJsonBody(enc(mixed(JSON_MAX_DEPTH + 1))))).toBe("bad_schema");
  });
});

describe("encode guards", () => {
  test("non-finite numbers throw bad_schema instead of turning into null", () => {
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(codeOf(() => encodeJsonBody({ value: bad }))).toBe("bad_schema");
      expect(codeOf(() => encodeJsonBody({ deep: [{ deeper: bad }] }))).toBe("bad_schema");
      expect(codeOf(() => encodeJsonBody([1, bad]))).toBe("bad_schema");
      const ping: WireMessage = { type: "ping", ts: bad };
      expect(codeOf(() => encodeWireMessage(ping))).toBe("bad_schema");
    }
  });

  test("-0 is normalized to 0 on the wire and never comes back", () => {
    const message: WireMessage = { type: "result", opId: 1, result: -0, durationMs: -0 };
    const bytes = encodeWireMessage(message);
    const text = dec(bytes.subarray(HEADER_BYTES));
    expect(text).toBe('{"opId":1,"result":0,"durationMs":0}');
    const parsed = decodeJsonBody(bytes.subarray(HEADER_BYTES)) as {
      result: number;
      durationMs: number;
    };
    expect(Object.is(parsed.result, 0)).toBe(true);
    expect(Object.is(parsed.durationMs, 0)).toBe(true);
  });

  test("undefined fields are dropped, not rejected", () => {
    const pong: WireMessage = { type: "pong", ts: 5, echo: undefined };
    const text = dec(encodeWireMessage(pong).subarray(HEADER_BYTES));
    expect(text).toBe('{"ts":5}');
  });

  test("unknown extra fields survive the round-trip", () => {
    const body = enc('{"ts":5,"futureField":{"x":1}}');
    const value = decodeJsonBody(body) as { futureField: unknown };
    expect(value.futureField).toEqual({ x: 1 });
  });
});
