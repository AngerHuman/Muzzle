import { describe, expect, test } from "bun:test";
import { codeOf, entryOf } from "../test/test-helpers";
import {
  type Bye,
  decodeFrame,
  encodeWireMessage,
  HEADER_BYTES,
  type Hello,
  isWireCloseCode,
  MESSAGE_TYPE,
  type MessageEntry,
  type OpResult,
  Welcome,
  WIRE_CLOSE_CODES,
  WIRE_CLOSE_REASON_MAX_BYTES,
  type WireCloseCode,
  WireError,
  type WireMessage,
} from "./index";

const byeEntry = entryOf(MESSAGE_TYPE.BYE);
const drainAckEntry = entryOf(MESSAGE_TYPE.DRAIN_ACK);
const errorEntry = entryOf(MESSAGE_TYPE.ERROR);
const eventEntry = entryOf(MESSAGE_TYPE.EVENT);
const helloEntry = entryOf(MESSAGE_TYPE.HELLO);
const opEntry = entryOf(MESSAGE_TYPE.OP);
const pingEntry = entryOf(MESSAGE_TYPE.PING);
const pongEntry = entryOf(MESSAGE_TYPE.PONG);
const resultEntry = entryOf(MESSAGE_TYPE.RESULT);
const welcomeEntry = entryOf(MESSAGE_TYPE.WELCOME);

const encoder = new TextEncoder();

/** Decodes a handcrafted body for `entry`, bypassing the encoder. */
function decodeBody(entry: MessageEntry, body: string): WireMessage {
  return decodeFrame({ type: entry.type, body: encoder.encode(body) });
}

/** Asserts a body is rejected as `bad_schema` and returns the issue it carries. */
function issueOf(
  entry: MessageEntry,
  body: string,
): { message: string; path: unknown; code: unknown } {
  try {
    decodeBody(entry, body);
  } catch (error) {
    if (!(error instanceof WireError)) throw error;
    expect(error.code).toBe("bad_schema");
    return { message: error.message, path: error.details?.path, code: error.details?.code };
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
      expect(decodeBody(byeEntry, `{"code":${code},"reason":"ok"}`)).toEqual({
        type: MESSAGE_TYPE.BYE,
        code,
        reason: "ok",
      });
    }
  });

  test("a code outside the table is bad_schema", () => {
    for (const code of [1006, 1005, 4000, 0, 5000, 1234]) {
      expect(codeOf(() => decodeBody(byeEntry, `{"code":${code},"reason":"x"}`))).toBe(
        "bad_schema",
      );
    }
    expect(codeOf(() => decodeBody(byeEntry, '{"code":"1001","reason":"x"}'))).toBe("bad_schema");
    expect(codeOf(() => decodeBody(byeEntry, '{"reason":"x"}'))).toBe("bad_schema");
  });

  test("bye reason is capped at 1024 UTF-8 bytes", () => {
    expect(WIRE_CLOSE_REASON_MAX_BYTES).toBe(1024);
    const atLimit = "a".repeat(1024);
    const fits = decodeBody(byeEntry, `{"code":1000,"reason":"${atLimit}"}`) as Bye;
    expect(fits.reason.length).toBe(1024);
    expect(issueOf(byeEntry, `{"code":1000,"reason":"${"a".repeat(1025)}"}`)).toMatchObject({
      path: "reason",
      code: "maxBytes",
    });
    // Bytes, not code units: 512 two-byte characters fill the cap, 513 do not fit.
    const wide = "\u044f".repeat(512);
    expect((decodeBody(byeEntry, `{"code":1000,"reason":"${wide}"}`) as Bye).reason.length).toBe(
      512,
    );
    expect(codeOf(() => decodeBody(byeEntry, `{"code":1000,"reason":"${wide}\u044f"}`))).toBe(
      "bad_schema",
    );
    expect(codeOf(() => decodeBody(byeEntry, '{"code":1000}'))).toBe("bad_schema");
  });

  test("bye retryAfterMs must be non-negative", () => {
    expect(codeOf(() => decodeBody(byeEntry, '{"code":1001,"reason":"x","retryAfterMs":-1}'))).toBe(
      "bad_schema",
    );
    expect(decodeBody(byeEntry, '{"code":1001,"reason":"x","retryAfterMs":0}')).toEqual({
      type: MESSAGE_TYPE.BYE,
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
  test("ping.ts and pong.ts reject negative or non-numeric clocks", () => {
    expect(codeOf(() => decodeBody(pingEntry, '{"ts":-1}'))).toBe("bad_schema");
    expect(codeOf(() => decodeBody(pingEntry, '{"ts":"1"}'))).toBe("bad_schema");
    expect(codeOf(() => decodeBody(pongEntry, '{"ts":-1,"echo":0}'))).toBe("bad_schema");
    expect(codeOf(() => decodeBody(pongEntry, '{"ts":"1","echo":0}'))).toBe("bad_schema");
    expect(codeOf(() => decodeBody(pongEntry, '{"ts":0,"echo":-1}'))).toBe("bad_schema");
    expect(codeOf(() => decodeBody(pongEntry, '{"ts":0}'))).toBe("bad_schema");
    expect(decodeBody(pingEntry, '{"ts":0}')).toEqual({ type: MESSAGE_TYPE.PING, ts: 0 });
    expect(decodeBody(pongEntry, '{"ts":0,"echo":7}')).toEqual({
      type: MESSAGE_TYPE.PONG,
      ts: 0,
      echo: 7,
    });
  });

  test("-0 arrives as 0: the reader never hands out a negative zero", () => {
    const ping = decodeBody(pingEntry, '{"ts":-0}');
    expect(Object.is((ping as { ts: number }).ts, 0)).toBe(true);
    const result = decodeBody(resultEntry, '{"opId":1,"result":-0,"durationMs":-0}') as OpResult;
    expect(Object.is(result.durationMs, 0)).toBe(true);
  });

  test("result.durationMs rejects negatives", () => {
    expect(codeOf(() => decodeBody(resultEntry, '{"opId":1,"result":1,"durationMs":-1}'))).toBe(
      "bad_schema",
    );
    expect(
      (decodeBody(resultEntry, '{"opId":1,"result":1,"durationMs":0}') as OpResult).durationMs,
    ).toBe(0);
  });

  test("u32 fields have an upper bound", () => {
    expect(
      codeOf(() =>
        decodeBody(opEntry, '{"opId":1,"method":"m","params":{},"deadlineMs":4294967296}'),
      ),
    ).toBe("bad_schema");
    expect(
      decodeBody(opEntry, '{"opId":1,"method":"m","params":{},"deadlineMs":4294967295}'),
    ).toEqual({
      type: MESSAGE_TYPE.OP,
      opId: 1,
      method: "m",
      params: {},
      deadlineMs: 0xffffffff,
    });
    expect(codeOf(() => decodeBody(drainAckEntry, '{"inFlight":4294967296}'))).toBe("bad_schema");
    expect(
      codeOf(() => decodeBody(eventEntry, '{"eventId":2147483648,"kind":"k","payload":1}')),
    ).toBe("bad_schema");
  });
});

describe("WELCOME carries no protocol version", () => {
  /** The body bytes the Hub puts on the wire for one WELCOME. */
  function hubWelcomeBody(extra: Record<string, unknown> = {}): string {
    const fields = {
      ...extra,
      sessionId: "s",
      serverNonce: "sn",
      heartbeatMs: 1,
      ackEvery: 1,
      trustEpoch: 0,
      resume: false,
      limits: {
        maxBody: 1,
        maxInflight: 1,
        opsPerWindow: 1,
        windowMs: 1,
        sendWindowBytes: 0,
        eventWindow: 0,
      },
      capabilities: [],
      serverTime: "now",
    };
    const frame = encodeWireMessage(Welcome.build(fields));
    return new TextDecoder().decode(frame.subarray(HEADER_BYTES));
  }

  test("the frame the Hub builds has no version field at all", () => {
    const body = hubWelcomeBody();
    expect(JSON.parse(body)).not.toHaveProperty("version");
    expect((decodeBody(welcomeEntry, body) as Welcome).sessionId).toBe("s");
  });

  test("a stray version from a pre-0.2 peer is stripped, not rejected", () => {
    // Old exclaves are rebuilt with the Hub (0.2.0 is a breaking wire change),
    // so this is not a compatibility promise — it is the codec's standing
    // policy for unknown keys, which keeps a rolling deploy from turning one
    // stale peer into a 1002 on top of the handshake itself.
    const decoded = decodeBody(welcomeEntry, hubWelcomeBody({ version: 1 })) as Welcome;
    expect(decoded.sessionId).toBe("s");
    expect(Object.hasOwn(decoded, "version")).toBe(false);
  });
});

describe("bad_schema carries the path and the rule", () => {
  function welcomeBody(limits: string): string {
    return (
      `{"sessionId":"s","serverNonce":"sn","heartbeatMs":1,"ackEvery":1,` +
      `"trustEpoch":0,"resume":false,"limits":${limits},"capabilities":[],"serverTime":"now"}`
    );
  }

  function helloBody(capabilities: string): string {
    return (
      '{"tenant":"t","agentId":"a","instanceId":"i","bootId":"b","nonce":"n",' +
      `"resume":null,"capabilities":${capabilities},"clientTime":"now"}`
    );
  }

  test("a field outside its range names the field and the rule", () => {
    expect(issueOf(opEntry, '{"opId":0,"method":"m","params":{},"deadlineMs":1}')).toMatchObject({
      path: "opId",
      code: "min",
    });
    expect(issueOf(opEntry, '{"opId":1,"method":"m","params":{},"deadlineMs":0}')).toMatchObject({
      path: "deadlineMs",
      code: "min",
    });
    expect(issueOf(byeEntry, '{"code":1234,"reason":"x"}')).toMatchObject({
      path: "code",
      code: "isIn",
    });
    // 1025 bytes, not characters: the cap is on the encoded farewell.
    expect(issueOf(byeEntry, `{"code":1000,"reason":"${"b".repeat(1025)}"}`)).toMatchObject({
      path: "reason",
      code: "maxBytes",
    });
    expect(
      issueOf(errorEntry, '{"opId":-1,"code":"c","message":"m","retryable":false}'),
    ).toMatchObject({ path: "opId", code: "min" });
    expect(issueOf(eventEntry, '{"eventId":0,"kind":"k","payload":1}')).toMatchObject({
      path: "eventId",
      code: "min",
    });
  });

  test("capabilities and pins must be arrays of strings", () => {
    expect(issueOf(helloEntry, helloBody('"x"'))).toMatchObject({
      path: "capabilities",
      code: "arrayOf",
    });
    expect(issueOf(helloEntry, helloBody('["x",1]'))).toMatchObject({
      path: "capabilities[1]",
      code: "type",
    });
  });

  test("a nested DTO reports the nested path", () => {
    // limits without maxBody: the field is required, so its own rule fires.
    expect(
      issueOf(
        welcomeEntry,
        welcomeBody(
          '{"maxInflight":1,"opsPerWindow":1,"windowMs":1,"sendWindowBytes":0,"eventWindow":0}',
        ),
      ),
    ).toMatchObject({ path: "limits.maxBody", code: "isInt" });
    // A range error keeps the parent prefix too.
    expect(
      issueOf(
        welcomeEntry,
        welcomeBody(
          `{"maxBody":-1,"maxInflight":1,"opsPerWindow":1,"windowMs":1,"sendWindowBytes":0,"eventWindow":0}`,
        ),
      ),
    ).toMatchObject({ path: "limits.maxBody", code: "min" });
    expect(
      issueOf(
        helloEntry,
        '{"tenant":"t","agentId":"a","instanceId":"i","bootId":"b","nonce":"n","resume":{"token":1},"capabilities":[],"clientTime":"now"}',
      ),
    ).toMatchObject({ path: "resume.token", code: "isString" });
  });

  test("error.opId accepts null but not a negative id", () => {
    expect(
      decodeBody(errorEntry, '{"opId":null,"code":"c","message":"m","retryable":false}'),
    ).toEqual({ type: MESSAGE_TYPE.ERROR, opId: null, code: "c", message: "m", retryable: false });
    expect(
      decodeBody(errorEntry, '{"opId":0,"code":"c","message":"m","retryable":false}'),
    ).toMatchObject({ type: MESSAGE_TYPE.ERROR, opId: 0 });
  });

  test("params, result and payload must be present, but any JSON value fits", () => {
    for (const value of ["null", "0", '"s"', "[]", '{"k":1}']) {
      expect(
        decodeBody(opEntry, `{"opId":1,"method":"m","params":${value},"deadlineMs":1}`),
      ).toMatchObject({ type: MESSAGE_TYPE.OP, params: JSON.parse(value) });
    }
    expect(issueOf(opEntry, '{"opId":1,"method":"m","deadlineMs":1}')).toMatchObject({
      path: "params",
      code: "isDefined",
    });
    expect(issueOf(resultEntry, '{"opId":1,"durationMs":1}')).toMatchObject({
      path: "result",
      code: "isDefined",
    });
    expect(issueOf(eventEntry, '{"eventId":1,"kind":"k"}')).toMatchObject({
      path: "payload",
      code: "isDefined",
    });
  });

  test("unknown fields are stripped, not rejected", () => {
    // `min`/`max` are the removed HELLO protocol range: 0.2.0 dropped the
    // min/max + WELCOME `version` pair outright as a breaking wire change, and
    // old exclaves are not kept compatible — they are rebuilt and redeployed
    // with the Hub. They are unknown fields to this codec now, so a peer that
    // still sends them has them stripped rather than rejected.
    const hello = decodeBody(
      helloEntry,
      '{"min":2,"max":2,"tenant":"t","agentId":"a","instanceId":"i","bootId":"b","nonce":"n","resume":null,"capabilities":[],"clientTime":"now","futureField":{"x":1}}',
    ) as Hello;
    expect(Object.hasOwn(hello, "futureField")).toBe(false);
    expect(Object.hasOwn(hello, "min")).toBe(false);
    expect(hello).toEqual({
      tenant: "t",
      agentId: "a",
      instanceId: "i",
      bootId: "b",
      nonce: "n",
      resume: null,
      capabilities: [],
      clientTime: "now",
      type: MESSAGE_TYPE.HELLO,
    });

    // A nested DTO strips too, and the discriminant is never taken from the body.
    expect(
      decodeBody(
        helloEntry,
        '{"tenant":"t","agentId":"a","instanceId":"i","bootId":"b","nonce":"n","resume":{"token":"tok","extra":1},"capabilities":[],"clientTime":"now","type":"op"}',
      ),
    ).toMatchObject({ type: MESSAGE_TYPE.HELLO, resume: { token: "tok" } });
  });

  test("a body that is not a JSON object is bad_schema", () => {
    for (const body of ["[]", "5", "null", '"s"']) {
      expect(issueOf(opEntry, body)).toMatchObject({ path: "", code: "type" });
    }
  });
});
