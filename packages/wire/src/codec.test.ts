import { describe, expect, test } from "bun:test";
import {
  byeSpec,
  decodeFrame,
  decodeJsonBody,
  decodeMessage,
  encodeMessage,
  encodeWireMessage,
  findMessageSpecByKind,
  getMessageSpec,
  helloSpec,
  MESSAGE_SPECS,
  MESSAGE_TYPE,
  pingSpec,
  pongSpec,
  WireError,
  type WireFrame,
  WireFrameReader,
  type WireMessage,
  wireErrorToCloseCode,
} from "./index";

/** One valid value per registered message, in registry order. */
const samples: readonly WireMessage[] = [
  {
    type: "hello",
    min: 2,
    max: 2,
    tenant: "t",
    agentId: "a",
    instanceId: "i",
    bootId: "b",
    nonce: "n",
    resume: null,
    capabilities: ["x"],
    clientTime: "now",
  },
  {
    type: "welcome",
    version: 2,
    sessionId: "s",
    serverNonce: "sn",
    heartbeatMs: 15000,
    ackEvery: 8,
    trustEpoch: 3,
    resume: false,
    limits: {
      maxBody: 524288,
      maxInflight: 16,
      opsPerWindow: 8,
      windowMs: 1000,
      sendWindowBytes: 65536,
      eventWindow: 64,
    },
    capabilities: ["ops"],
    serverTime: "now",
  },
  {
    type: "attest",
    pins: ["p1"],
    posture: { os: "linux" },
    binaryVersion: "1.0.0",
  },
  { type: "ready", capabilities: ["x"], sudoEnabled: true, expiresAt: "later" },
  { type: "op", opId: 7, method: "ping", params: { k: [1, 2] }, deadlineMs: 1000 },
  { type: "result", opId: 7, result: { ok: true }, durationMs: 12 },
  {
    type: "error",
    opId: null,
    code: "unsupported_version",
    message: "no overlap",
    retryable: false,
  },
  { type: "event", eventId: 5, kind: "sudo.decision", payload: { allow: true } },
  { type: "eventAck", eventId: 5 },
  { type: "ping", ts: 123, lastSeq: 9 },
  { type: "pong", ts: 124, echo: "x" },
  { type: "drain", deadlineMs: 5000, reason: "maintenance", retryAfterMs: 1000 },
  { type: "drainAck", inFlight: 2 },
  { type: "enroll", token: "tok", certPem: "PEM", instanceId: "i", hostname: "h" },
  { type: "enrollResult", agentId: "a", tenantId: "t", pins: ["p"], epoch: 1 },
  { type: "renew", newCertPem: "PEM2", nonce: "n2" },
  { type: "certNext", notAfter: "soon", overlapUntil: "later" },
  { type: "bye", code: 1001, reason: "shutdown", retryAfterMs: 500 },
];

function encodeForReader(message: WireMessage, seq = 0): WireFrame {
  const bytes = encodeWireMessage(message, { seq });
  const frames = new WireFrameReader().push(bytes);
  expect(frames.length).toBe(1);
  const frame = frames[0];
  if (frame === undefined) throw new Error("reader emitted no frame");
  return frame;
}

function roundTrip(message: WireMessage, seq = 0): WireMessage {
  return decodeFrame(encodeForReader(message, seq));
}

function bodyText(frame: WireFrame): string {
  return new TextDecoder().decode(frame.body);
}

describe("codec", () => {
  test("the union covers every registered kind exactly once", () => {
    expect(MESSAGE_SPECS.length).toBe(18);
    expect(new Set(MESSAGE_SPECS.map((spec) => spec.kind)).size).toBe(18);
    expect(new Set(samples.map((message) => message.type)).size).toBe(18);
    for (const message of samples) {
      const spec = findMessageSpecByKind(message.type);
      expect(spec?.kind).toBe(message.type);
      expect(getMessageSpec(spec?.type ?? -1)).toBe(spec);
    }
  });

  test("encodeWireMessage → reader → decodeFrame round-trips all 18 types", () => {
    for (const [index, message] of samples.entries()) {
      const frame = encodeForReader(message, index);
      expect(frame.type).toBe(findMessageSpecByKind(message.type)?.type ?? -1);
      expect(frame.seq).toBe(index);
      expect(decodeFrame(frame)).toEqual(message);
    }
  });

  test("the encoded body never repeats the discriminant", () => {
    for (const message of samples) {
      const frame = encodeForReader(message);
      const parsed = decodeJsonBody(frame.body);
      expect(Object.hasOwn(parsed as Record<string, unknown>, "type")).toBe(false);
      expect(bodyText(frame)).not.toContain('"type"');
    }
  });

  test("a nested field named type survives; only the discriminant is cut", () => {
    const message: WireMessage = {
      type: "op",
      opId: 1,
      method: "m",
      params: { type: "nested", deep: { type: ["still", "here"] } },
      deadlineMs: 1,
    };
    const parsed = decodeJsonBody(encodeForReader(message).body) as {
      params: { type: unknown; deep: { type: unknown } };
    };
    expect(parsed.params.type).toBe("nested");
    expect(parsed.params.deep.type).toEqual(["still", "here"]);
    expect(roundTrip(message)).toEqual(message);
  });

  test("encoding a value whose type is not the spec's is bad_schema", () => {
    const notHello = { ...(samples[0] as { type: "op" }), type: "op" };
    try {
      encodeMessage(helloSpec, notHello, { seq: 0 });
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_schema");
    }
  });

  test("empty body is legal for ping and pong and decodes to defaults", () => {
    const cases = [
      { spec: pingSpec, expected: { type: "ping", ts: 0 } },
      { spec: pongSpec, expected: { type: "pong", ts: 0 } },
    ] as const;
    for (const { spec, expected } of cases) {
      const header = new Uint8Array(16);
      header.set([0x4d, 0x5a, 0x32, 0x00], 0);
      header[4] = 0x02;
      header[5] = spec.type;
      // flags 0, seq 0, bodyLen 0 — all zero already
      const frames = new WireFrameReader().push(header);
      expect(frames.length).toBe(1);
      const frame = frames[0] as WireFrame;
      expect(decodeFrame(frame)).toEqual(expected);
    }
  });

  test("bye without code/reason is bad_schema", () => {
    const frame = { type: byeSpec.type, flags: 0, seq: 0, body: new TextEncoder().encode("{}") };
    try {
      decodeMessage(byeSpec, frame);
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_schema");
    }
  });

  test("broken UTF-8 body is bad_frame", () => {
    // 0xff is never valid UTF-8.
    const frame = { type: pingSpec.type, flags: 0, seq: 0, body: new Uint8Array([0xff, 0x22]) };
    try {
      decodeFrame(frame);
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_frame");
    }
  });

  test("overlong UTF-8 and raw surrogates are rejected", () => {
    const overlong = new Uint8Array([0x22, 0xc0, 0xaf, 0x22]); // overlong "/"
    const surrogate = new Uint8Array([0x22, 0xed, 0xa0, 0x80, 0x22]); // U+D800
    for (const body of [overlong, surrogate]) {
      const frame = { type: pingSpec.type, flags: 0, seq: 0, body };
      expect(() => decodeFrame(frame)).toThrow(WireError);
    }
  });

  test("JSON depth 13 exceeds JSON_MAX_DEPTH = 12; depth 12 passes", () => {
    const enc = (s: string) => new TextEncoder().encode(s);
    expect(() => decodeJsonBody(enc("[".repeat(13) + "]".repeat(13)))).toThrow(WireError);
    try {
      decodeJsonBody(enc("[".repeat(13) + "]".repeat(13)));
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_schema");
    }
    expect(decodeJsonBody(enc("[".repeat(12) + "]".repeat(12)))).toEqual(
      JSON.parse("[".repeat(12) + "]".repeat(12)),
    );
  });

  test("65 keys in one object exceeds JSON_MAX_KEYS_PER_OBJECT = 64; 64 pass", () => {
    const enc = (s: string) => new TextEncoder().encode(s);
    const obj65 = `{${Array.from({ length: 65 }, (_, i) => `"k${i}":0`).join(",")}}`;
    try {
      decodeJsonBody(enc(obj65));
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_schema");
    }
    const obj64 = `{${Array.from({ length: 64 }, (_, i) => `"k${i}":0`).join(",")}}`;
    expect(decodeJsonBody(enc(obj64))).toEqual(JSON.parse(obj64));
  });

  test("a 257-byte key exceeds JSON_MAX_KEY_BYTES = 256; 256 passes", () => {
    const enc = (s: string) => new TextEncoder().encode(s);
    try {
      decodeJsonBody(enc(`{"${"a".repeat(257)}":0}`));
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_schema");
    }
    expect(decodeJsonBody(enc(`{"${"a".repeat(256)}":0}`))).toEqual({ ["a".repeat(256)]: 0 });
  });

  test("a 65537-byte string exceeds JSON_MAX_STRING_BYTES = 65536; 65536 passes", () => {
    const enc = (s: string) => new TextEncoder().encode(s);
    const tooLong = `{"s":"${"a".repeat(65_537)}"}`;
    try {
      decodeJsonBody(enc(tooLong));
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_schema");
    }
    const atLimit = `{"s":"${"a".repeat(65_536)}"}`;
    expect((decodeJsonBody(enc(atLimit)) as { s: string }).s.length).toBe(65_536);
  });

  test("array of 16385 elements exceeds JSON_MAX_ARRAY_LENGTH = 16384; 16384 pass", () => {
    const enc = (s: string) => new TextEncoder().encode(s);
    const big = `[${"0,".repeat(16384)}0]`; // 16385 elements
    try {
      decodeJsonBody(enc(big));
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_schema");
    }
    const ok = `[${"0,".repeat(16383)}0]`; // 16384 elements
    expect((decodeJsonBody(enc(ok)) as unknown[]).length).toBe(16384);
  });

  test("32771 tokens hit JSON_MAX_TOTAL_TOKENS = 32768, not the array limit", () => {
    const enc = (s: string) => new TextEncoder().encode(s);
    // Two arrays of 16384 zeros: depth 3, no single array over the limit, but
    // 2 array tokens + 32768 values + the outer array = 32771 tokens.
    const zeros = `${"0,".repeat(16_383)}0`;
    const huge = `[[${zeros}],[${zeros}]]`;
    try {
      decodeJsonBody(enc(huge));
      expect.unreachable();
    } catch (error) {
      const err = error as WireError;
      expect(err.code).toBe("bad_schema");
      expect(err.details?.limit).toBe(32_768);
    }
  });

  test("error mapping: structural codes → 1002, resource codes → 1009", () => {
    expect(wireErrorToCloseCode("bad_frame")).toBe(1002);
    expect(wireErrorToCloseCode("bad_seq")).toBe(1002);
    expect(wireErrorToCloseCode("bad_version")).toBe(1002);
    expect(wireErrorToCloseCode("bad_schema")).toBe(1002);
    expect(wireErrorToCloseCode("unknown_type")).toBe(1002);
    expect(wireErrorToCloseCode("too_large")).toBe(1009);
    expect(wireErrorToCloseCode("slow_consumer")).toBe(1009);
    expect(wireErrorToCloseCode(new WireError("too_large"))).toBe(1009);
    expect(wireErrorToCloseCode(new WireError("bad_frame"))).toBe(1002);
  });

  test("the reader's type byte is the registry type for every sample", () => {
    const byKind = new Map(samples.map((message) => [message.type, message]));
    for (const spec of MESSAGE_SPECS) {
      const message = byKind.get(spec.kind);
      if (message === undefined) throw new Error(`no sample for ${spec.kind}`);
      expect(encodeForReader(message).type).toBe(spec.type);
    }
    expect(MESSAGE_TYPE.HELLO).toBe(0x01);
  });
});
