import { describe, expect, test } from "bun:test";
import {
  byeSpec,
  decodeJsonBody,
  decodeMessage,
  encodeMessage,
  MESSAGE_SPECS,
  pingSpec,
  pongSpec,
  WireError,
  type WireFrame,
  WireFrameReader,
  wireErrorToCloseCode,
} from "./index";

function specByName(name: string): (typeof MESSAGE_SPECS)[number] {
  const spec = MESSAGE_SPECS.find((s) => s.name === name);
  if (spec === undefined) throw new Error(`missing spec ${name}`);
  return spec;
}

const samples: ReadonlyArray<readonly [spec: (typeof MESSAGE_SPECS)[number], value: unknown]> = [
  [
    specByName("HELLO"),
    {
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
  ],
  [
    specByName("WELCOME"),
    {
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
  ],
  [specByName("ATTEST"), { pins: ["p1"], posture: { os: "linux" }, binaryVersion: "1.0.0" }],
  [specByName("READY"), { capabilities: ["x"], sudoEnabled: true, expiresAt: "later" }],
  [specByName("OP"), { opId: 7, method: "ping", params: { k: [1, 2] }, deadlineMs: 1000 }],
  [specByName("RESULT"), { opId: 7, result: { ok: true }, durationMs: 12 }],
  [
    specByName("ERROR"),
    { opId: null, code: "unsupported_version", message: "no overlap", retryable: false },
  ],
  [specByName("EVENT"), { eventId: 5, kind: "sudo.decision", payload: { allow: true } }],
  [specByName("EVENT_ACK"), { eventId: 5 }],
  [pingSpec, { ts: 123, lastSeq: 9 }],
  [pongSpec, { ts: 124, echo: "x" }],
  [specByName("DRAIN"), { deadlineMs: 5000, reason: "maintenance", retryAfterMs: 1000 }],
  [specByName("DRAIN_ACK"), { inFlight: 2 }],
  [specByName("ENROLL"), { token: "tok", certPem: "PEM", instanceId: "i", hostname: "h" }],
  [specByName("ENROLL_RESULT"), { agentId: "a", tenantId: "t", pins: ["p"], epoch: 1 }],
  [specByName("RENEW"), { newCertPem: "PEM2", nonce: "n2" }],
  [specByName("CERT_NEXT"), { notAfter: "soon", overlapUntil: "later" }],
  [byeSpec, { code: 1001, reason: "shutdown", retryAfterMs: 500 }],
];

function roundTrip(spec: (typeof MESSAGE_SPECS)[number], value: unknown): unknown {
  const frameBytes = encodeMessage(spec as never, value as never, { seq: 0 });
  const frames = new WireFrameReader().push(frameBytes);
  expect(frames.length).toBe(1);
  const frame = frames[0];
  if (frame === undefined) throw new Error("no frame emitted");
  return decodeMessage(spec as never, frame);
}

describe("codec", () => {
  test("round-trips every registered message type", () => {
    expect(MESSAGE_SPECS.length).toBe(18);
    for (const [spec, value] of samples) {
      expect(roundTrip(spec, value)).toEqual(value);
    }
  });

  test("empty body is legal for ping and pong and decodes to defaults", () => {
    for (const spec of [pingSpec, pongSpec]) {
      const frame = encodeMessageRawEmpty(spec.type);
      const frames = new WireFrameReader().push(frame);
      expect(frames.length).toBe(1);
      expect(decodeMessage(spec, frames[0] as WireFrame)).toEqual({ ts: 0 });
    }
  });

  test("bye without code/reason is bad_schema", () => {
    const body = new TextEncoder().encode("{}");
    const frame = { type: byeSpec.type, flags: 0, seq: 0, body };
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
      decodeMessage(pingSpec, frame);
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_frame");
    }
  });

  test("overlong UTF-8 and surrogates are rejected", () => {
    const overlong = new Uint8Array([0x22, 0xc0, 0xaf, 0x22]); // overlong "/"
    const surrogate = new Uint8Array([0x22, 0xed, 0xa0, 0x80, 0x22]); // U+D800
    for (const body of [overlong, surrogate]) {
      const frame = { type: pingSpec.type, flags: 0, seq: 0, body };
      expect(() => decodeMessage(pingSpec, frame)).toThrow(WireError);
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

  test("32769 tokens exceed JSON_MAX_TOTAL_TOKENS = 32768", () => {
    const enc = (s: string) => new TextEncoder().encode(s);
    // 32768 zeros in an array = 32768 value tokens + 1 array token = 32769.
    const huge = `[${"0,".repeat(32767)}0]`;
    try {
      decodeJsonBody(enc(huge));
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_schema");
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
});

function encodeMessageRawEmpty(type: number): Uint8Array {
  const header = new Uint8Array(16);
  header.set([0x4d, 0x5a, 0x32, 0x00], 0);
  header[4] = 0x02;
  header[5] = type;
  // flags 0, seq 0, bodyLen 0 — all zero already
  return header;
}
