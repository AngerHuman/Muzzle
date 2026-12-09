import { describe, expect, test } from "bun:test";
import {
  byeEntry,
  decodeFrame,
  decodeJsonBody,
  decodeMessage,
  encodeMessage,
  encodeWireMessage,
  findMessageEntryByKind,
  getMessageEntry,
  HEADER_BYTES,
  helloEntry,
  JSON_MAX_DEPTH,
  MESSAGE_ENTRIES,
  MESSAGE_TYPE,
  pingEntry,
  pongEntry,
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
  { type: "ping", ts: 123 },
  { type: "pong", ts: 124, echo: "x" },
  { type: "drain", deadlineMs: 5000, reason: "maintenance", retryAfterMs: 1000 },
  { type: "drainAck", inFlight: 2 },
  { type: "enroll", token: "tok", certPem: "PEM", instanceId: "i", hostname: "h" },
  { type: "enrollResult", agentId: "a", tenantId: "t", pins: ["p"], epoch: 1 },
  { type: "renew", newCertPem: "PEM2", nonce: "n2" },
  { type: "certNext", notAfter: "soon", overlapUntil: "later" },
  { type: "bye", code: 1001, reason: "shutdown", retryAfterMs: 500 },
];

function encodeForReader(message: WireMessage): WireFrame {
  const bytes = encodeWireMessage(message);
  const frames = new WireFrameReader().push(bytes);
  expect(frames.length).toBe(1);
  const frame = frames[0];
  if (frame === undefined) throw new Error("reader emitted no frame");
  return frame;
}

function roundTrip(message: WireMessage): WireMessage {
  return decodeFrame(encodeForReader(message));
}

function bodyText(frame: WireFrame): string {
  return new TextDecoder().decode(frame.body);
}

describe("codec", () => {
  test("the union covers every registered kind exactly once", () => {
    expect(MESSAGE_ENTRIES.length).toBe(18);
    expect(new Set(MESSAGE_ENTRIES.map((entry) => entry.kind)).size).toBe(18);
    expect(new Set(samples.map((message) => message.type)).size).toBe(18);
    for (const message of samples) {
      const entry = findMessageEntryByKind(message.type);
      expect(entry?.kind).toBe(message.type);
      expect(getMessageEntry(entry?.type ?? -1)).toBe(entry);
    }
  });

  test("encodeWireMessage → reader → decodeFrame round-trips all 18 types", () => {
    for (const message of samples) {
      const frame = encodeForReader(message);
      expect(frame.type).toBe(findMessageEntryByKind(message.type)?.type ?? -1);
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

  test("encoding a value whose type is not the entry's is bad_schema", () => {
    const notHello = { ...(samples[0] as { type: "op" }), type: "op" };
    try {
      encodeMessage(helloEntry, notHello);
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_schema");
    }
  });

  test("empty body is legal for ping and pong and decodes to defaults", () => {
    const cases = [
      { entry: pingEntry, expected: { type: "ping", ts: 0 } },
      { entry: pongEntry, expected: { type: "pong", ts: 0 } },
    ] as const;
    for (const { entry, expected } of cases) {
      const header = new Uint8Array(HEADER_BYTES);
      header.set([0x4d, 0x5a, 0x32, 0x00], 0);
      header[4] = 0x02;
      header[5] = entry.type;
      // bodyLen 0 — already zero
      const frames = new WireFrameReader().push(header);
      expect(frames.length).toBe(1);
      const frame = frames[0] as WireFrame;
      expect(decodeFrame(frame)).toEqual(expected);
    }
  });

  test("bye without code/reason is bad_schema", () => {
    const frame = { type: byeEntry.type, body: new TextEncoder().encode("{}") };
    try {
      decodeMessage(byeEntry, frame);
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_schema");
    }
  });

  test("broken UTF-8 body is bad_frame", () => {
    // 0xff is never valid UTF-8.
    const frame = { type: pingEntry.type, body: new Uint8Array([0xff, 0x22]) };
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
      const frame = { type: pingEntry.type, body };
      expect(() => decodeFrame(frame)).toThrow(WireError);
    }
  });

  test("JSON nesting deeper than JSON_MAX_DEPTH = 32 is bad_schema; 32 passes", () => {
    const enc = (s: string) => new TextEncoder().encode(s);
    const nested = (levels: number): string => "[".repeat(levels) + "]".repeat(levels);
    try {
      decodeJsonBody(enc(nested(JSON_MAX_DEPTH + 1)));
      expect.unreachable();
    } catch (error) {
      const err = error as WireError;
      expect(err.code).toBe("bad_schema");
      expect(err.details?.limit).toBe(JSON_MAX_DEPTH);
    }
    expect(decodeJsonBody(enc(nested(JSON_MAX_DEPTH)))).toEqual(JSON.parse(nested(JSON_MAX_DEPTH)));
  });

  test("key, string, array and token caps are gone: bodyLen is the only cap", () => {
    const enc = (s: string) => new TextEncoder().encode(s);
    // 200 keys, a 70 KiB string and a 20 000-element array all parse; nothing
    // here is speculative, the frame layer already bounded the byte count.
    const wide = `{${Array.from({ length: 200 }, (_, i) => `"k${i}":0`).join(",")}}`;
    expect(decodeJsonBody(enc(wide))).toEqual(JSON.parse(wide));
    const longString = `{"s":"${"a".repeat(70_000)}"}`;
    expect((decodeJsonBody(enc(longString)) as { s: string }).s.length).toBe(70_000);
    const bigArray = `[${"0,".repeat(19_999)}0]`;
    expect((decodeJsonBody(enc(bigArray)) as unknown[]).length).toBe(20_000);
  });

  test("error mapping: structural codes → 1002, resource codes → 1009", () => {
    expect(wireErrorToCloseCode("bad_frame")).toBe(1002);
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
    for (const entry of MESSAGE_ENTRIES) {
      const message = byKind.get(entry.kind);
      if (message === undefined) throw new Error(`no sample for ${entry.kind}`);
      expect(encodeForReader(message).type).toBe(entry.type);
    }
    expect(MESSAGE_TYPE.HELLO).toBe(0x01);
  });
});
