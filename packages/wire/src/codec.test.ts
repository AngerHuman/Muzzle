import { describe, expect, test } from "bun:test";
import { codeOf } from "../test/test-helpers";
import {
  decodeFrame,
  decodeJsonBody,
  encodeWireMessage,
  getMessageEntry,
  HEADER_BYTES,
  MESSAGE_ENTRIES,
  MESSAGE_TYPE,
  type Ping,
  WireError,
  type WireFrame,
  WireFrameReader,
  type WireMessage,
  wireErrorToCloseCode,
} from "./index";

/** One valid value per registered message, in registry order. */
const samples: readonly WireMessage[] = [
  {
    type: MESSAGE_TYPE.HELLO,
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
    type: MESSAGE_TYPE.WELCOME,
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
    type: MESSAGE_TYPE.ATTEST,
    pins: ["p1"],
    posture: { os: "linux" },
    binaryVersion: "1.0.0",
  },
  { type: MESSAGE_TYPE.READY, capabilities: ["x"], sudoEnabled: true, expiresAt: "later" },
  { type: MESSAGE_TYPE.OP, opId: 7, method: "ping", params: { k: [1, 2] }, deadlineMs: 1000 },
  { type: MESSAGE_TYPE.RESULT, opId: 7, result: { ok: true }, durationMs: 12 },
  {
    type: MESSAGE_TYPE.ERROR,
    opId: null,
    code: "unsupported_version",
    message: "no overlap",
    retryable: false,
  },
  { type: MESSAGE_TYPE.EVENT, eventId: 5, kind: "sudo.decision", payload: { allow: true } },
  { type: MESSAGE_TYPE.EVENT_ACK, eventId: 5 },
  { type: MESSAGE_TYPE.PING, ts: 123 },
  { type: MESSAGE_TYPE.PONG, ts: 124, echo: 123 },
  { type: MESSAGE_TYPE.DRAIN, deadlineMs: 5000, reason: "maintenance", retryAfterMs: 1000 },
  { type: MESSAGE_TYPE.DRAIN_ACK, inFlight: 2 },
  { type: MESSAGE_TYPE.ENROLL, token: "tok", certPem: "PEM", instanceId: "i", hostname: "h" },
  { type: MESSAGE_TYPE.ENROLL_RESULT, agentId: "a", tenantId: "t", pins: ["p"], epoch: 1 },
  { type: MESSAGE_TYPE.RENEW, newCertPem: "PEM2", nonce: "n2" },
  { type: MESSAGE_TYPE.CERT_NEXT, notAfter: "soon", overlapUntil: "later" },
  { type: MESSAGE_TYPE.BYE, code: 1001, reason: "shutdown", retryAfterMs: 500 },
  { type: MESSAGE_TYPE.OP_CANCEL, opId: 7 },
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

/** A header-only frame: magic, version 2, the given type byte, bodyLen 0. */
function emptyBodyFrame(type: MESSAGE_TYPE): Uint8Array {
  const header = new Uint8Array(HEADER_BYTES);
  header.set([0x4d, 0x5a, 0x32, 0x00], 0);
  header[4] = 0x02;
  header[5] = type;
  return header;
}

describe("codec", () => {
  test("the union covers every registered type exactly once", () => {
    expect(MESSAGE_ENTRIES.length).toBe(19);
    expect(new Set(MESSAGE_ENTRIES.map((entry) => entry.type)).size).toBe(19);
    expect(new Set(samples.map((message) => message.type)).size).toBe(19);
    for (const message of samples) {
      const entry = getMessageEntry(message.type);
      expect(entry?.type).toBe(message.type);
    }
  });

  test("encodeWireMessage → reader → decodeFrame round-trips all 19 types", () => {
    for (const message of samples) {
      const frame = encodeForReader(message);
      expect(frame.type).toBe(getMessageEntry(message.type)?.type ?? -1);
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
      type: MESSAGE_TYPE.OP,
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

  test("the discriminant narrows a WireMessage to its concrete class", () => {
    const message: WireMessage = { type: MESSAGE_TYPE.PING, ts: 1 };
    if (message.type === MESSAGE_TYPE.PING) {
      const ping: Ping = message; // compiles only if the union narrows
      expect(ping.ts).toBe(1);
    } else {
      expect.unreachable();
    }
    // The numeric enum keeps its reverse mapping: name by type byte.
    expect(MESSAGE_TYPE[0x21]).toBe("EVENT_ACK");
  });

  test("a zero-length body is bad_frame for every known type", () => {
    for (const type of [
      MESSAGE_TYPE.PING,
      MESSAGE_TYPE.PONG,
      MESSAGE_TYPE.OP,
      MESSAGE_TYPE.BYE,
    ] as const) {
      expect(codeOf(() => new WireFrameReader().push(emptyBodyFrame(type)))).toBe("bad_frame");
    }
  });

  test("bye without code/reason is bad_schema", () => {
    const frame = { type: MESSAGE_TYPE.BYE, body: new TextEncoder().encode("{}") };
    try {
      decodeFrame(frame);
      expect.unreachable();
    } catch (error) {
      expect((error as WireError).code).toBe("bad_schema");
    }
  });

  test("broken UTF-8 body is bad_frame", () => {
    // 0xff is never valid UTF-8.
    const frame = { type: MESSAGE_TYPE.PING, body: new Uint8Array([0xff, 0x22]) };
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
      const frame = { type: MESSAGE_TYPE.PING, body };
      expect(() => decodeFrame(frame)).toThrow(WireError);
    }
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
    expect(wireErrorToCloseCode(new WireError("bad_frame"))).toBe(1002);
    expect(wireErrorToCloseCode(new WireError("bad_version"))).toBe(1002);
    expect(wireErrorToCloseCode(new WireError("bad_schema"))).toBe(1002);
    expect(wireErrorToCloseCode(new WireError("unknown_type"))).toBe(1002);
    expect(wireErrorToCloseCode(new WireError("too_large"))).toBe(1009);
  });

  test("the reader's type byte is the registry type for every sample", () => {
    const byType = new Map(samples.map((message) => [message.type, message]));
    for (const entry of MESSAGE_ENTRIES) {
      const message = byType.get(entry.type);
      if (message === undefined) throw new Error(`no sample for ${entry.name}`);
      expect(encodeForReader(message).type).toBe(entry.type);
    }
    expect(MESSAGE_TYPE.HELLO).toBe(0x01);
  });
});
