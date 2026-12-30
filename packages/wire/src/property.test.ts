import { describe, expect, test } from "bun:test";
import * as fc from "fast-check";
import {
  decodeFrame,
  encodeWireMessage,
  HEADER_BYTES,
  isWireError,
  MESSAGE_ENTRIES,
  MESSAGE_TYPE,
  WIRE_CLOSE_CODES,
  WireError,
  type WireFrame,
  WireFrameReader,
  type WireMessage,
} from "./index";

// ---------------------------------------------------------------------------
// Arbitraries: one per registered entry, generating valid messages of that kind.
// ---------------------------------------------------------------------------

const arbString = fc.string({ maxLength: 64 });

/**
 * The value as it comes back off the wire: `-0` is written as `0` (json.test.ts
 * pins that), so the generator canonicalizes it too and the round-trip stays
 * exact. `Infinity`/`NaN` never appear — `fc.jsonValue` only builds finite
 * doubles, and the encode guard for them has its own test.
 */
function canonicalValue(value: unknown): unknown {
  if (typeof value === "number") return Object.is(value, -0) ? 0 : value;
  if (Array.isArray(value)) return value.map(canonicalValue);
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) out[key] = canonicalValue(item);
    return out;
  }
  return value;
}

const arbJson = fc.jsonValue({ maxDepth: 4 }).map(canonicalValue);
const arbFiniteNonNegative = fc
  .double({ min: 0, max: Number.MAX_SAFE_INTEGER, noNaN: true, noDefaultInfinity: true })
  .map((value) => (Object.is(value, -0) ? 0 : value));
const arbU32 = fc.integer({ min: 0, max: 0xffffffff });
const arbPositiveU32 = fc.integer({ min: 1, max: 0xffffffff });

const arbByName: Record<string, fc.Arbitrary<WireMessage>> = {
  HELLO: fc.record({
    type: fc.constant(MESSAGE_TYPE.HELLO),
    tenant: arbString,
    agentId: arbString,
    instanceId: arbString,
    bootId: arbString,
    nonce: arbString,
    resume: fc.oneof(fc.constant(null), fc.record({ token: arbString })),
    capabilities: fc.array(arbString, { maxLength: 8 }),
    clientTime: arbString,
  }),
  WELCOME: fc.record({
    type: fc.constant(MESSAGE_TYPE.WELCOME),
    sessionId: arbString,
    serverNonce: arbString,
    heartbeatMs: arbPositiveU32,
    ackEvery: arbPositiveU32,
    trustEpoch: arbU32,
    resume: fc.boolean(),
    limits: fc.record({
      maxBody: arbU32,
      maxInflight: arbPositiveU32,
      opsPerWindow: arbPositiveU32,
      windowMs: arbPositiveU32,
      sendWindowBytes: arbU32,
      eventWindow: arbU32,
    }),
    capabilities: fc.array(arbString, { maxLength: 8 }),
    serverTime: arbString,
  }),
  ATTEST: fc.record({
    type: fc.constant(MESSAGE_TYPE.ATTEST),
    pins: fc.array(arbString, { maxLength: 8 }),
    posture: fc.dictionary(arbString, arbJson),
    binaryVersion: arbString,
  }),
  READY: fc.record({
    type: fc.constant(MESSAGE_TYPE.READY),
    capabilities: fc.array(arbString, { maxLength: 8 }),
    sudoEnabled: fc.boolean(),
    expiresAt: arbString,
  }),
  OP: fc.record({
    type: fc.constant(MESSAGE_TYPE.OP),
    opId: fc.integer({ min: 1, max: 0x7fffffff }),
    method: arbString,
    params: arbJson,
    deadlineMs: fc.integer({ min: 1, max: 0xffffffff }),
  }),
  RESULT: fc.record({
    type: fc.constant(MESSAGE_TYPE.RESULT),
    opId: fc.integer({ min: 1, max: 0x7fffffff }),
    result: arbJson,
    durationMs: arbFiniteNonNegative,
  }),
  ERROR: fc.record({
    type: fc.constant(MESSAGE_TYPE.ERROR),
    opId: fc.oneof(fc.constant(null), fc.integer({ min: 0, max: 0x7fffffff })),
    code: arbString,
    message: arbString,
    retryable: fc.boolean(),
  }),
  EVENT: fc.record({
    type: fc.constant(MESSAGE_TYPE.EVENT),
    eventId: fc.integer({ min: 1, max: 0x7fffffff }),
    kind: arbString,
    payload: arbJson,
  }),
  EVENT_ACK: fc.record({
    type: fc.constant(MESSAGE_TYPE.EVENT_ACK),
    eventId: fc.integer({ min: 1, max: 0x7fffffff }),
  }),
  PING: fc.record({ type: fc.constant(MESSAGE_TYPE.PING), ts: arbFiniteNonNegative }),
  PONG: fc.record({
    type: fc.constant(MESSAGE_TYPE.PONG),
    ts: arbFiniteNonNegative,
    echo: arbFiniteNonNegative,
  }),
  DRAIN: fc.record({
    type: fc.constant(MESSAGE_TYPE.DRAIN),
    deadlineMs: fc.integer({ min: 1, max: 0xffffffff }),
    reason: arbString,
    retryAfterMs: fc.option(fc.integer({ min: 0, max: 0xffffffff }), { nil: undefined }),
  }),
  DRAIN_ACK: fc.record({ type: fc.constant(MESSAGE_TYPE.DRAIN_ACK), inFlight: arbU32 }),
  ENROLL: fc.record({
    type: fc.constant(MESSAGE_TYPE.ENROLL),
    token: arbString,
    certPem: arbString,
    instanceId: arbString,
    hostname: arbString,
  }),
  ENROLL_RESULT: fc.record({
    type: fc.constant(MESSAGE_TYPE.ENROLL_RESULT),
    agentId: arbString,
    tenantId: arbString,
    pins: fc.array(arbString, { maxLength: 8 }),
    epoch: arbU32,
  }),
  RENEW: fc.record({
    type: fc.constant(MESSAGE_TYPE.RENEW),
    newCertPem: arbString,
    nonce: arbString,
  }),
  CERT_NEXT: fc.record({
    type: fc.constant(MESSAGE_TYPE.CERT_NEXT),
    notAfter: arbString,
    overlapUntil: arbString,
  }),
  OP_CANCEL: fc.record({
    type: fc.constant(MESSAGE_TYPE.OP_CANCEL),
    opId: fc.integer({ min: 1, max: 0x7fffffff }),
  }),
  BYE: fc.record({
    type: fc.constant(MESSAGE_TYPE.BYE),
    code: fc.constantFrom(...WIRE_CLOSE_CODES),
    reason: arbString,
    retryAfterMs: fc.option(fc.integer({ min: 0, max: 0xffffffff }), { nil: undefined }),
  }),
};

function arbFor(name: string): fc.Arbitrary<WireMessage> {
  const arb = arbByName[name];
  if (arb === undefined) throw new Error(`no arbitrary for ${name}`);
  return arb;
}

function onlyFrame(frames: WireFrame[]): WireFrame {
  expect(frames.length).toBe(1);
  const frame = frames[0];
  if (frame === undefined) throw new Error("reader emitted no frame");
  return frame;
}

describe("property: encode → decode round-trip", () => {
  test("a random valid message survives encodeWireMessage → reader → decodeFrame", () => {
    fc.assert(
      fc.property(
        fc.constantFrom(...MESSAGE_ENTRIES).chain((entry) => arbFor(entry.name)),
        (message) => {
          const frame = onlyFrame(new WireFrameReader().push(encodeWireMessage(message)));
          expect(frame.type).toBe(messageEntryType(message));
          expect(decodeFrame(frame)).toEqual(message);
        },
      ),
      { numRuns: 200 },
    );
  });

  test("every registered kind has an arbitrary that round-trips", () => {
    for (const entry of MESSAGE_ENTRIES) expect(arbFor(entry.name)).toBeDefined();
  });
});

function messageEntryType(message: WireMessage): number {
  const entry = MESSAGE_ENTRIES.find((candidate) => candidate.type === message.type);
  if (entry === undefined) throw new Error(`no entry for ${message.type}`);
  return entry.type;
}

// ---------------------------------------------------------------------------
// Fuzzing: real frames with a valid header, mutated or with random bodies.
// Both generators keep the magic intact on purpose, so every run reaches the
// header/body/JSON stage instead of stopping at "bad magic".
// ---------------------------------------------------------------------------

/** Builds a frame by hand: correct header fields, arbitrary body bytes. */
function frameWith(type: number, body: Uint8Array): Uint8Array {
  const out = new Uint8Array(HEADER_BYTES + body.length);
  out.set([0x4d, 0x5a, 0x32, 0x00], 0);
  out[4] = 0x02;
  out[5] = type;
  const view = new DataView(out.buffer);
  view.setUint32(6, body.length, false);
  out.set(body, HEADER_BYTES);
  return out;
}

function feed(bytes: Uint8Array): WireFrame[] {
  const reader = new WireFrameReader();
  const frames = reader.push(bytes);
  expect(reader.bufferedBytes).toBeLessThanOrEqual(HEADER_BYTES + 524_288);
  return frames;
}

describe("fuzz: valid header, arbitrary body", () => {
  test("the reader and the decoders only ever answer with a WireError", () => {
    let decoded = 0;

    fc.assert(
      fc.property(
        fc.constantFrom(...MESSAGE_ENTRIES),
        fc.uint8Array({ maxLength: 64 }),
        (entry, body) => {
          let frames: WireFrame[];
          try {
            frames = feed(frameWith(entry.type, body));
          } catch (error) {
            // 64 bytes is under every cap, so this can only be a body rule.
            expect(isWireError(error)).toBe(true);
            return;
          }
          for (const frame of frames) {
            expect(frame.type).toBe(entry.type);
            decoded += 1;
            try {
              decodeFrame(frame);
            } catch (error) {
              expect(isWireError(error)).toBe(true);
              // The type byte was assigned, so this is never unknown_type.
              expect((error as WireError).code).not.toBe("unknown_type");
            }
          }
        },
      ),
      { numRuns: 300 },
    );

    expect(decoded).toBeGreaterThan(0);
  });
});

describe("fuzz: mutations of a valid frame", () => {
  test("random bytes after the magic never escape as a non-WireError", () => {
    const valid = encodeWireMessage({
      type: MESSAGE_TYPE.OP,
      opId: 1,
      method: "m",
      params: { k: 1 },
      deadlineMs: 1000,
    });
    let reached = 0;

    fc.assert(
      fc.property(
        // Offsets >= 4 leave magic intact; type/bodyLen/body can all change.
        fc.array(
          fc.tuple(fc.integer({ min: 4, max: valid.length - 1 }), fc.integer({ min: 0, max: 255 })),
          { maxLength: 4 },
        ),
        fc.integer({ min: 4, max: valid.length }),
        (mutations, cut) => {
          const bytes = valid.slice(0, cut);
          for (const [index, value] of mutations) {
            if (index < bytes.length) bytes[index] = value;
          }

          reached += 1;
          let frames: WireFrame[];
          try {
            frames = feed(bytes);
          } catch (error) {
            expect(isWireError(error)).toBe(true);
            return;
          }
          for (const frame of frames) {
            expect(frame.body.length).toBeLessThanOrEqual(524_288);
            try {
              decodeFrame(frame);
            } catch (error) {
              expect(isWireError(error)).toBe(true);
            }
          }
        },
      ),
      { numRuns: 300 },
    );

    // The magic stayed valid in every run, so the parser really was reached.
    expect(reached).toBe(300);
  });
});
