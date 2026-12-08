import { describe, expect, test } from "bun:test";
import * as fc from "fast-check";
import {
  decodeFrame,
  encodeWireMessage,
  isWireError,
  MESSAGE_SPECS,
  WIRE_CLOSE_CODES,
  WireError,
  type WireFrame,
  WireFrameReader,
  type WireMessage,
} from "./index";

// ---------------------------------------------------------------------------
// Arbitraries: one per registered spec, generating valid messages of that kind.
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
const arbU16 = fc.integer({ min: 1, max: 0xffff });

const arbByName: Record<string, fc.Arbitrary<WireMessage>> = {
  HELLO: fc.record({
    type: fc.constant("hello"),
    min: arbU16,
    max: arbU16,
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
    type: fc.constant("welcome"),
    version: arbU16,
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
    type: fc.constant("attest"),
    pins: fc.array(arbString, { maxLength: 8 }),
    posture: fc.dictionary(arbString, arbJson),
    binaryVersion: arbString,
  }),
  READY: fc.record({
    type: fc.constant("ready"),
    capabilities: fc.array(arbString, { maxLength: 8 }),
    sudoEnabled: fc.boolean(),
    expiresAt: arbString,
  }),
  OP: fc.record({
    type: fc.constant("op"),
    opId: fc.integer({ min: 1, max: 0x7fffffff }),
    method: arbString,
    params: arbJson,
    deadlineMs: fc.integer({ min: 1, max: 0xffffffff }),
  }),
  RESULT: fc.record({
    type: fc.constant("result"),
    opId: fc.integer({ min: 1, max: 0x7fffffff }),
    result: arbJson,
    durationMs: arbFiniteNonNegative,
  }),
  ERROR: fc.record({
    type: fc.constant("error"),
    opId: fc.oneof(fc.constant(null), fc.integer({ min: 0, max: 0x7fffffff })),
    code: arbString,
    message: arbString,
    retryable: fc.boolean(),
  }),
  EVENT: fc.record({
    type: fc.constant("event"),
    eventId: fc.integer({ min: 1, max: 0x7fffffff }),
    kind: arbString,
    payload: arbJson,
  }),
  EVENT_ACK: fc.record({
    type: fc.constant("eventAck"),
    eventId: fc.integer({ min: 1, max: 0x7fffffff }),
  }),
  PING: fc.record({
    type: fc.constant("ping"),
    ts: arbFiniteNonNegative,
    lastSeq: fc.option(arbU32, { nil: undefined }),
  }),
  PONG: fc.record({
    type: fc.constant("pong"),
    ts: arbFiniteNonNegative,
    echo: fc.option(arbJson, { nil: undefined }),
  }),
  DRAIN: fc.record({
    type: fc.constant("drain"),
    deadlineMs: fc.integer({ min: 1, max: 0xffffffff }),
    reason: arbString,
    retryAfterMs: fc.option(fc.integer({ min: 0, max: 0xffffffff }), { nil: undefined }),
  }),
  DRAIN_ACK: fc.record({ type: fc.constant("drainAck"), inFlight: arbU32 }),
  ENROLL: fc.record({
    type: fc.constant("enroll"),
    token: arbString,
    certPem: arbString,
    instanceId: arbString,
    hostname: arbString,
  }),
  ENROLL_RESULT: fc.record({
    type: fc.constant("enrollResult"),
    agentId: arbString,
    tenantId: arbString,
    pins: fc.array(arbString, { maxLength: 8 }),
    epoch: arbU32,
  }),
  RENEW: fc.record({ type: fc.constant("renew"), newCertPem: arbString, nonce: arbString }),
  CERT_NEXT: fc.record({
    type: fc.constant("certNext"),
    notAfter: arbString,
    overlapUntil: arbString,
  }),
  BYE: fc.record({
    type: fc.constant("bye"),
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
    const specArb = fc.constantFrom(...MESSAGE_SPECS);
    fc.assert(
      fc.property(
        fc
          .tuple(specArb, fc.integer({ min: 0, max: 0xffffffff }))
          .chain(([spec, seq]) => arbFor(spec.name).map((message) => ({ message, seq }))),
        ({ message, seq }) => {
          const bytes = encodeWireMessage(message, { seq });
          const frame = onlyFrame(new WireFrameReader().push(bytes));
          expect(frame.seq).toBe(seq);
          expect(frame.type).toBe(messageSpecType(message));
          expect(decodeFrame(frame)).toEqual(message);
        },
      ),
      { numRuns: 200 },
    );
  });

  test("every registered kind has an arbitrary that round-trips", () => {
    for (const spec of MESSAGE_SPECS) expect(arbFor(spec.name)).toBeDefined();
  });
});

function messageSpecType(message: WireMessage): number {
  const spec = MESSAGE_SPECS.find((candidate) => candidate.kind === message.type);
  if (spec === undefined) throw new Error(`no spec for ${message.type}`);
  return spec.type;
}

// ---------------------------------------------------------------------------
// Fuzzing: real frames with a valid header, mutated or with random bodies.
// Both generators keep the magic intact on purpose, so every run reaches the
// header/body/JSON stage instead of stopping at "bad magic".
// ---------------------------------------------------------------------------

/** Builds a frame by hand: correct header fields, arbitrary body bytes. */
function frameWith(type: number, seq: number, body: Uint8Array): Uint8Array {
  const out = new Uint8Array(16 + body.length);
  out.set([0x4d, 0x5a, 0x32, 0x00], 0);
  out[4] = 0x02;
  out[5] = type;
  const view = new DataView(out.buffer);
  view.setUint16(6, 0, false);
  view.setUint32(8, seq, false);
  view.setUint32(12, body.length, false);
  out.set(body, 16);
  return out;
}

function feed(bytes: Uint8Array): WireFrame[] {
  const reader = new WireFrameReader();
  const frames = reader.push(bytes);
  expect(reader.bufferedBytes).toBeLessThanOrEqual(16 + 524_288);
  return frames;
}

describe("fuzz: valid header, arbitrary body", () => {
  test("the reader and the decoders only ever answer with a WireError", () => {
    let decoded = 0;

    fc.assert(
      fc.property(
        fc.constantFrom(...MESSAGE_SPECS),
        fc.uint8Array({ maxLength: 64 }),
        fc.integer({ min: 0, max: 0xffffffff }),
        (spec, body, seq) => {
          let frames: WireFrame[];
          try {
            frames = feed(frameWith(spec.type, seq, body));
          } catch (error) {
            // 64 bytes is under every cap, so this can only be a body rule.
            expect(isWireError(error)).toBe(true);
            return;
          }
          for (const frame of frames) {
            expect(frame.flags).toBe(0);
            expect(frame.type).toBe(spec.type);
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
    const valid = encodeWireMessage(
      { type: "op", opId: 1, method: "m", params: { k: 1 }, deadlineMs: 1000 },
      { seq: 0 },
    );
    let reached = 0;

    fc.assert(
      fc.property(
        // Offsets >= 4 leave magic intact; type/flags/seq/bodyLen/body can all change.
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
            expect(frame.flags).toBe(0);
            expect(Number.isInteger(frame.seq)).toBe(true);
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
