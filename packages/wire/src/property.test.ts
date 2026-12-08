import { describe, expect, test } from "bun:test";
import * as fc from "fast-check";
import {
  decodeMessage,
  encodeMessage,
  isWireError,
  MESSAGE_SPECS,
  WireError,
  type WireFrame,
  WireFrameReader,
} from "./index";
import type { MessageSpec } from "./messages/spec";

// ---------------------------------------------------------------------------
// Arbitraries: one per registered spec, generating valid message values.
// ---------------------------------------------------------------------------

const arbString = fc.string({ maxLength: 64 });
const arbJson = fc.jsonValue({ maxDepth: 4 });

const arbByName: Record<string, fc.Arbitrary<unknown>> = {
  HELLO: fc.record({
    min: fc.integer({ min: 1, max: 0xffff }),
    max: fc.integer({ min: 1, max: 0xffff }),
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
    version: fc.integer({ min: 1 }),
    sessionId: arbString,
    serverNonce: arbString,
    heartbeatMs: fc.integer({ min: 1 }),
    ackEvery: fc.integer({ min: 1 }),
    trustEpoch: fc.integer({ min: 0 }),
    resume: fc.boolean(),
    limits: fc.record({
      maxBody: fc.integer({ min: 0 }),
      maxInflight: fc.integer({ min: 1 }),
      opsPerWindow: fc.integer({ min: 1 }),
      windowMs: fc.integer({ min: 1 }),
      sendWindowBytes: fc.integer({ min: 0 }),
      eventWindow: fc.integer({ min: 0 }),
    }),
    capabilities: fc.array(arbString, { maxLength: 8 }),
    serverTime: arbString,
  }),
  ATTEST: fc.record({
    pins: fc.array(arbString, { maxLength: 8 }),
    posture: fc.dictionary(arbString, arbJson),
    binaryVersion: arbString,
  }),
  READY: fc.record({
    capabilities: fc.array(arbString, { maxLength: 8 }),
    sudoEnabled: fc.boolean(),
    expiresAt: arbString,
  }),
  OP: fc.record({
    opId: fc.integer({ min: 1, max: 0x7fffffff }),
    method: arbString,
    params: arbJson,
    deadlineMs: fc.integer({ min: 1 }),
  }),
  RESULT: fc.record({
    opId: fc.integer({ min: 1, max: 0x7fffffff }),
    result: arbJson,
    durationMs: fc.double({ min: 0, noNaN: true }).filter((x) => !Object.is(x, -0)),
  }),
  ERROR: fc.record({
    opId: fc.oneof(fc.constant(null), fc.integer({ min: 0, max: 0x7fffffff })),
    code: arbString,
    message: arbString,
    retryable: fc.boolean(),
  }),
  EVENT: fc.record({
    eventId: fc.integer({ min: 1, max: 0x7fffffff }),
    kind: arbString,
    payload: arbJson,
  }),
  EVENT_ACK: fc.record({ eventId: fc.integer({ min: 1, max: 0x7fffffff }) }),
  PING: fc.record({ ts: fc.double({ noNaN: true }).filter((x) => !Object.is(x, -0)) }),
  PONG: fc.record({
    ts: fc.double({ noNaN: true }).filter((x) => !Object.is(x, -0)),
    echo: fc.option(arbJson, { nil: undefined }),
  }),
  DRAIN: fc.record({
    deadlineMs: fc.integer({ min: 1 }),
    reason: arbString,
    retryAfterMs: fc.option(fc.integer({ min: 0 }), { nil: undefined }),
  }),
  DRAIN_ACK: fc.record({ inFlight: fc.integer({ min: 0 }) }),
  ENROLL: fc.record({
    token: arbString,
    certPem: arbString,
    instanceId: arbString,
    hostname: arbString,
  }),
  ENROLL_RESULT: fc.record({
    agentId: arbString,
    tenantId: arbString,
    pins: fc.array(arbString, { maxLength: 8 }),
    epoch: fc.integer({ min: 0 }),
  }),
  RENEW: fc.record({ newCertPem: arbString, nonce: arbString }),
  CERT_NEXT: fc.record({ notAfter: arbString, overlapUntil: arbString }),
  BYE: fc.record({
    code: fc.integer({ min: 0, max: 0xffff }),
    reason: arbString,
    retryAfterMs: fc.option(fc.integer({ min: 0 }), { nil: undefined }),
  }),
};

function arbFor(name: string): fc.Arbitrary<unknown> {
  const arb = arbByName[name];
  if (arb === undefined) throw new Error(`no arbitrary for ${name}`);
  return arb;
}

describe("property: encode → decode round-trip", () => {
  test("a random valid message survives encode→reader→decode unchanged", () => {
    const specArb = fc.constantFrom(...MESSAGE_SPECS);
    fc.assert(
      fc.property(
        fc
          .tuple(specArb, fc.integer({ min: 0, max: 0xffffffff }))
          .chain(([spec, seq]) => arbFor(spec.name).map((value) => ({ spec, seq, value }))),
        ({ spec, seq, value }) => {
          const bytes = encodeMessage(spec as MessageSpec<unknown>, value, { seq });
          const frames = new WireFrameReader().push(bytes);
          expect(frames.length).toBe(1);
          expect(frames[0]?.seq).toBe(seq);
          expect(decodeMessage(spec as MessageSpec<unknown>, frames[0] as WireFrame)).toEqual(
            value,
          );
        },
      ),
      { numRuns: 200 },
    );
  });
});

describe("property: random bytes never hang or emit garbage", () => {
  test("reader either yields well-formed frames or throws WireError", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 512 }), (bytes) => {
        const reader = new WireFrameReader();
        try {
          // Feed in random small chunks to exercise partial-buffer paths.
          let i = 0;
          while (i < bytes.length) {
            const size = 1 + ((bytes[i] ?? 0) % 7);
            const frames = reader.push(bytes.subarray(i, Math.min(i + size, bytes.length)));
            for (const frame of frames) {
              // Structural invariants of anything the reader emits.
              expect(frame.type).toBeGreaterThanOrEqual(0);
              expect(frame.type).toBeLessThanOrEqual(0xff);
              expect(frame.flags).toBe(0);
              expect(Number.isInteger(frame.seq)).toBe(true);
              expect(frame.body.length).toBeLessThanOrEqual(524_288);
            }
            i += size;
          }
        } catch (error) {
          // The only acceptable failure mode is a WireError.
          expect(isWireError(error)).toBe(true);
        }
      }),
      { numRuns: 300 },
    );
  });

  test("random bytes never make the reader buffer without bound on garbage", () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 16, maxLength: 256 }), (bytes) => {
        const reader = new WireFrameReader();
        try {
          reader.push(bytes);
        } catch (error) {
          expect(error).toBeInstanceOf(WireError);
        }
        // After a hard failure or a clean pass, buffered bytes stay bounded by
        // one header plus at most one in-flight body.
        expect(reader.bufferedBytes).toBeLessThanOrEqual(16 + 524_288);
      }),
      { numRuns: 300 },
    );
  });
});
