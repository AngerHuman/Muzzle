/**
 * Focused contract test for the e2e wire client's typed message path
 * (e2e/browser/wire.ts, F27).
 *
 * The full handshake itself is exercised by e2e/browser.e2e.ts against the
 * live compose stack (the heavy docker suite, run via
 * `bun run test:e2e:browser`). This hermetic test pins the property that
 * suite relies on: the positive wire path uses the PRODUCTION message
 * classes and guards — every message wire.ts sends is built with
 * Hello.build / Attest.build / Op.build / DrainAck.build / EventAck.build,
 * encodes through the production codec and decodes back into the same
 * production class, and the exported instanceof guards (isWelcome /
 * isReady / isOpAnswer) discriminate decoded messages without any
 * `(m as { ... })` casts. Deliberate negative wire fixtures stay in
 * browser.e2e.ts and are intentionally not covered here.
 */
import { describe, expect, test } from "bun:test";
import {
  Attest,
  DrainAck,
  decodeFrame,
  ErrorMessage,
  EventAck,
  encodeWireMessage,
  Hello,
  Op,
  OpResult,
  Ready,
  Welcome,
  WireFrameReader,
  type WireMessage,
} from "@muzzle/wire";
import { isOpAnswer, isReady, isWelcome } from "./wire";

/** Encodes a message and decodes the single frame back (production codec). */
function roundTrip(message: WireMessage): WireMessage {
  const frames = new WireFrameReader().push(encodeWireMessage(message));
  expect(frames).toHaveLength(1);
  const frame = frames[0];
  if (frame === undefined) throw new Error("no frame");
  return decodeFrame(frame);
}

/** The exact HELLO field set e2e/browser/wire.ts sends at connect time. */
function e2eHelloFields(): Omit<Hello, "type"> {
  return {
    tenant: "browser-e2e",
    agentId: "browser-e2e-driver",
    instanceId: crypto.randomUUID(),
    bootId: crypto.randomUUID(),
    nonce: crypto.randomUUID(),
    resume: null,
    capabilities: ["browser_direct_media_v1"],
    clientTime: new Date().toISOString(),
  };
}

describe("e2e wire client positive path uses production message classes (F27)", () => {
  test("the HELLO/ATTEST/OP/DRAIN_ACK/EVENT_ACK builders produce production instances", () => {
    const hello = Hello.build(e2eHelloFields());
    const attest = Attest.build({ pins: [], posture: {}, binaryVersion: "0.9.8" });
    const op = Op.build({ opId: 1, method: "browser.open", params: {}, deadlineMs: 60_000 });
    const drainAck = DrainAck.build({ inFlight: 0 });
    const eventAck = EventAck.build({ eventId: 7 });

    expect(hello).toBeInstanceOf(Hello);
    expect(attest).toBeInstanceOf(Attest);
    expect(op).toBeInstanceOf(Op);
    expect(drainAck).toBeInstanceOf(DrainAck);
    expect(eventAck).toBeInstanceOf(EventAck);
  });

  test("every built message round-trips through the production codec into its own class", () => {
    const cases: readonly [WireMessage, new () => WireMessage][] = [
      [Hello.build(e2eHelloFields()), Hello],
      [Attest.build({ pins: [], posture: {}, binaryVersion: "0.9.8" }), Attest],
      [Op.build({ opId: 1, method: "browser.open", params: {}, deadlineMs: 60_000 }), Op],
      [DrainAck.build({ inFlight: 0 }), DrainAck],
      [EventAck.build({ eventId: 7 }), EventAck],
    ];
    for (const [message, Ctor] of cases) {
      const decoded = roundTrip(message);
      expect(decoded).toBeInstanceOf(Ctor);
      expect(decoded).toEqual(message);
    }
  });

  test("the typed guards accept decoded production messages and reject other types", () => {
    const welcome = roundTrip(
      Welcome.build({
        sessionId: "s",
        serverNonce: "sn",
        heartbeatMs: 15_000,
        ackEvery: 8,
        trustEpoch: 0,
        resume: false,
        limits: {
          maxBody: 524_288,
          maxInflight: 16,
          opsPerWindow: 8,
          windowMs: 1000,
          sendWindowBytes: 65_536,
          eventWindow: 64,
        },
        capabilities: ["browser.open"],
        serverTime: "now",
      }),
    );
    expect(isWelcome(welcome)).toBe(true);
    expect(isReady(welcome)).toBe(false);
    expect(isOpAnswer(welcome)).toBe(false);

    const ready = roundTrip(
      Ready.build({ capabilities: [], sudoEnabled: false, expiresAt: "later" }),
    );
    expect(isReady(ready)).toBe(true);
    expect(isWelcome(ready)).toBe(false);

    const opResult = roundTrip(OpResult.build({ opId: 1, result: { ok: true }, durationMs: 1 }));
    expect(isOpAnswer(opResult)).toBe(true);
    if (isOpAnswer(opResult)) {
      expect(opResult.opId).toBe(1);
    }

    const error = roundTrip(
      ErrorMessage.build({ opId: 1, code: "bad_request", message: "m", retryable: false }),
    );
    expect(isOpAnswer(error)).toBe(true);

    // A HELLO is none of the answer guards — no cast needed to prove it.
    const hello = roundTrip(Hello.build(e2eHelloFields()));
    expect(isWelcome(hello)).toBe(false);
    expect(isReady(hello)).toBe(false);
    expect(isOpAnswer(hello)).toBe(false);
  });
});
