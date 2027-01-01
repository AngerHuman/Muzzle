import { describe, expect, test } from "bun:test";
import { decodeFirst } from "../../test/test-helpers";
import {
  Attest,
  DrainAck,
  ErrorMessage,
  EventAck,
  encodeWireMessage,
  getMessageEntry,
  Hello,
  MESSAGE_TYPE,
  Op,
  Welcome,
  WireFrameReader,
  type WireMessage,
  WireMessageBase,
} from "../index";

/**
 * `WireMessageBase.build` and `decodeFrame` must agree: both produce real
 * instances of the decorated classes, so `instanceof` holds in both
 * directions and the decorators stay the only source of truth.
 */

/** A valid HELLO field set (everything but the discriminant `build` owns). */
function helloFields(): Omit<Hello, "type"> {
  return {
    tenant: "t",
    agentId: "a",
    instanceId: "i",
    bootId: "b",
    nonce: "n",
    resume: null,
    capabilities: ["x"],
    clientTime: "now",
  };
}

/** Encodes a message and decodes the single frame back. */
function roundTrip(message: WireMessage): WireMessage {
  return decodeFirst(new WireFrameReader().push(encodeWireMessage(message)));
}

describe("WireMessageBase.build", () => {
  test("build returns an instance of the class and of the base", () => {
    const hello = Hello.build(helloFields());
    expect(hello).toBeInstanceOf(Hello);
    expect(hello).toBeInstanceOf(WireMessageBase);
    // The discriminant comes from the class's own initializer, never the caller.
    expect(hello.type).toBe(MESSAGE_TYPE.HELLO);
  });

  test("the literal discriminant is preserved, not widened to MESSAGE_TYPE", () => {
    const hello = Hello.build(helloFields());
    // Compile-time check: `MESSAGE_TYPE.HELLO` as a type annotation only
    // accepts the literal, so an assignment here pins the narrowed type.
    const discriminant: MESSAGE_TYPE.HELLO = hello.type;
    expect(discriminant).toBe(MESSAGE_TYPE.HELLO);
  });

  test("a built message passes validation and round-trips into its own class", () => {
    const hello = Hello.build(helloFields());
    const decoded = roundTrip(hello);
    expect(decoded).toBeInstanceOf(Hello);
    expect(decoded).toEqual(hello);
  });

  test("build and a plain literal encode to the same bytes", () => {
    const built = ErrorMessage.build({
      opId: null,
      code: "c",
      message: "m",
      retryable: false,
    });
    const literal: WireMessage = {
      type: MESSAGE_TYPE.ERROR,
      opId: null,
      code: "c",
      message: "m",
      retryable: false,
    };
    expect(encodeWireMessage(built)).toEqual(encodeWireMessage(literal));
  });

  test("decoded messages are instances for every class checked here", () => {
    const cases: readonly [WireMessage, new () => WireMessageBase][] = [
      [
        Welcome.build({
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
        }),
        Welcome,
      ],
      [ErrorMessage.build({ opId: 0, code: "c", message: "m", retryable: true }), ErrorMessage],
      [EventAck.build({ eventId: 7 }), EventAck],
      // F27: the exact builders the e2e wire client (e2e/browser/wire.ts)
      // uses on its positive path — each must round-trip into its own class.
      [Hello.build(helloFields()), Hello],
      [Attest.build({ pins: [], posture: {}, binaryVersion: "0.9.8" }), Attest],
      [Op.build({ opId: 1, method: "browser.open", params: {}, deadlineMs: 60_000 }), Op],
      [DrainAck.build({ inFlight: 0 }), DrainAck],
    ];
    for (const [message, Ctor] of cases) {
      expect(message).toBeInstanceOf(Ctor);
      expect(roundTrip(message)).toBeInstanceOf(Ctor);
    }
  });

  test("the registry entry carries the class it was compiled from", () => {
    expect(getMessageEntry(MESSAGE_TYPE.HELLO)?.ctor).toBe(Hello);
    expect(getMessageEntry(MESSAGE_TYPE.ERROR)?.ctor).toBe(ErrorMessage);
    expect(getMessageEntry(MESSAGE_TYPE.EVENT_ACK)?.ctor).toBe(EventAck);
    expect(getMessageEntry(MESSAGE_TYPE.WELCOME)?.ctor).toBe(Welcome);
  });
});
