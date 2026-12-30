import { describe, expect, test } from "bun:test";
import {
  Attest,
  type BaseWireMessage,
  Bye,
  CertNext,
  Drain,
  DrainAck,
  Enroll,
  EnrollResult,
  ErrorMessage,
  Event,
  EventAck,
  getMessageEntry,
  Hello,
  MESSAGE_ENTRIES,
  MESSAGE_TYPE,
  Op,
  OpCancel,
  OpResult,
  Ping,
  Pong,
  Ready,
  Renew,
  Welcome,
} from "../index";

/**
 * The class → byte table from the design doc. A round-trip cannot catch a
 * swap between two classes — a message that is secretly a `Pong` still
 * round-trips as a `Pong` — so this is the only test that pins each class to
 * its own byte, and the only place the two directions (class → byte, registry
 * → class) are checked together.
 */
const TABLE: readonly [new () => BaseWireMessage, MESSAGE_TYPE, number][] = [
  [Hello, MESSAGE_TYPE.HELLO, 0x01],
  [Welcome, MESSAGE_TYPE.WELCOME, 0x02],
  [Attest, MESSAGE_TYPE.ATTEST, 0x03],
  [Ready, MESSAGE_TYPE.READY, 0x04],
  [Op, MESSAGE_TYPE.OP, 0x10],
  [OpResult, MESSAGE_TYPE.RESULT, 0x11],
  [ErrorMessage, MESSAGE_TYPE.ERROR, 0x12],
  [Event, MESSAGE_TYPE.EVENT, 0x20],
  [EventAck, MESSAGE_TYPE.EVENT_ACK, 0x21],
  [Ping, MESSAGE_TYPE.PING, 0x30],
  [Pong, MESSAGE_TYPE.PONG, 0x31],
  [Drain, MESSAGE_TYPE.DRAIN, 0x40],
  [DrainAck, MESSAGE_TYPE.DRAIN_ACK, 0x41],
  [Enroll, MESSAGE_TYPE.ENROLL, 0x50],
  [EnrollResult, MESSAGE_TYPE.ENROLL_RESULT, 0x51],
  [Renew, MESSAGE_TYPE.RENEW, 0x52],
  [CertNext, MESSAGE_TYPE.CERT_NEXT, 0x53],
  [Bye, MESSAGE_TYPE.BYE, 0x7f],
  [OpCancel, MESSAGE_TYPE.OP_CANCEL, 0x81],
];

describe("message identity", () => {
  test("every message class carries exactly its assigned type byte", () => {
    expect(TABLE.length).toBe(19);
    for (const [DtoClass, member, byte] of TABLE) {
      // The instance discriminant is the contract: the codec dispatches on it
      // and the decorator records it, so an instance must carry the byte.
      expect(new DtoClass().type).toBe(member);
      expect(member).toBe(byte);
      // The enum names the byte in the other direction.
      expect(MESSAGE_TYPE[byte]).toBe(MESSAGE_TYPE[member]);
      expect(MESSAGE_TYPE[byte]).toBeDefined();
    }
  });

  test("all 19 type bytes are unique", () => {
    const bytes = TABLE.map(([, , byte]) => byte);
    expect(new Set(bytes).size).toBe(19);
    // No two classes share an enum member either.
    expect(new Set(TABLE.map(([, member]) => member)).size).toBe(19);
  });

  test("the registry maps each class's byte to an entry of that type", () => {
    for (const [DtoClass, , byte] of TABLE) {
      const entry = getMessageEntry(new DtoClass().type);
      expect(entry?.type).toBe(byte);
    }
  });

  test("the registry contains exactly the 19 table classes", () => {
    expect(MESSAGE_ENTRIES.length).toBe(19);
    for (const entry of MESSAGE_ENTRIES) {
      const row = TABLE.find(([, , byte]) => byte === entry.type);
      expect(row).toBeDefined();
    }
  });
});
