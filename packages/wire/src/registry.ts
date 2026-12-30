import { Bye, Drain, DrainAck, Ping, Pong } from "./messages/control";
import { messageFor } from "./messages/decorate";
import { CertNext, Enroll, EnrollResult, Renew } from "./messages/enrollment";
import type { BaseWireMessage, MessageEntry } from "./messages/entry";
import { Event, EventAck } from "./messages/events";
import { Attest, Hello, Ready, Welcome } from "./messages/handshake";
import { ErrorMessage, Op, OpCancel, OpResult } from "./messages/ops";

/**
 * Static registry of every assigned v2 type, in numeric order. Reserved ids
 * (`ack` 0x32, `window` 0x33, `rotate` 0x54) have no entry and are NOT here:
 * they arrive as unknown critical types. Unknown types are handled by the
 * frame reader (critical -> `unknown_type`, optional range -> skip).
 *
 * Each message class owns its entry: `@WireMessage` records the class's
 * identity at class-definition time, and `messageFor` compiles the schema
 * exactly once, here. The list below is the single place that says which
 * classes are registered.
 */
const MESSAGE_CLASSES: readonly (new () => BaseWireMessage)[] = [
  Hello,
  Welcome,
  Attest,
  Ready,
  Op,
  OpResult,
  OpCancel,
  ErrorMessage,
  Event,
  EventAck,
  Ping,
  Pong,
  Drain,
  DrainAck,
  Enroll,
  EnrollResult,
  Renew,
  CertNext,
  Bye,
];

/** Every registry entry, sorted by type byte. */
export const MESSAGE_ENTRIES: readonly MessageEntry[] = Object.freeze(
  MESSAGE_CLASSES.map(messageFor).sort((a, b) => a.type - b.type),
);

const ENTRIES_BY_TYPE = new Map<number, MessageEntry>();
for (const entry of MESSAGE_ENTRIES) {
  const clash = ENTRIES_BY_TYPE.get(entry.type);
  if (clash !== undefined) {
    throw new Error(
      `duplicate message type 0x${entry.type.toString(16)}: ${clash.name} and ${entry.name}`,
    );
  }
  ENTRIES_BY_TYPE.set(entry.type, entry);
}

/** Registry entry for a header type byte, or `undefined` if the id is unassigned. */
export function getMessageEntry(type: number): MessageEntry | undefined {
  return ENTRIES_BY_TYPE.get(type);
}
