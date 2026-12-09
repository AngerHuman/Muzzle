import type { MessageKind } from "./messages/constants";
import { byeEntry, drainAckEntry, drainEntry, pingEntry, pongEntry } from "./messages/control";
import { certNextEntry, enrollEntry, enrollResultEntry, renewEntry } from "./messages/enrollment";
import type { MessageEntry } from "./messages/entry";
import { eventAckEntry, eventEntry } from "./messages/events";
import { attestEntry, helloEntry, readyEntry, welcomeEntry } from "./messages/handshake";
import { errorEntry, opEntry, resultEntry } from "./messages/ops";
import type { WireMessageType } from "./messages/union";

/**
 * Static registry of every assigned v2 type, in numeric order. Reserved ids
 * (`ack` 0x32, `window` 0x33, `rotate` 0x54) have no entry and are NOT here:
 * they arrive as unknown critical types. Unknown types are handled by the
 * frame reader (critical -> `unknown_type`, optional range -> skip).
 *
 * Each entry owns a DTO whose decorators are the schema; the compiled
 * validator is built once, here, when the table is created.
 */
export const MESSAGE_ENTRIES: readonly MessageEntry[] = Object.freeze([
  helloEntry,
  welcomeEntry,
  attestEntry,
  readyEntry,
  opEntry,
  resultEntry,
  errorEntry,
  eventEntry,
  eventAckEntry,
  pingEntry,
  pongEntry,
  drainEntry,
  drainAckEntry,
  enrollEntry,
  enrollResultEntry,
  renewEntry,
  certNextEntry,
  byeEntry,
]);

const ENTRIES_BY_TYPE = new Map<number, MessageEntry>(
  MESSAGE_ENTRIES.map((entry) => [entry.type, entry]),
);

const ENTRIES_BY_NAME = new Map<string, MessageEntry>(
  MESSAGE_ENTRIES.map((entry) => [entry.name, entry]),
);

const ENTRIES_BY_KIND = new Map<MessageKind, MessageEntry>(
  MESSAGE_ENTRIES.map((entry) => [entry.kind, entry]),
);

/** Registry entry for a header type byte, or `undefined` if the id is unassigned. */
export function getMessageEntry(type: number): MessageEntry | undefined {
  return ENTRIES_BY_TYPE.get(type);
}

export function getMessageEntryByName(name: string): MessageEntry | undefined {
  return ENTRIES_BY_NAME.get(name);
}

/**
 * Registry entry for a message discriminant. Every `WireMessageType` has one:
 * the key type here is the same literal union the messages carry.
 */
export function findMessageEntryByKind(kind: WireMessageType): MessageEntry | undefined {
  return ENTRIES_BY_KIND.get(kind);
}
