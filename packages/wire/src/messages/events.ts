import { decodeRecordBody, encodeMessageValue, readInteger, readString, readValue } from "./common";
import { MESSAGE_KIND, MESSAGE_MAX_BODY, MESSAGE_TYPE } from "./constants";
import { defineMessage, type MessageSpec } from "./spec";

export interface Event {
  type: "event";
  eventId: number;
  kind: string;
  payload: unknown;
}

export interface EventAck {
  type: "eventAck";
  eventId: number;
}

function decodeEvent(body: Uint8Array): Event {
  const record = decodeRecordBody(body, "EVENT");
  return {
    type: MESSAGE_KIND.EVENT,
    eventId: readInteger(record, "eventId", "eventId", { min: 1, max: 0x7fffffff }),
    kind: readString(record, "kind"),
    payload: readValue(record, "payload"),
  };
}

function decodeEventAck(body: Uint8Array): EventAck {
  const record = decodeRecordBody(body, "EVENT_ACK");
  return {
    type: MESSAGE_KIND.EVENT_ACK,
    eventId: readInteger(record, "eventId", "eventId", { min: 1, max: 0x7fffffff }),
  };
}

export const eventSpec: MessageSpec<Event> = defineMessage({
  type: MESSAGE_TYPE.EVENT,
  kind: MESSAGE_KIND.EVENT,
  name: "EVENT",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.EVENT,
  optional: false,
  decode: decodeEvent,
  encode: encodeMessageValue,
});

export const eventAckSpec: MessageSpec<EventAck> = defineMessage({
  type: MESSAGE_TYPE.EVENT_ACK,
  kind: MESSAGE_KIND.EVENT_ACK,
  name: "EVENT_ACK",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.EVENT_ACK,
  optional: false,
  decode: decodeEventAck,
  encode: encodeMessageValue,
});
