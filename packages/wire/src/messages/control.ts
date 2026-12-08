import { isWireCloseCode, WIRE_CLOSE_REASON_MAX_BYTES, type WireCloseCode } from "../close";
import { WireError } from "../errors";
import { utf8ByteLength } from "../json";
import {
  decodeRecordBody,
  encodeMessageValue,
  MAX_U32,
  readFiniteNumber,
  readInteger,
  readOptionalInteger,
  readOptionalValue,
  readString,
} from "./common";
import { MESSAGE_KIND, MESSAGE_MAX_BODY, MESSAGE_TYPE } from "./constants";
import { defineMessage, type MessageSpec } from "./spec";

export interface Ping {
  type: "ping";
  /** Sender clock in ms; any finite non-negative number. */
  ts: number;
  /** Highest inbound seq the sender has consumed; a u32. */
  lastSeq?: number;
}

export interface Pong {
  type: "pong";
  ts: number;
  echo?: unknown;
}

export interface Drain {
  type: "drain";
  deadlineMs: number;
  retryAfterMs?: number;
  reason: string;
}

export interface DrainAck {
  type: "drainAck";
  inFlight: number;
}

/**
 * The close frame. `code` is restricted to `WIRE_CLOSE_CODES`: 1006 means "the
 * transport died without a close handshake" and is never sent. `reason` is
 * capped at 1024 UTF-8 bytes so a farewell cannot be used as a data channel.
 *
 * Step 3 derives the kernel's table from this one
 * (`TunnelCloseCode = WireCloseCode | 1006`) — the codec only knows the codes
 * that are legal on the wire.
 */
export interface Bye {
  type: "bye";
  code: WireCloseCode;
  reason: string;
  retryAfterMs?: number;
  details?: unknown;
}

/** Zero-body kernel frames are explicitly allowed; defaults stand in for the
 * omitted JSON object. */
function isEmpty(body: Uint8Array): boolean {
  return body.length === 0;
}

function decodePing(body: Uint8Array): Ping {
  if (isEmpty(body)) return { type: MESSAGE_KIND.PING, ts: 0 };
  const record = decodeRecordBody(body, "PING");
  const ping: Ping = {
    type: MESSAGE_KIND.PING,
    ts: readFiniteNumber(record, "ts", "ts", { min: 0 }),
  };
  const lastSeq = readOptionalInteger(record, "lastSeq", "lastSeq", { min: 0, max: MAX_U32 });
  if (lastSeq !== undefined) ping.lastSeq = lastSeq;
  return ping;
}

function decodePong(body: Uint8Array): Pong {
  if (isEmpty(body)) return { type: MESSAGE_KIND.PONG, ts: 0 };
  const record = decodeRecordBody(body, "PONG");
  const pong: Pong = {
    type: MESSAGE_KIND.PONG,
    ts: readFiniteNumber(record, "ts", "ts", { min: 0 }),
  };
  if (Object.hasOwn(record, "echo")) pong.echo = readOptionalValue(record, "echo");
  return pong;
}

function decodeDrain(body: Uint8Array): Drain {
  const record = decodeRecordBody(body, "DRAIN");
  const drain: Drain = {
    type: MESSAGE_KIND.DRAIN,
    deadlineMs: readInteger(record, "deadlineMs", "deadlineMs", { min: 1, max: MAX_U32 }),
    reason: readString(record, "reason"),
  };
  const retryAfterMs = readOptionalInteger(record, "retryAfterMs", "retryAfterMs", {
    min: 0,
    max: MAX_U32,
  });
  if (retryAfterMs !== undefined) drain.retryAfterMs = retryAfterMs;
  return drain;
}

function decodeDrainAck(body: Uint8Array): DrainAck {
  const record = decodeRecordBody(body, "DRAIN_ACK");
  return {
    type: MESSAGE_KIND.DRAIN_ACK,
    inFlight: readInteger(record, "inFlight", "inFlight", { min: 0, max: MAX_U32 }),
  };
}

function decodeBye(body: Uint8Array): Bye {
  const record = decodeRecordBody(body, "BYE");
  const code = readInteger(record, "code");
  if (!isWireCloseCode(code)) {
    throw new WireError("bad_schema", `code ${code} is not a wire close code`, false, {
      path: "code",
      value: code,
    });
  }
  const reason = readString(record, "reason");
  const reasonBytes = utf8ByteLength(reason);
  if (reasonBytes > WIRE_CLOSE_REASON_MAX_BYTES) {
    throw new WireError("bad_schema", "bye reason exceeds the byte limit", false, {
      path: "reason",
      bytes: reasonBytes,
      limit: WIRE_CLOSE_REASON_MAX_BYTES,
    });
  }
  const bye: Bye = { type: MESSAGE_KIND.BYE, code, reason };
  const retryAfterMs = readOptionalInteger(record, "retryAfterMs", "retryAfterMs", {
    min: 0,
    max: MAX_U32,
  });
  if (retryAfterMs !== undefined) bye.retryAfterMs = retryAfterMs;
  if (Object.hasOwn(record, "details")) bye.details = readOptionalValue(record, "details");
  return bye;
}

export const pingSpec: MessageSpec<Ping> = defineMessage({
  type: MESSAGE_TYPE.PING,
  kind: MESSAGE_KIND.PING,
  name: "PING",
  plane: "kernel",
  maxBody: MESSAGE_MAX_BODY.PING,
  optional: false,
  decode: decodePing,
  encode: encodeMessageValue,
});

export const pongSpec: MessageSpec<Pong> = defineMessage({
  type: MESSAGE_TYPE.PONG,
  kind: MESSAGE_KIND.PONG,
  name: "PONG",
  plane: "kernel",
  maxBody: MESSAGE_MAX_BODY.PONG,
  optional: false,
  decode: decodePong,
  encode: encodeMessageValue,
});

export const drainSpec: MessageSpec<Drain> = defineMessage({
  type: MESSAGE_TYPE.DRAIN,
  kind: MESSAGE_KIND.DRAIN,
  name: "DRAIN",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.DRAIN,
  optional: false,
  decode: decodeDrain,
  encode: encodeMessageValue,
});

export const drainAckSpec: MessageSpec<DrainAck> = defineMessage({
  type: MESSAGE_TYPE.DRAIN_ACK,
  kind: MESSAGE_KIND.DRAIN_ACK,
  name: "DRAIN_ACK",
  plane: "domain",
  maxBody: MESSAGE_MAX_BODY.DRAIN_ACK,
  optional: false,
  decode: decodeDrainAck,
  encode: encodeMessageValue,
});

export const byeSpec: MessageSpec<Bye> = defineMessage({
  type: MESSAGE_TYPE.BYE,
  kind: MESSAGE_KIND.BYE,
  name: "BYE",
  plane: "kernel",
  maxBody: MESSAGE_MAX_BODY.BYE,
  optional: false,
  decode: decodeBye,
  encode: encodeMessageValue,
});
