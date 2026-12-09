/** Assigned v2 message type bytes (kernel-view contract). */
export const MESSAGE_TYPE = {
  HELLO: 0x01,
  WELCOME: 0x02,
  ATTEST: 0x03,
  READY: 0x04,

  OP: 0x10,
  RESULT: 0x11,
  ERROR: 0x12,

  EVENT: 0x20,
  EVENT_ACK: 0x21,

  PING: 0x30,
  PONG: 0x31,
  ACK: 0x32,
  WINDOW: 0x33,

  DRAIN: 0x40,
  DRAIN_ACK: 0x41,

  ENROLL: 0x50,
  ENROLL_RESULT: 0x51,
  RENEW: 0x52,
  CERT_NEXT: 0x53,
  ROTATE: 0x54,

  BYE: 0x7f,
} as const;

export type MessageType = (typeof MESSAGE_TYPE)[keyof typeof MESSAGE_TYPE];

/**
 * The string discriminant of every message. It lives in the header on the
 * wire (the `type` byte) and in the typed value in memory; the encoded JSON
 * body never carries it, so header and body cannot disagree.
 */
export const MESSAGE_KIND = {
  HELLO: "hello",
  WELCOME: "welcome",
  ATTEST: "attest",
  READY: "ready",

  OP: "op",
  RESULT: "result",
  ERROR: "error",

  EVENT: "event",
  EVENT_ACK: "eventAck",

  PING: "ping",
  PONG: "pong",

  DRAIN: "drain",
  DRAIN_ACK: "drainAck",

  ENROLL: "enroll",
  ENROLL_RESULT: "enrollResult",
  RENEW: "renew",
  CERT_NEXT: "certNext",

  BYE: "bye",
} as const;

export type MessageKind = (typeof MESSAGE_KIND)[keyof typeof MESSAGE_KIND];

/**
 * Ids that are taken but have no v2 message and are NOT in the registry:
 * `ack` (0x32), `window` (0x33), `rotate` (0x54) are reserved for a future
 * step. An inbound frame with one of these ids is an unknown critical type.
 */
export const RESERVED_TYPES: ReadonlySet<number> = new Set([
  MESSAGE_TYPE.ACK,
  MESSAGE_TYPE.WINDOW,
  MESSAGE_TYPE.ROTATE,
]);

/** Largest value of a u32 field (durations, counters, epochs). */
export const MAX_U32 = 0xffffffff;

/** Largest op/event id: the 2^31-1 window the exclave shares with the hosts. */
export const MAX_OP_ID = 0x7fffffff;

const KiB = 1024;

/** Per-type `maxBody` from the registry table. Reserved ids have no entry. */
export const MESSAGE_MAX_BODY = {
  HELLO: 8 * KiB,
  WELCOME: 8 * KiB,
  ATTEST: 16 * KiB,
  READY: 4 * KiB,

  OP: 128 * KiB,
  RESULT: 128 * KiB,
  ERROR: 16 * KiB,

  EVENT: 8 * KiB,
  EVENT_ACK: 1 * KiB,

  PING: 1 * KiB,
  PONG: 1 * KiB,

  DRAIN: 2 * KiB,
  DRAIN_ACK: 1 * KiB,

  ENROLL: 16 * KiB,
  ENROLL_RESULT: 8 * KiB,
  RENEW: 16 * KiB,
  CERT_NEXT: 8 * KiB,

  BYE: 2 * KiB,
} as const;

/** Types for which an empty body is legal. `bye` and all domain messages
 * require a body even though they are kernel-adjacent. */
export const EMPTY_BODY_TYPES: ReadonlySet<number> = new Set([
  MESSAGE_TYPE.PING,
  MESSAGE_TYPE.PONG,
]);

/** Optional extension range: unknown types here are skipped, not fatal. */
export const OPTIONAL_TYPE_MIN = 0x80;
