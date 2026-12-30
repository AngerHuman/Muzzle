/**
 * Assigned v2 message type bytes (kernel-view contract). A numeric enum, so
 * the discriminant a message carries in memory IS the header byte: no string
 * mirror, no second table. The reverse mapping (`MESSAGE_TYPE[0x30]`) names
 * the types in errors and registry logs.
 */
export enum MESSAGE_TYPE {
  HELLO = 0x01,
  WELCOME = 0x02,
  ATTEST = 0x03,
  READY = 0x04,

  OP = 0x10,
  RESULT = 0x11,
  ERROR = 0x12,

  EVENT = 0x20,
  EVENT_ACK = 0x21,

  PING = 0x30,
  PONG = 0x31,
  ACK = 0x32,
  WINDOW = 0x33,

  DRAIN = 0x40,
  DRAIN_ACK = 0x41,

  ENROLL = 0x50,
  ENROLL_RESULT = 0x51,
  RENEW = 0x52,
  CERT_NEXT = 0x53,
  ROTATE = 0x54,

  BYE = 0x7f,

  /**
   * OP_CANCEL (T21, 0.10.6): cancels one in-flight op. Deliberately in the
   * OPTIONAL extension range (>= 0x80): a peer that does not know the type
   * SKIPS the frame instead of hitting the unknown-critical tunnel kill —
   * but it still spends the unknown-frame budget, so senders must gate on
   * the advertised `op_cancel.v1` capability and never send it to a peer
   * that did not advertise it (mixed-fleet 0.10.x safety).
   */
  OP_CANCEL = 0x81,
}

// Ids that are taken but have no v2 message and are NOT in the registry:
// `ack` (0x32), `window` (0x33), `rotate` (0x54). An inbound frame with one of
// these ids is an unknown critical type.

/** Largest value of a u32 field (durations, counters, epochs). */
export const MAX_U32 = 0xffffffff;

/** Largest op/event id: the 2^31-1 window the exclave shares with the hosts. */
export const MAX_OP_ID = 0x7fffffff;

/**
 * Largest delay a setTimeout-style timer may schedule: Node/Bun clamp larger
 * values to 1 ms with a TimeoutOverflowWarning, so re-arm loops bound their
 * delay by this. `@muzzle/protocol/vocabulary` owns the same value as
 * MAX_TIMER_DELAY_MS (= MAX_INT31); this package must stay dependency-free,
 * so the contract test (server/test/wire-constants-contract.test.ts) pins the
 * two owners to the same number instead.
 */
export const MAX_TIMER_DELAY_MS = 0x7fffffff;

/** Optional extension range: unknown types here are skipped, not fatal. */
export const OPTIONAL_TYPE_MIN = 0x80;
