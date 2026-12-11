/**
 * Close codes that may legitimately travel inside a `bye` frame.
 *
 * The table lives here, in the codec, because `@muzzle/wire` must not import
 * the kernel. `@muzzle/tunnel` derives its own `TunnelCloseCode` from it
 * (`TunnelCloseCode = WireCloseCode | 1006`, Step 3): 1006 means "the transport
 * died without a close handshake" and by definition never goes on the wire.
 *
 * 1000-1011 follow RFC 6455 semantics, 4401-4410 are the Muzzle application
 * codes (RFC 6455 reserves 4000-4999 for applications).
 */
export const WIRE_CLOSE_CODES = Object.freeze([
  1000, // normal closure
  1001, // going away
  1002, // protocol error
  1009, // message too big
  1011, // internal error
  4401, // invalid certificate
  4402, // untrusted server (client-side)
  4403, // revoked
  4408, // handshake or heartbeat timeout
  4409, // session conflict
  4410, // superseded by a newer connection
] as const);

export type WireCloseCode = (typeof WIRE_CLOSE_CODES)[number];

const WIRE_CLOSE_CODE_SET: ReadonlySet<number> = new Set<number>(WIRE_CLOSE_CODES);

/** True when `value` is a close code that may be sent on the wire. 1006 is not. */
export function isWireCloseCode(value: unknown): value is WireCloseCode {
  return typeof value === "number" && WIRE_CLOSE_CODE_SET.has(value);
}

/**
 * Cap on `bye.reason` as encoded: 1024 UTF-8 bytes. Counted in bytes rather
 * than code units so a multi-byte reason cannot grow past the cap, and small
 * enough that a full `bye` body stays well under its 2 KiB `maxBody`.
 */
export const WIRE_CLOSE_REASON_MAX_BYTES = 1024;
