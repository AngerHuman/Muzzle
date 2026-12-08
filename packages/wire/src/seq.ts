import { WireError } from "./errors";

/**
 * Sequence numbers are u32, 0-based, with a natural wrap. `0` is a valid frame
 * number, not a sentinel: "no frame yet" is `undefined`, not `0`.
 */

/** True when `seq` is a valid u32 frame number; `0` is allowed. */
export function isValidSeq(seq: unknown): seq is number {
  return typeof seq === "number" && Number.isSafeInteger(seq) && seq >= 0 && seq <= 0xffffffff;
}

function assertValidSeq(seq: number): void {
  if (!isValidSeq(seq)) {
    throw new WireError("bad_seq", `seq must be a u32 (0..2^32-1), got ${String(seq)}`, false, {
      seq,
    });
  }
}

/** The single wrap rule: `(seq + 1) >>> 0`, no special case on 0xffffffff. */
export function advanceSeq(seq: number): number {
  assertValidSeq(seq);
  return (seq + 1) >>> 0;
}

/** Validates an inbound frame's seq without advancing anything. */
export function checkSeq(seq: number): void {
  assertValidSeq(seq);
}
