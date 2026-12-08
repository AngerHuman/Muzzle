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

/**
 * The receive rule: exactly the expected number, nothing else.
 *
 * `expected === undefined` means "no frame has arrived yet", so the first
 * inbound seq is accepted whatever it is (0 included — it is a frame number,
 * not a sentinel) and its successor becomes the next expectation. After that a
 * gap, a duplicate or a regression is `bad_seq` → close 1002. Returns the next
 * expected seq.
 */
export function expectSeq(expected: number | undefined, incoming: number): number {
  assertValidSeq(incoming);
  if (expected === undefined) return advanceSeq(incoming);
  if (incoming !== expected) {
    throw new WireError("bad_seq", `expected seq ${expected}, got ${incoming}`, false, {
      expected,
      incoming,
    });
  }
  return advanceSeq(incoming);
}

/**
 * Stateful wrapper around `expectSeq` for one direction of one connection.
 * `reset()` forgets the expectation, which is exactly "first frame of a new
 * connection": the peer's renumbered stream starts from any u32 again.
 */
export class SeqTracker {
  private next: number | undefined = undefined;

  /** The seq the next inbound frame must carry, or `undefined` before the first. */
  get expected(): number | undefined {
    return this.next;
  }

  /** Accepts `seq` or throws `bad_seq`. */
  accept(seq: number): void {
    this.next = expectSeq(this.next, seq);
  }

  reset(): void {
    this.next = undefined;
  }
}
