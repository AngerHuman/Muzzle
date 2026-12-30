/**
 * The frame-budget error builder: an `ErrorMessage` that is guaranteed to
 * fit its 16 KiB wire cap, or `null` when even the minimal shape cannot be
 * encoded.
 *
 * Hosts pre-encode every outbound frame before handing it to the tunnel
 * kernel (T20): the kernel answers an unencodable message with a hard 1011
 * close, which must never punish a healthy tunnel for one oversized answer.
 * An error frame whose `message`/`details` overflow the cap is therefore
 * rebuilt in progressively smaller shapes — full frame, then without
 * `details` and with a clipped `message`, then the bare code — so the peer
 * still learns the machine code instead of the tunnel dying.
 *
 * The clip is UTF-8 safe (code-point boundary) and conservative: the clipped
 * message stays well under the cap even in the worst-case 4-bytes-per-code-point
 * encoding, leaving room for the envelope.
 */

import { encodeWireMessage } from "./codec";
import { ERROR_MESSAGE_MAX_BYTES, ErrorMessage } from "./messages/ops";

/** Fields of one error frame, before the budget shapes are applied. */
export interface ErrorFrameFields {
  opId: number | null;
  code: string;
  message: string;
  retryable: boolean;
  details?: unknown;
}

/** A built error frame plus its pre-encoded bytes (write these, not a re-encode). */
export interface EncodedErrorFrame {
  message: ErrorMessage;
  encoded: Uint8Array;
}

/** Worst-case bytes a clipped message may occupy (half the cap, envelope aside). */
const CLIPPED_MESSAGE_MAX_BYTES = Math.floor(ERROR_MESSAGE_MAX_BYTES / 2);

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder();

/**
 * Truncates text to at most `maxBytes` of UTF-8 on a code-point boundary: a
 * cut inside a code point decodes as U+FFFD, and the replacement tail is
 * dropped rather than clipped just because re-encoding it happened to fit.
 */
export function clipUtf8(text: string, maxBytes: number): string {
  const bytes = UTF8_ENCODER.encode(text);
  if (bytes.length <= maxBytes) return text;
  let clipped = UTF8_DECODER.decode(bytes.subarray(0, maxBytes));
  if (clipped.endsWith("\uFFFD")) clipped = clipped.slice(0, -1);
  while (UTF8_ENCODER.encode(clipped).length > maxBytes) {
    clipped = clipped.slice(0, -1);
  }
  return clipped;
}

/**
 * Builds the largest error frame shape that encodes within the wire cap and
 * returns it with its encoded bytes. Shape order: the full frame, then the
 * frame without `details` and with a byte-clipped `message`, then the bare
 * code as the message. Returns `null` when even the bare shape cannot be
 * encoded (a hostile `code` string) — the caller then sends nothing rather
 * than letting the kernel kill the tunnel.
 */
export function encodeCappedErrorFrame(fields: ErrorFrameFields): EncodedErrorFrame | null {
  const shapes: ErrorFrameFields[] = [
    fields,
    {
      opId: fields.opId,
      code: fields.code,
      message: clipUtf8(fields.message, CLIPPED_MESSAGE_MAX_BYTES),
      retryable: fields.retryable,
    },
    {
      opId: fields.opId,
      code: fields.code,
      message: clipUtf8(fields.code, CLIPPED_MESSAGE_MAX_BYTES),
      retryable: fields.retryable,
    },
  ];
  for (const shape of shapes) {
    try {
      const message = ErrorMessage.build(shape);
      return { message, encoded: encodeWireMessage(message) };
    } catch {
      // This shape does not fit (or cannot be encoded): try the smaller one.
    }
  }
  return null;
}
