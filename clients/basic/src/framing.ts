/** Matches the default of the official Go and Rust MCP SDKs. */
export const MAX_MESSAGE_BYTES = 16 * 1024 * 1024;

export interface ReadLinesOptions {
  maxBytes?: number;
  /**
   * Called once per oversized line, the moment it crosses the cap — not at
   * its terminating newline. A line that never ends (> cap bytes without a
   * newline) still reports, so a caller can classify the stream (e.g. the
   * execd client answers `malformed` instead of waiting for `closed` or a
   * timeout) and stop reading before the resynchronisation completes.
   */
  onOversized?: (bytes: number) => void;
}

const NEWLINE = 0x0a;

/**
 * Splits a byte stream into newline-delimited messages without ever buffering
 * more than `maxBytes` of a single message.
 *
 * An oversized line is dropped and the reader is resynchronised to the next
 * newline, so the session stays usable; `onOversized` fires the moment the
 * line crosses the cap, before that newline (or before EOF when the line
 * never ends). This mirrors the official Rust MCP SDK; readline-style APIs
 * cannot be bounded, because by the time the length is known the memory has
 * already been committed.
 */
export async function* readLines(
  stream: AsyncIterable<Uint8Array>,
  { maxBytes = MAX_MESSAGE_BYTES, onOversized }: ReadLinesOptions = {},
): AsyncGenerator<string> {
  let pending: Uint8Array[] = [];
  let pendingBytes = 0;
  let discarding = false;

  for await (const chunk of stream) {
    let offset = 0;

    while (offset < chunk.length) {
      const newline = chunk.indexOf(NEWLINE, offset);
      const end = newline === -1 ? chunk.length : newline;
      const slice = chunk.subarray(offset, end);

      if (!discarding && pendingBytes + slice.length > maxBytes) {
        discarding = true;
        pending = [];
        pendingBytes = 0;
        // Fire on entry into `discarding`: a stalled peer streaming one huge
        // line must not leave the caller waiting for the newline that never
        // comes (F14).
        onOversized?.(maxBytes);
      }

      if (!discarding) {
        pending.push(Buffer.from(slice));
        pendingBytes += slice.length;
      }

      if (newline === -1) {
        break;
      }

      offset = end + 1;

      if (discarding) {
        // Resynchronise at the newline; the oversized line already reported.
        discarding = false;
        continue;
      }

      const line = Buffer.concat(pending).toString("utf8");
      pending = [];
      pendingBytes = 0;
      yield line;
    }
  }

  if (!discarding && pendingBytes > 0) {
    yield Buffer.concat(pending).toString("utf8");
  }
}
