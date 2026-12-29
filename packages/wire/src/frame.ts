import { WireError } from "./errors";
import {
  decodeHeader,
  encodeHeader,
  type FrameHeader,
  type FrameHeaderInput,
  HEADER_BYTES,
  WIRE_MAX_BODY,
} from "./header";
import { OPTIONAL_TYPE_MIN } from "./messages/constants";
import type { MessageEntry } from "./messages/entry";
import { getMessageEntry } from "./registry";

/** A complete frame as emitted by the reader; `body` is the raw JSON bytes. */
export interface WireFrame {
  readonly type: number;
  readonly body: Uint8Array;
}

export interface WireFrameReaderOptions {
  /** Lifetime cap on skipped unknown optional frames. Defaults to 64. */
  readonly maxUnknownFrames?: number;
  /** Lifetime cap on bytes skipped as unknown optional frames. Defaults to 1 MiB. */
  readonly maxUnknownBytes?: number;
}

const EMPTY = new Uint8Array(0);

const DEFAULT_MAX_UNKNOWN_FRAMES = 64;
const DEFAULT_MAX_UNKNOWN_BYTES = 1024 * 1024;

function checkCap(name: string, value: number): number {
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) {
    throw new WireError("bad_frame", `reader ${name} must be a u32`, { [name]: value });
  }
  return value;
}

/**
 * Incremental v2 frame reader.
 *
 * It buffers partial headers/bodies, but never allocates a body before magic,
 * version, the global cap and the per-type `maxBody` have been
 * validated. Unknown optional types (0x80..0xFF) are skipped by length and
 * counted; unknown critical types (0x00..0x7F, including the reserved ids
 * 0x32/0x33/0x54) throw `unknown_type`.
 *
 * Memory: the buffer is released as soon as it is drained, so a single large
 * frame does not pin its peak size for the life of the connection. Skipped
 * unknown optional frames are metered (`maxUnknownFrames`, `maxUnknownBytes`)
 * because a peer could otherwise flood the stream with them for free.
 */
export class WireFrameReader {
  private buffer: Uint8Array = EMPTY;
  private start = 0;
  private end = 0;
  private skipRemaining = 0;
  private skipIsUnknown = false;
  private skipUnknownBytes = 0;
  private unknownCount = 0;
  private unknownBytes = 0;

  readonly maxUnknownFrames: number;
  readonly maxUnknownBytes: number;

  constructor(options: WireFrameReaderOptions = {}) {
    this.maxUnknownFrames = checkCap(
      "maxUnknownFrames",
      options.maxUnknownFrames ?? DEFAULT_MAX_UNKNOWN_FRAMES,
    );
    this.maxUnknownBytes = checkCap(
      "maxUnknownBytes",
      options.maxUnknownBytes ?? DEFAULT_MAX_UNKNOWN_BYTES,
    );
  }

  /** Number of complete unknown optional frames skipped so far. */
  get unknownExtensions(): number {
    return this.unknownCount;
  }

  /** Total bytes skipped as unknown optional frames over this reader's life. */
  get unknownExtensionBytes(): number {
    return this.unknownBytes;
  }

  /** Bytes held for a partial frame that has arrived so far. */
  get bufferedBytes(): number {
    return this.end - this.start;
  }

  /** Bytes of an unknown optional body still to be skipped, not yet received. */
  get pendingSkipBytes(): number {
    return this.skipRemaining;
  }

  /** Allocated buffer size. Diagnostic: it must fall back after a big frame. */
  get capacityBytes(): number {
    return this.buffer.length;
  }

  /**
   * Drops all buffered bytes and every counter. Used on reconnect/reset: the
   * next stream starts from an empty skip state.
   */
  reset(): void {
    this.buffer = EMPTY;
    this.start = 0;
    this.end = 0;
    this.skipRemaining = 0;
    this.skipIsUnknown = false;
    this.skipUnknownBytes = 0;
    this.unknownCount = 0;
    this.unknownBytes = 0;
  }

  push(chunk: Uint8Array): WireFrame[] {
    let input = chunk;

    if (this.skipRemaining > 0) {
      const skipped = Math.min(this.skipRemaining, input.length);
      this.skipRemaining -= skipped;
      input = input.subarray(skipped);
      if (this.skipRemaining === 0 && this.skipIsUnknown) {
        this.countUnknown(this.skipUnknownBytes);
        this.skipIsUnknown = false;
        this.skipUnknownBytes = 0;
      }
      if (input.length === 0) return [];
    }

    // 0.10.4 T8: validate the header BEFORE the chunk is buffered. At a frame
    // boundary the chunk starts with a header, and a lying header (oversize
    // bodyLen, unknown critical type, busted per-type cap) must fail before
    // `append` copies the chunk into the growable buffer — a single huge push
    // must not cost a huge copy before it is rejected. When a partial frame is
    // pending the header spans buffer+chunk, so the check stays in `parse`.
    if (this.end - this.start === 0 && input.length >= HEADER_BYTES) {
      this.checkHeader(decodeHeader(input.subarray(0, HEADER_BYTES)));
    }

    if (input.length > 0) this.append(input);
    return this.parse();
  }

  /**
   * Validates one decoded header exactly as `parse` does at a frame start:
   * the global body cap, the type criticality (unknown critical types throw,
   * unknown optional types are budget-metered) and the per-type caps. Pure
   * with respect to the skip counters, so running it twice for the same
   * header (here and in `parse`) is harmless.
   */
  private checkHeader(header: FrameHeader): void {
    if (header.bodyLen > WIRE_MAX_BODY) {
      throw new WireError(
        "too_large",
        `bodyLen ${header.bodyLen} exceeds the global cap ${WIRE_MAX_BODY}`,
        { bodyLen: header.bodyLen, maxBody: WIRE_MAX_BODY, type: header.type },
      );
    }

    const entry = getMessageEntry(header.type);
    if (entry === undefined) {
      if (header.type < OPTIONAL_TYPE_MIN) {
        throw new WireError("unknown_type", `unknown critical type 0x${header.type.toString(16)}`, {
          type: header.type,
        });
      }
      this.checkUnknownBudget(header.type, header.bodyLen);
      return;
    }
    this.validateKnownHeader(header.type, header.bodyLen, entry);
  }

  private countUnknown(bytes: number): void {
    this.unknownCount += 1;
    this.unknownBytes += bytes;
  }

  /** Fails before the unknown body is buffered, so a flood costs nothing. */
  private checkUnknownBudget(type: number, bodyLen: number): void {
    const frames = this.unknownCount + 1;
    const bytes = this.unknownBytes + this.skipUnknownBytes + bodyLen;
    if (frames > this.maxUnknownFrames) {
      throw new WireError(
        "unknown_type",
        `${frames} unknown optional frames exceed the ${this.maxUnknownFrames}-frame cap`,
        { type, unknownFrames: frames, maxUnknownFrames: this.maxUnknownFrames },
      );
    }
    if (bytes > this.maxUnknownBytes) {
      throw new WireError(
        "unknown_type",
        `unknown optional bodies exceed the ${this.maxUnknownBytes}-byte cap`,
        { type, unknownBytes: bytes, maxUnknownBytes: this.maxUnknownBytes },
      );
    }
  }

  private append(chunk: Uint8Array): void {
    const pending = this.end - this.start;
    const needed = pending + chunk.length;

    if (needed > this.buffer.length) {
      const capacity = this.growCapacity(needed);
      const next = new Uint8Array(capacity);
      if (pending > 0) next.set(this.buffer.subarray(this.start, this.end), 0);
      this.buffer = next;
      this.start = 0;
      this.end = pending;
    } else if (this.start > 0 && this.end + chunk.length > this.buffer.length) {
      this.buffer.copyWithin(0, this.start, this.end);
      this.end = pending;
      this.start = 0;
    }

    this.buffer.set(chunk, this.end);
    this.end += chunk.length;
  }

  private growCapacity(needed: number): number {
    let capacity = this.buffer.length === 0 ? Math.min(needed, 16 * 1024) : this.buffer.length;
    while (capacity < needed) {
      capacity *= 2;
      if (capacity > 0x7fffffff) return needed;
    }
    return capacity;
  }

  private parse(): WireFrame[] {
    const frames: WireFrame[] = [];

    for (;;) {
      if (this.end - this.start < HEADER_BYTES) break;

      const header = decodeHeader(this.buffer.subarray(this.start, this.start + HEADER_BYTES));

      // The global cap and the type checks run before any body byte is
      // buffered (and, at a frame boundary, already ran in `push` before the
      // chunk was copied in).
      this.checkHeader(header);

      const entry = getMessageEntry(header.type);

      if (entry === undefined) {
        this.start += HEADER_BYTES;
        const available = this.end - this.start;
        if (header.bodyLen <= available) {
          this.start += header.bodyLen;
          this.countUnknown(header.bodyLen);
        } else {
          this.skipRemaining = header.bodyLen - available;
          this.skipIsUnknown = true;
          this.skipUnknownBytes = header.bodyLen;
          this.start = this.end;
          break;
        }
        continue;
      }

      // Known header: already validated by checkHeader above.
      if (this.end - this.start < HEADER_BYTES + header.bodyLen) break;

      const bodyStart = this.start + HEADER_BYTES;
      const bodyEnd = bodyStart + header.bodyLen;
      const body = this.buffer.slice(bodyStart, bodyEnd);
      frames.push({
        type: header.type,
        body,
      });
      this.start = bodyEnd;
    }

    if (this.start === this.end) {
      // Everything consumed: release the buffer instead of holding the peak
      // size of the largest frame this connection ever saw.
      this.buffer = EMPTY;
      this.start = 0;
      this.end = 0;
    }

    return frames;
  }

  private validateKnownHeader(type: number, bodyLen: number, entry: MessageEntry): void {
    // Per-type cap, still before the body is buffered or allocated.
    if (bodyLen > entry.maxBody) {
      throw new WireError(
        "too_large",
        `${entry.name} bodyLen ${bodyLen} exceeds its ${entry.maxBody}-byte cap`,
        { type, bodyLen, maxBody: entry.maxBody },
      );
    }

    if (bodyLen === 0) {
      // A body is mandatory for every known type: the schema has no defaults
      // to fall back on, and an empty body is never valid JSON.
      throw new WireError("bad_frame", `${entry.name} requires a body`, { type });
    }
  }
}

/** Assembles a header and body into one wire frame. `bodyLen` is derived. */
export function encodeWireFrame(
  header: Omit<FrameHeaderInput, "bodyLen">,
  body: Uint8Array,
): Uint8Array {
  if (body.length > WIRE_MAX_BODY) {
    throw new WireError(
      "too_large",
      `body is ${body.length} bytes, global cap is ${WIRE_MAX_BODY}`,
      { bodyLen: body.length, maxBody: WIRE_MAX_BODY, type: header.type },
    );
  }
  const headerBytes = encodeHeader({ ...header, bodyLen: body.length });
  const frame = new Uint8Array(HEADER_BYTES + body.length);
  frame.set(headerBytes, 0);
  frame.set(body, HEADER_BYTES);
  return frame;
}
