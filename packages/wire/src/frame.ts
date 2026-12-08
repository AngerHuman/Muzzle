import { WireError } from "./errors";
import {
  decodeHeader,
  encodeHeader,
  type FrameHeaderInput,
  HEADER_BYTES,
  WIRE_MAX_BODY,
} from "./header";
import { EMPTY_BODY_TYPES, OPTIONAL_TYPE_MIN } from "./messages/constants";
import type { MessageSpec } from "./messages/spec";
import { getMessageSpec } from "./registry";

/** A complete frame as emitted by the reader; `body` is the raw JSON bytes. */
export interface WireFrame {
  readonly type: number;
  readonly flags: number;
  readonly seq: number;
  readonly body: Uint8Array;
}

export interface WireFrameReaderOptions {
  /** Global body cap, checked before the body is buffered. Defaults to 512 KiB. */
  readonly maxBody?: number;
}

const EMPTY = new Uint8Array(0);

/**
 * Incremental v2 frame reader.
 *
 * It buffers partial headers/bodies, but never allocates a body before magic,
 * version, flags, the global cap and the per-type `maxBody` have been
 * validated. Unknown optional types (0x80..0xFF) are skipped by length and
 * counted; unknown critical types (0x00..0x7F, including the reserved ids
 * 0x32/0x33/0x54) throw `unknown_type`.
 */
export class WireFrameReader {
  private buffer: Uint8Array = EMPTY;
  private start = 0;
  private end = 0;
  private skipRemaining = 0;
  private skipIsUnknown = false;
  private unknownCount = 0;

  readonly maxBody: number;

  constructor(options: WireFrameReaderOptions = {}) {
    const maxBody = options.maxBody ?? WIRE_MAX_BODY;
    if (!Number.isSafeInteger(maxBody) || maxBody < 0 || maxBody > 0xffffffff) {
      throw new WireError("bad_frame", "reader maxBody must be a u32", false, { maxBody });
    }
    this.maxBody = maxBody;
  }

  /** Number of complete unknown optional frames skipped so far. */
  get unknownExtensions(): number {
    return this.unknownCount;
  }

  /** Bytes held for a partial frame, including a body being skipped. */
  get bufferedBytes(): number {
    return this.end - this.start + this.skipRemaining;
  }

  /** Drops all buffered bytes. Used only on reconnect/reset. */
  reset(): void {
    this.buffer = EMPTY;
    this.start = 0;
    this.end = 0;
    this.skipRemaining = 0;
    this.skipIsUnknown = false;
  }

  push(chunk: Uint8Array): WireFrame[] {
    let input = chunk;

    if (this.skipRemaining > 0) {
      const skipped = Math.min(this.skipRemaining, input.length);
      this.skipRemaining -= skipped;
      input = input.subarray(skipped);
      if (this.skipRemaining === 0 && this.skipIsUnknown) {
        this.unknownCount += 1;
        this.skipIsUnknown = false;
      }
      if (input.length === 0) return [];
    }

    if (input.length > 0) this.append(input);
    return this.parse();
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

      // The global cap is checked before any body byte is buffered.
      if (header.bodyLen > this.maxBody) {
        throw new WireError(
          "too_large",
          `bodyLen ${header.bodyLen} exceeds the global cap ${this.maxBody}`,
          false,
          { bodyLen: header.bodyLen, maxBody: this.maxBody, type: header.type },
        );
      }

      const spec = getMessageSpec(header.type);

      if (spec === undefined) {
        if (header.type < OPTIONAL_TYPE_MIN) {
          throw new WireError(
            "unknown_type",
            `unknown critical type 0x${header.type.toString(16)}`,
            false,
            { type: header.type },
          );
        }

        this.start += HEADER_BYTES;
        const available = this.end - this.start;
        if (header.bodyLen <= available) {
          this.start += header.bodyLen;
          this.unknownCount += 1;
        } else {
          this.skipRemaining = header.bodyLen - available;
          this.skipIsUnknown = true;
          this.start = this.end;
          break;
        }
        continue;
      }

      this.validateKnownHeader(header.type, header.bodyLen, spec);

      if (this.end - this.start < HEADER_BYTES + header.bodyLen) break;

      const bodyStart = this.start + HEADER_BYTES;
      const bodyEnd = bodyStart + header.bodyLen;
      const body = this.buffer.slice(bodyStart, bodyEnd);
      frames.push({
        type: header.type,
        flags: header.flags,
        seq: header.seq,
        body,
      });
      this.start = bodyEnd;
    }

    if (this.start === this.end) {
      this.start = 0;
      this.end = 0;
    }

    return frames;
  }

  private validateKnownHeader(type: number, bodyLen: number, spec: MessageSpec<unknown>): void {
    // Per-type cap, still before the body is buffered or allocated.
    if (bodyLen > spec.maxBody) {
      throw new WireError(
        "too_large",
        `${spec.name} bodyLen ${bodyLen} exceeds its ${spec.maxBody}-byte cap`,
        false,
        { type, bodyLen, maxBody: spec.maxBody },
      );
    }

    if (bodyLen === 0 && !EMPTY_BODY_TYPES.has(type)) {
      throw new WireError("bad_frame", `${spec.name} requires a body`, false, { type });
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
      false,
      { bodyLen: body.length, maxBody: WIRE_MAX_BODY, type: header.type },
    );
  }
  const headerBytes = encodeHeader({ ...header, bodyLen: body.length });
  const frame = new Uint8Array(HEADER_BYTES + body.length);
  frame.set(headerBytes, 0);
  frame.set(body, HEADER_BYTES);
  return frame;
}
