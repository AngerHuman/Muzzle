/**
 * The class-free browser live-view wire contract (HITP Phase 1): the binary
 * live-frame codec and the pure numeric operator-input bounds the web console
 * needs.
 *
 * This module is deliberately DEPENDENCY-FREE — no @muzzle/validator import,
 * no DTO classes, no Node APIs — so any consumer (including the web console,
 * whose tsconfig keeps full strictPropertyInitialization) can import it
 * without pulling Validator subclasses into its program. The structured-input
 * DTOs that use these bindings live in ./browser-dto (which re-exports
 * everything here so existing @muzzle/protocol/browser-dto consumers stay
 * unchanged); the web console imports this subpath directly.
 *
 * SSOT: these bindings are declared exactly once, in this module.
 */

// --- binary live-frame codec (Hub relay + web console) ---------------------------
//
// A live frame is ONE binary WebSocket frame = a fixed 12-byte big-endian
// header + the raw JPEG bytes:
//
//   bytes 0..3   uint32  seq       (monotonic frame sequence)
//   bytes 4..5   uint16  width     (CSS px)
//   bytes 6..7   uint16  height    (CSS px)
//   bytes 8..11  uint32  reserved  (must be 0)
//   bytes 12..N  raw JPEG bytes
//
// The browser consumer parses the header via DataView and decodes
// `createImageBitmap(new Blob([buf.slice(12)], { type: "image/jpeg" }))`.

/** The fixed live-frame header size, in bytes. */
export const LIVE_FRAME_HEADER_BYTES = 12;

/** The parsed live-frame header (reserved is validated, never surfaced). */
export interface LiveFrameHeader {
  /** Monotonic frame sequence number (uint32). */
  seq: number;
  /** Frame width in CSS pixels (uint16, at least 1). */
  width: number;
  /** Frame height in CSS pixels (uint16, at least 1). */
  height: number;
}

/** The decoded live frame: the header plus the raw JPEG payload. */
export interface LiveFrame {
  header: LiveFrameHeader;
  /** The raw JPEG bytes (possibly empty for a header-only probe). */
  jpeg: Uint8Array;
}

const UINT16_MAX = 0xffff;
const UINT32_MAX = 0xffffffff;

function assertUint32(value: number, field: string): void {
  if (!Number.isInteger(value) || value < 0 || value > UINT32_MAX) {
    throw new RangeError(`live frame ${field} must be an integer between 0 and ${UINT32_MAX}`);
  }
}

function assertUint16Dimension(value: number, field: string): void {
  if (!Number.isInteger(value) || value < 1 || value > UINT16_MAX) {
    throw new RangeError(`live frame ${field} must be an integer between 1 and ${UINT16_MAX}`);
  }
}

/**
 * Encode one full live frame (header + JPEG) for a binary WebSocket send.
 * Validates the header ranges (seq uint32; width/height uint16, at least 1)
 * and always writes reserved = 0. Throws RangeError on an out-of-range
 * header — a malformed frame must never reach the wire.
 */
export function encodeLiveFrame(header: LiveFrameHeader, jpeg: Uint8Array): Uint8Array {
  assertUint32(header.seq, "seq");
  assertUint16Dimension(header.width, "width");
  assertUint16Dimension(header.height, "height");
  const frame = new Uint8Array(LIVE_FRAME_HEADER_BYTES + jpeg.length);
  const view = new DataView(frame.buffer);
  view.setUint32(0, header.seq);
  view.setUint16(4, header.width);
  view.setUint16(6, header.height);
  view.setUint32(8, 0); // reserved — must be 0
  frame.set(jpeg, LIVE_FRAME_HEADER_BYTES);
  return frame;
}

/**
 * Decode and validate the 12-byte header of a live frame (header-only
 * helper). Throws on a truncated buffer (< 12 bytes), a non-zero reserved
 * field, or a zero width/height — a malformed frame is rejected before any
 * JPEG byte is touched.
 */
export function decodeLiveFrameHeader(bytes: Uint8Array): LiveFrameHeader {
  if (bytes.length < LIVE_FRAME_HEADER_BYTES) {
    throw new Error(
      `malformed live frame: expected at least ${LIVE_FRAME_HEADER_BYTES} header bytes, got ${bytes.length}`,
    );
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const reserved = view.getUint32(8);
  if (reserved !== 0) {
    throw new Error(`malformed live frame: reserved header field must be 0, got ${reserved}`);
  }
  const header: LiveFrameHeader = {
    seq: view.getUint32(0),
    width: view.getUint16(4),
    height: view.getUint16(6),
  };
  assertUint16Dimension(header.width, "width");
  assertUint16Dimension(header.height, "height");
  return header;
}

/**
 * Decode and validate a full live frame: the header (via
 * decodeLiveFrameHeader) plus the raw JPEG payload (every byte after the
 * 12-byte header; possibly empty).
 */
export function decodeLiveFrame(bytes: Uint8Array): LiveFrame {
  const header = decodeLiveFrameHeader(bytes);
  return { header, jpeg: bytes.subarray(LIVE_FRAME_HEADER_BYTES) };
}

// --- pure numeric operator-input bounds the web console needs class-free --------
//
// The DTO-side message constants that interpolate these bounds stay in
// ./browser-dto next to the OperatorInputDto decorators that use them.

/** Absolute cap for one wheel delta (deltaX or deltaY), symmetric. */
export const MAX_OPERATOR_WHEEL_DELTA = 10_000;

/** operator-input `text` cap (wire shape); the console chunks pasted text to it. */
export const OPERATOR_TEXT_MAX_LENGTH = 512;
