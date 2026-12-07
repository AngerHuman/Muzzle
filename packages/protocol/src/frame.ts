/**
 * Binary framing for the exclave TCP channel (`muzzle-tcp-v1`).
 *
 * Every message on the wire is:
 *   `uint32BE bodyLen | uint8 type | body`   where body = UTF-8 JSON,
 *   `bodyLen = 1 + jsonBytes`.
 *
 * The type byte mirrors the JSON `type` field so a relay/debugger can route
 * without parsing the payload; the JSON payload stays the domain contract.
 */

export const FRAME_HEADER_BYTES = 5;

/**
 * The frame parser cap before the `welcome` limits arrive: the client falls
 * back to it, the server floors the negotiated cap with it.
 */
export const WIRE_FRAME_CAP = 524_288;

export const FRAME_WELCOME = 0x01;
export const FRAME_OP = 0x02;
export const FRAME_OK = 0x03;
export const FRAME_ERR = 0x04;
export const FRAME_PING = 0x05;
export const FRAME_PONG = 0x06;
export const FRAME_PINS = 0x07;
export const FRAME_BYE = 0x7f;

const PAYLOAD_TYPE_TO_FRAME: Record<string, number> = {
  welcome: FRAME_WELCOME,
  op: FRAME_OP,
  ok: FRAME_OK,
  err: FRAME_ERR,
  ping: FRAME_PING,
  pong: FRAME_PONG,
  pins: FRAME_PINS,
};

export function frameTypeForPayload(payload: unknown): number {
  const type =
    typeof payload === "object" && payload !== null
      ? (payload as { type?: unknown }).type
      : undefined;
  return typeof type === "string" ? (PAYLOAD_TYPE_TO_FRAME[type] ?? FRAME_OP) : FRAME_OP;
}

export function encodeFrame(type: number, payload: unknown): Buffer {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  const frame = Buffer.allocUnsafe(FRAME_HEADER_BYTES + body.length);
  frame.writeUInt32BE(1 + body.length, 0);
  frame.writeUInt8(type, FRAME_HEADER_BYTES - 1);
  body.copy(frame, FRAME_HEADER_BYTES);
  return frame;
}

export interface ParsedFrame {
  type: number;
  /** Total wire bytes of the frame, including the header. */
  wireBytes: number;
  payloadText: string;
}

/**
 * Incremental frame parser with a hard cap on the declared frame size.
 * `push` returns all complete frames; a frame declaring more than `maxFrameBytes`
 * throws `FrameTooLarge` so the caller can close the connection.
 */
export class FrameTooLarge extends Error {
  constructor(
    readonly declaredBytes: number,
    readonly maxFrameBytes?: number,
  ) {
    super(
      maxFrameBytes === undefined
        ? `Frame declares ${declaredBytes} bytes, cap is exceeded`
        : `Frame declares ${declaredBytes} bytes, cap is ${maxFrameBytes}`,
    );
    this.name = "FrameTooLarge";
  }
}

export class FrameParser {
  private buffer: Buffer = Buffer.alloc(0);
  private maxFrameBytes: number;

  constructor(maxFrameBytes: number) {
    this.maxFrameBytes = maxFrameBytes;
  }

  /**
   * Raises the parser cap from a server-advertised limit. Raise-only: a value
   * at or below the current cap is a no-op, so a peer can never shrink the
   * window the parser already accepted. Invalid values (non-integers,
   * non-finite, or smaller than a frame header) are a programming error.
   *
   * Seam for the v2 channel (M3, P1.5): nothing calls this in production
   * yet — the client parser is constructed with a static cap. Wire it in the
   * welcome handler when the frame cap is raised from server-advertised
   * limits; do not call it from v1.
   */
  setMaxFrameBytes(maxFrameBytes: number): void {
    if (!Number.isSafeInteger(maxFrameBytes) || maxFrameBytes < FRAME_HEADER_BYTES) {
      throw new RangeError(
        `FrameParser maxFrameBytes must be an integer >= ${FRAME_HEADER_BYTES}, got ${maxFrameBytes}`,
      );
    }
    if (maxFrameBytes > this.maxFrameBytes) this.maxFrameBytes = maxFrameBytes;
  }

  push(chunk: Buffer): ParsedFrame[] {
    this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);

    const frames: ParsedFrame[] = [];
    for (;;) {
      if (this.buffer.length < FRAME_HEADER_BYTES) break;
      const bodyLen = this.buffer.readUInt32BE(0);
      const wireBytes = FRAME_HEADER_BYTES + bodyLen - 1;
      if (bodyLen < 1 || wireBytes > this.maxFrameBytes) {
        throw new FrameTooLarge(wireBytes);
      }
      if (this.buffer.length < wireBytes) break;

      const type = this.buffer.readUInt8(FRAME_HEADER_BYTES - 1);
      const payloadText = this.buffer.toString("utf8", FRAME_HEADER_BYTES, wireBytes);
      frames.push({ type, wireBytes, payloadText });
      this.buffer = this.buffer.subarray(wireBytes);
    }
    return frames;
  }
}
