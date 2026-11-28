/**
 * Binary framing for the exclave TCP channel (`muzzle-tcp-v1`), client side.
 * Mirrors server/src/core/frame.ts — keep both in sync.
 *
 * Wire format: `uint32BE bodyLen | uint8 type | body` (body = UTF-8 JSON,
 * `bodyLen = 1 + jsonBytes`).
 */

export const FRAME_HEADER_BYTES = 5;

export const FRAME_WELCOME = 0x01;
export const FRAME_OP = 0x02;
export const FRAME_OK = 0x03;
export const FRAME_ERR = 0x04;
export const FRAME_PING = 0x05;
export const FRAME_PONG = 0x06;
export const FRAME_BYE = 0x7f;

const PAYLOAD_TYPE_TO_FRAME: Record<string, number> = {
  welcome: FRAME_WELCOME,
  op: FRAME_OP,
  ok: FRAME_OK,
  err: FRAME_ERR,
  ping: FRAME_PING,
  pong: FRAME_PONG,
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
  payloadText: string;
}

export class FrameTooLarge extends Error {
  constructor(
    readonly declaredBytes: number,
    readonly maxFrameBytes: number,
  ) {
    super(`Frame declares ${declaredBytes} bytes, cap is ${maxFrameBytes}`);
    this.name = "FrameTooLarge";
  }
}

/** Incremental frame parser with a hard cap on the declared frame size. */
export class FrameParser {
  private buffer: Buffer = Buffer.alloc(0);

  constructor(private readonly maxFrameBytes: number) {}

  push(chunk: Buffer): ParsedFrame[] {
    this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);

    const frames: ParsedFrame[] = [];
    for (;;) {
      if (this.buffer.length < FRAME_HEADER_BYTES) break;
      const bodyLen = this.buffer.readUInt32BE(0);
      const wireBytes = FRAME_HEADER_BYTES + bodyLen - 1;
      if (bodyLen < 1 || wireBytes > this.maxFrameBytes) {
        throw new FrameTooLarge(wireBytes, this.maxFrameBytes);
      }
      if (this.buffer.length < wireBytes) break;

      const type = this.buffer.readUInt8(FRAME_HEADER_BYTES - 1);
      const payloadText = this.buffer.toString("utf8", FRAME_HEADER_BYTES, wireBytes);
      frames.push({ type, payloadText });
      this.buffer = this.buffer.subarray(wireBytes);
    }
    return frames;
  }
}
