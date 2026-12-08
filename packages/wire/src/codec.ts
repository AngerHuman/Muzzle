import { WireError } from "./errors";
import { encodeWireFrame, type WireFrame } from "./frame";
import type { MessageSpec } from "./messages/spec";

export interface MessageWriteOptions {
  /** Outbound sequence number of this frame (0-based u32, own per direction). */
  readonly seq: number;
  readonly flags?: number;
  readonly version?: number;
}

/** Encodes one typed message with its registry type and limits. */
export function encodeMessage<T>(
  spec: MessageSpec<T>,
  value: T,
  options: MessageWriteOptions,
): Uint8Array {
  const body = spec.encode(value);
  if (body.length > spec.maxBody) {
    throw new WireError(
      "too_large",
      `${spec.name} body is ${body.length} bytes, cap is ${spec.maxBody}`,
      false,
      { type: spec.type, bodyLen: body.length, maxBody: spec.maxBody },
    );
  }

  return encodeWireFrame(
    {
      type: spec.type,
      flags: options.flags ?? 0,
      seq: options.seq,
      version: options.version,
    },
    body,
  );
}

/**
 * Decodes a frame the reader emitted for `spec`. The type is checked again so
 * a mismatched call is loud rather than silently decoding the wrong payload.
 */
export function decodeMessage<T>(spec: MessageSpec<T>, frame: WireFrame): T {
  if (frame.type !== spec.type) {
    throw new WireError(
      "bad_frame",
      `frame type 0x${frame.type.toString(16)} is not ${spec.name}`,
      false,
      { type: frame.type, expected: spec.type },
    );
  }
  if (frame.body.length > spec.maxBody) {
    throw new WireError("too_large", `${spec.name} body exceeds its cap`, false, {
      type: spec.type,
      bodyLen: frame.body.length,
      maxBody: spec.maxBody,
    });
  }
  return spec.decode(frame.body);
}
