import { WireError } from "./errors";
import { encodeWireFrame, type WireFrame } from "./frame";
import type { MessageSpec } from "./messages/spec";
import type { WireMessage } from "./messages/union";
import { findMessageSpecByKind, getMessageSpec } from "./registry";

export interface MessageWriteOptions {
  /** Outbound sequence number of this frame (0-based u32, own per direction). */
  readonly seq: number;
  readonly flags?: number;
  readonly version?: number;
}

/**
 * The discriminant lives in the header, never in the body: a value that claims
 * a different type than its own spec is a bug on the sender's side, not
 * something to encode silently.
 */
function assertKind(spec: MessageSpec<unknown>, value: unknown): void {
  if (typeof value !== "object" || value === null) {
    throw new WireError("bad_schema", `${spec.name} value must be an object`, false, {
      expected: spec.kind,
    });
  }
  const type = (value as Record<string, unknown>).type;
  if (type !== spec.kind) {
    throw new WireError(
      "bad_schema",
      `${spec.name} value has type ${String(type)}, expected ${spec.kind}`,
      false,
      { expected: spec.kind, actual: type },
    );
  }
}

/** Encodes one typed message with its registry type and limits. */
export function encodeMessage<T>(
  spec: MessageSpec<T>,
  value: T,
  options: MessageWriteOptions,
): Uint8Array {
  const erased: MessageSpec<unknown> = spec;
  assertKind(erased, value);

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

/**
 * Encodes any member of the message union: dispatches on `type`, so the caller
 * never names a spec, and cuts the discriminant out of the JSON body. The
 * header byte and the in-memory `type` therefore cannot disagree.
 */
export function encodeWireMessage(message: WireMessage, options: MessageWriteOptions): Uint8Array {
  const spec = findMessageSpecByKind(message.type);
  if (spec === undefined) {
    throw new WireError("unknown_type", `no spec for type ${String(message.type)}`, false, {
      type: message.type,
    });
  }
  return encodeMessage(spec, message, options);
}

/**
 * The inverse of `encodeWireMessage`: looks the spec up by the header's type
 * byte and returns the message with its literal `type` in place. An unassigned
 * id (reserved or unknown critical type) is `unknown_type`.
 */
export function decodeFrame(frame: WireFrame): WireMessage {
  const spec = getMessageSpec(frame.type);
  if (spec === undefined) {
    throw new WireError(
      "unknown_type",
      `unknown critical type 0x${frame.type.toString(16)}`,
      false,
      {
        type: frame.type,
      },
    );
  }
  // The decoder for a spec always builds that spec's own message shape; the
  // registry erases the concrete type, so the union is restored here.
  return decodeMessage(spec, frame) as WireMessage;
}
