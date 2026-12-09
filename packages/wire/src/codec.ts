import { WireError } from "./errors";
import { encodeWireFrame, type WireFrame } from "./frame";
import { decodeJsonBody, encodeJsonBody } from "./json";
import type { MessageEntry } from "./messages/entry";
import type { WireMessage } from "./messages/union";
import { findMessageEntryByKind, getMessageEntry } from "./registry";

/**
 * Drops the `type` discriminant from a message value. The discriminant lives
 * in the frame header; repeating it in the body would give one message two
 * sources of truth. Only the top-level key is dropped, so a nested `type`
 * inside `params`/`result`/`payload` survives.
 */
function withoutDiscriminant(value: object): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value)) {
    if (key === "type") continue;
    out[key] = item;
  }
  return out;
}

/**
 * The discriminant lives in the header, never in the body: a value that claims
 * a different type than its own entry is a bug on the sender's side, not
 * something to encode silently.
 */
function assertKind(entry: MessageEntry, value: unknown): void {
  if (typeof value !== "object" || value === null) {
    throw new WireError("bad_schema", `${entry.name} value must be an object`, false, {
      expected: entry.kind,
    });
  }
  const type = (value as Record<string, unknown>).type;
  if (type !== entry.kind) {
    throw new WireError(
      "bad_schema",
      `${entry.name} value has type ${String(type)}, expected ${entry.kind}`,
      false,
      { expected: entry.kind, actual: type },
    );
  }
}

/** Encodes one typed message with its registry type and limits. */
export function encodeMessage(entry: MessageEntry, value: unknown): Uint8Array {
  assertKind(entry, value);

  const body = encodeJsonBody(withoutDiscriminant(value as object));
  if (body.length > entry.maxBody) {
    throw new WireError(
      "too_large",
      `${entry.name} body is ${body.length} bytes, cap is ${entry.maxBody}`,
      false,
      { type: entry.type, bodyLen: body.length, maxBody: entry.maxBody },
    );
  }

  return encodeWireFrame({ type: entry.type }, body);
}

/**
 * Decodes a frame the reader emitted for `entry`: the body is validated
 * against the entry's DTO, so the decorators are the only schema there is.
 * The frame type is checked again so a mismatched call is loud rather than
 * silently decoding the wrong payload.
 */
export function decodeMessage(entry: MessageEntry, frame: WireFrame): WireMessage {
  if (frame.type !== entry.type) {
    throw new WireError(
      "bad_frame",
      `frame type 0x${frame.type.toString(16)} is not ${entry.name}`,
      false,
      { type: frame.type, expected: entry.type },
    );
  }
  if (frame.body.length > entry.maxBody) {
    throw new WireError("too_large", `${entry.name} body exceeds its cap`, false, {
      type: entry.type,
      bodyLen: frame.body.length,
      maxBody: entry.maxBody,
    });
  }

  // A zero-length body only happens for ping/pong (the reader enforces it);
  // the entry supplies the defaults the omitted object would have carried.
  if (frame.body.length === 0 && entry.empty !== undefined) return entry.empty();

  const result = entry.validate.validate(decodeJsonBody(frame.body));
  if (!result.ok) {
    const issue = result.issues[0];
    throw new WireError(
      "bad_schema",
      issue?.message ?? `${entry.name} body does not match its schema`,
      false,
      { path: issue?.path, code: issue?.code },
    );
  }

  // The DTO never declares the discriminant, so it is added from the entry:
  // header and value cannot disagree.
  return { ...(result.value as Record<string, unknown>), type: entry.kind } as WireMessage;
}

/**
 * Encodes any member of the message union: dispatches on `type`, so the caller
 * never names an entry, and cuts the discriminant out of the JSON body. The
 * header byte and the in-memory `type` therefore cannot disagree.
 */
export function encodeWireMessage(message: WireMessage): Uint8Array {
  const entry = findMessageEntryByKind(message.type);
  if (entry === undefined) {
    throw new WireError("unknown_type", `no message for type ${String(message.type)}`, false, {
      type: message.type,
    });
  }
  return encodeMessage(entry, message);
}

/**
 * The inverse of `encodeWireMessage`: looks the entry up by the header's type
 * byte and returns the message with its literal `type` in place. An unassigned
 * id (reserved or unknown critical type) is `unknown_type`.
 */
export function decodeFrame(frame: WireFrame): WireMessage {
  const entry = getMessageEntry(frame.type);
  if (entry === undefined) {
    throw new WireError(
      "unknown_type",
      `unknown critical type 0x${frame.type.toString(16)}`,
      false,
      { type: frame.type },
    );
  }
  return decodeMessage(entry, frame);
}
