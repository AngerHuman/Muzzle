import { WireError } from "./errors";
import { encodeWireFrame, type WireFrame } from "./frame";
import { decodeJsonBody, encodeJsonBody } from "./json";
import type { MessageEntry } from "./messages/entry";
import type { WireMessage } from "./messages/union";
import { getMessageEntry } from "./registry";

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
 * Encodes one typed message with its registry type and limits. No type
 * check: the only caller looks the entry up by `message.type`, so a value
 * disagreeing with its entry is unreachable.
 */
function encodeMessage(entry: MessageEntry, message: WireMessage): Uint8Array {
  const body = encodeJsonBody(withoutDiscriminant(message));
  if (body.length > entry.maxBody) {
    throw new WireError(
      "too_large",
      `${entry.name} body is ${body.length} bytes, cap is ${entry.maxBody}`,
      { type: entry.type, bodyLen: body.length, maxBody: entry.maxBody },
    );
  }

  return encodeWireFrame({ type: entry.type }, body);
}

/**
 * Decodes a frame the reader emitted for `entry`: the body is validated
 * against the message class's compiled schema, so the decorators are the only
 * schema there is. The frame type and the body cap are not re-checked here —
 * the reader is the single point that enforces both.
 */
function decodeMessage(entry: MessageEntry, frame: WireFrame): WireMessage {
  const result = entry.validate.validate(decodeJsonBody(frame.body));
  if (!result.ok) {
    const issue = result.issues[0];
    throw new WireError(
      "bad_schema",
      issue?.message ?? `${entry.name} body does not match its schema`,
      { path: issue?.path, code: issue?.code },
    );
  }

  // The message class never puts the discriminant in its body, so it is
  // added from the entry: header and value cannot disagree. The instance is
  // the entry's own class, so a decoded message is `instanceof` the same
  // class `Hello.build`-style construction produces — symmetry by
  // construction, not by convention.
  return Object.assign(new entry.ctor(), result.value, { type: entry.type }) as WireMessage;
}

/**
 * Encodes any member of the message union: dispatches on `type`, so the caller
 * never names an entry, and cuts the discriminant out of the JSON body. The
 * header byte and the in-memory `type` therefore cannot disagree.
 */
export function encodeWireMessage(message: WireMessage): Uint8Array {
  const entry = getMessageEntry(message.type);
  if (entry === undefined) {
    throw new WireError("unknown_type", `no message for type 0x${message.type.toString(16)}`, {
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
    throw new WireError("unknown_type", `unknown critical type 0x${frame.type.toString(16)}`, {
      type: frame.type,
    });
  }
  return decodeMessage(entry, frame);
}
