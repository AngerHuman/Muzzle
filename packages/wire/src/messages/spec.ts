/**
 * One typed entry in the static message registry. This is not a schema
 * framework: the interface is the contract, `decode` validates required fields
 * and `encode` serializes the typed value.
 */

import type { MessageKind } from "./constants";

/**
 * The plane a message belongs to. The kernel plane (`ping`/`pong`/`bye`) is
 * encoded and consumed by the kernel itself; domain messages are opaque
 * payload for the hosts. Direction of travel is host policy (Step 2) and is
 * deliberately NOT part of the spec.
 */
export type MessagePlane = "kernel" | "domain";

export interface MessageSpec<T> {
  readonly type: number;
  /** The literal discriminant every `T` carries; the type byte on the wire. */
  readonly kind: MessageKind;
  readonly name: string;
  readonly plane: MessagePlane;
  readonly maxBody: number;
  /** `false` for every assigned v2 type; the optional range is 0x80..0xFF. */
  readonly optional: boolean;
  decode(body: Uint8Array): T;
  encode(value: T): Uint8Array;
}

export function defineMessage<T>(spec: MessageSpec<T>): MessageSpec<T> {
  return Object.freeze(spec);
}
