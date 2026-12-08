import type { MessageKind } from "./messages/constants";
import { byeSpec, drainAckSpec, drainSpec, pingSpec, pongSpec } from "./messages/control";
import { certNextSpec, enrollResultSpec, enrollSpec, renewSpec } from "./messages/enrollment";
import { eventAckSpec, eventSpec } from "./messages/events";
import { attestSpec, helloSpec, readySpec, welcomeSpec } from "./messages/handshake";
import { errorSpec, opSpec, resultSpec } from "./messages/ops";
import type { MessageSpec } from "./messages/spec";
import type { WireMessageType } from "./messages/union";

/**
 * Static registry of every assigned v2 type, in numeric order. Reserved ids
 * (`ack` 0x32, `window` 0x33, `rotate` 0x54) have no spec and are NOT here:
 * they arrive as unknown critical types. Unknown types are handled by the
 * frame reader (critical → `unknown_type`, optional range → skip).
 */
export const MESSAGE_SPECS: readonly MessageSpec<unknown>[] = Object.freeze([
  helloSpec,
  welcomeSpec,
  attestSpec,
  readySpec,
  opSpec,
  resultSpec,
  errorSpec,
  eventSpec,
  eventAckSpec,
  pingSpec,
  pongSpec,
  drainSpec,
  drainAckSpec,
  enrollSpec,
  enrollResultSpec,
  renewSpec,
  certNextSpec,
  byeSpec,
]);

const SPECS_BY_TYPE = new Map<number, MessageSpec<unknown>>(
  MESSAGE_SPECS.map((spec) => [spec.type, spec]),
);

const SPECS_BY_NAME = new Map<string, MessageSpec<unknown>>(
  MESSAGE_SPECS.map((spec) => [spec.name, spec]),
);

const SPECS_BY_KIND = new Map<MessageKind, MessageSpec<unknown>>(
  MESSAGE_SPECS.map((spec) => [spec.kind, spec]),
);

/** Registry entry for a header type byte, or `undefined` if the id is unassigned. */
export function getMessageSpec(type: number): MessageSpec<unknown> | undefined {
  return SPECS_BY_TYPE.get(type);
}

export function getMessageSpecByName(name: string): MessageSpec<unknown> | undefined {
  return SPECS_BY_NAME.get(name);
}

/**
 * Registry entry for a message discriminant. Every `WireMessageType` has one:
 * the key type here is the same literal union the messages carry.
 */
export function findMessageSpecByKind(kind: WireMessageType): MessageSpec<unknown> | undefined {
  return SPECS_BY_KIND.get(kind);
}
