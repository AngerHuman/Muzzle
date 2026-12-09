/**
 * One entry in the static message registry: the identity of a type byte plus
 * the DTO that validates its body.
 *
 * The DTO is a `@muzzle/validator` class — its decorators ARE the schema — and
 * `compile()` turns them into a plan exactly once, when the entry is built.
 * Nothing about a field is described twice.
 */

import { type CompiledValidator, compile } from "@muzzle/validator";
import type { MessageKind } from "./constants";
import type { WireMessage } from "./union";

/**
 * The plane a message belongs to. The kernel plane (`ping`/`pong`/`bye`) is
 * encoded and consumed by the kernel itself; domain messages are opaque
 * payload for the hosts. Direction of travel is host policy (Step 2) and is
 * deliberately NOT part of the entry.
 */
export type MessagePlane = "kernel" | "domain";

export interface MessageEntry {
  readonly type: number;
  /** The literal discriminant every decoded value carries; the type byte. */
  readonly kind: MessageKind;
  readonly name: string;
  readonly plane: MessagePlane;
  readonly maxBody: number;
  /** The decorated class the body is validated against; never instantiated. */
  readonly dto: new () => unknown;
  /** `compile(dto)`, resolved once at module init; unknown keys are stripped. */
  readonly validate: CompiledValidator<unknown>;
  /**
   * Value for a zero-length body. The frame reader only lets an empty body
   * through for `ping`/`pong` (`EMPTY_BODY_TYPES`); the omitted object is
   * replaced by these defaults instead of by a schema with optional fields.
   */
  readonly empty?: () => WireMessage;
}

/** Builds a registry entry, compiling its DTO exactly once. */
export function defineMessage(entry: Omit<MessageEntry, "validate">): MessageEntry {
  return Object.freeze({ ...entry, validate: compile(entry.dto) });
}
