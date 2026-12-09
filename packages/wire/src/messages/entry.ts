/**
 * One entry in the static message registry: the identity of a type byte plus
 * the DTO that validates its body.
 *
 * The DTO is a `@muzzle/validator` class — its decorators ARE the schema — and
 * `compile()` turns them into a plan exactly once, when the entry is built.
 * Nothing about a field is described twice.
 */

import { type CompiledValidator, compile } from "@muzzle/validator";
import type { WireMessage, WireMessageType } from "./union";

export interface MessageEntry {
  readonly type: number;
  /** The literal discriminant every decoded value carries; the type byte. */
  readonly kind: WireMessageType;
  readonly name: string;
  readonly maxBody: number;
  /** `compile(dto)`, resolved once at module init; unknown keys are stripped. */
  readonly validate: CompiledValidator<unknown>;
  /**
   * Value for a zero-length body. The frame reader only lets an empty body
   * through for entries that declare `empty` (`ping`/`pong`); the omitted
   * object is replaced by these defaults instead of by a schema with optional
   * fields.
   */
  readonly empty?: () => WireMessage;
}

/** What `defineMessage` takes: the entry's identity plus the DTO to compile. */
interface MessageEntryInput extends Omit<MessageEntry, "validate"> {
  readonly dto: new () => unknown;
}

/**
 * Builds a registry entry, compiling its DTO exactly once. The DTO itself is
 * not stored: `validate` is its only consumer, and the compiled plan is the
 * schema.
 */
export function defineMessage(entry: MessageEntryInput): MessageEntry {
  const { dto, ...rest } = entry;
  return Object.freeze({ ...rest, validate: compile(dto) });
}
