/**
 * The identity every wire message shares, plus the registry entry the codec
 * looks up for it.
 *
 * `BaseWireMessage` lives here as a type-only module member on purpose: the
 * message classes implement it, `union.ts` imports the classes, and a runtime
 * import in this direction would close a cycle.
 */

import type { CompiledValidator } from "@muzzle/validator";
import type { MESSAGE_TYPE } from "./constants";

/** The discriminant every wire message carries: the type byte itself. */
export interface BaseWireMessage {
  readonly type: MESSAGE_TYPE;
}

/**
 * One entry in the static message registry: the identity of a type byte plus
 * the validator for its body.
 *
 * Entries are built by the `@WireMessage` class decorator
 * (`messages/decorate.ts`), which compiles the decorated class exactly once —
 * its decorators ARE the schema — so nothing about a field is described twice.
 */
export interface MessageEntry {
  readonly type: MESSAGE_TYPE;
  readonly name: string;
  readonly maxBody: number;
  /** `compile(dto)`, resolved once at module init; unknown keys are stripped. */
  readonly validate: CompiledValidator<unknown>;
  /** The decorated class itself: `decodeMessage` instantiates it, so a decoded
   *  message is `instanceof` the same class a host would have `build`ed. */
  readonly ctor: new () => BaseWireMessage;
}
