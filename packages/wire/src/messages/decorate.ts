/**
 * The registry side of `@WireMessage`: the decorator files a message class's
 * identity here; `messageFor` compiles its schema exactly once and is the
 * only reader — the registry (`registry.ts`) is the only caller.
 *
 * Deliberately NOT exported from `index.ts`: its `WireMessage` function would
 * collide with the `WireMessage` message-union type the package exports.
 */

import { compile } from "@muzzle/validator";
import { MESSAGE_TYPE } from "./constants";
import type { BaseWireMessage, MessageEntry } from "./entry";

/** What the decorator records: everything except the compiled schema. */
interface MessageIdentity {
  readonly type: MESSAGE_TYPE;
  readonly name: string;
  readonly maxBody: number;
}

/** Every decorated message class and what the decorator recorded about it. */
const identities = new WeakMap<new () => BaseWireMessage, MessageIdentity>();

/** The compiled entry, built by `messageFor` on first access. */
const entries = new WeakMap<new () => BaseWireMessage, MessageEntry>();

/**
 * Marks a message class as a registry member.
 *
 * The class decorator runs after the field decorators (TC39 order), so the
 * field schema is complete by then — but Bun attaches the decorator metadata
 * (`Symbol.metadata`) to the constructor only at class finalization, after
 * this decorator has run. Compiling here would therefore cache an empty
 * plan, so the compilation itself is deferred to `messageFor`, which the
 * registry calls once per class at module init — after finalization.
 *
 * The `type` discriminant is read from an instance: it is a field initializer,
 * which has not run on the constructor itself. The name is the enum's reverse
 * mapping; the fallback covers an id the enum does not name
 * (`noUncheckedIndexedAccess`).
 *
 * The parameter type is the message-class shape rather than the bare
 * `ClassDecorator` generic: TS 7 types that as `TFunction extends Function`,
 * which carries no constructor signature to read `type` from.
 */
export function WireMessage(spec: {
  maxBody: number;
}): (target: new () => BaseWireMessage) => void {
  return (target) => {
    const type = new target().type;
    // The reverse mapping is the membership check: it catches both a missing
    // initializer (`undefined`) and a number outside the enum. Reserved ids
    // (`ACK`/`WINDOW`/`ROTATE`) are enum members, so the identity test is what
    // keeps them out of the registry.
    const name = MESSAGE_TYPE[type];
    if (name === undefined) {
      throw new Error(`${target.name}: readonly type must be a MESSAGE_TYPE member`);
    }
    identities.set(target, { type, name, maxBody: spec.maxBody });
  };
}

/**
 * The registry entry a decorated message class owns, compiled exactly once;
 * throws when the class carries no `@WireMessage`.
 */
export function messageFor(dto: new () => BaseWireMessage): MessageEntry {
  const cached = entries.get(dto);
  if (cached !== undefined) return cached;

  const identity = identities.get(dto);
  if (identity === undefined) {
    throw new Error(`${dto.name} is not a @WireMessage`);
  }

  const entry: MessageEntry = Object.freeze({
    ...identity,
    ctor: dto,
    validate: compile(dto),
  });
  entries.set(dto, entry);
  return entry;
}
