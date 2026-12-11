/**
 * The shared base of the 18 message classes: one static `build` factory so
 * hosts and the codec construct messages the same way — a real instance whose
 * `instanceof` holds in both directions.
 *
 * Type-only imports on purpose: `entry.ts` keeps `BaseWireMessage` as a
 * type-only module member, so a runtime import here would close a cycle
 * (message classes → `base` → … → the classes).
 */

import type { MESSAGE_TYPE } from "./constants";
import type { BaseWireMessage } from "./entry";

/** Everything a message carries except its discriminant: what `build` takes. */
export type MessageFields<T extends BaseWireMessage> = Omit<T, "type">;

/**
 * Base of every message class. Deliberately has NO instance members: anything
 * on the prototype would leak into `MessageFields`' `Omit` and into the
 * encoded body — the field decorators and the subclass fields are the whole
 * schema.
 */
export abstract class WireMessageBase implements BaseWireMessage {
  abstract readonly type: MESSAGE_TYPE;

  /**
   * Constructs an instance from its fields; `type` comes from the class's own
   * field initializer, so a built message always carries its byte.
   */
  static build<T extends WireMessageBase>(this: new () => T, fields: MessageFields<T>): T {
    return Object.assign(new this(), fields);
  }
}
