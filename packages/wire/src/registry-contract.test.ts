import { describe, expect, test } from "bun:test";
import { MESSAGE_TYPE } from "./messages/constants";
import { MESSAGE_ENTRIES } from "./registry";

/**
 * CI comparison between the two owners of "which v2 type bytes exist"
 * (SSOT F26): the `MESSAGE_TYPE` enum (messages/constants.ts) and the
 * `MESSAGE_CLASSES` registration list (registry.ts). The `@WireMessage`
 * decorator enforces enum membership at class-definition time; this test
 * pins the reverse direction, so a new enum member with no message class —
 * or a registered class whose byte the enum does not name — fails here
 * loudly instead of drifting silently. The golden tests stay independent
 * checks of the wire bytes themselves.
 */

/**
 * Ids that are taken but have no v2 message and are NOT in the registry —
 * mirrors the documented reserved set in messages/constants.ts (`ack` 0x32,
 * `window` 0x33, `rotate` 0x54). An inbound frame with one of these ids is an
 * unknown critical type.
 */
const RESERVED_TYPES: readonly MESSAGE_TYPE[] = [
  MESSAGE_TYPE.ACK,
  MESSAGE_TYPE.WINDOW,
  MESSAGE_TYPE.ROTATE,
];

const registeredTypes = new Set(MESSAGE_ENTRIES.map((entry) => entry.type));

/** Every numeric member of the enum (the reverse-mapping names are filtered out). */
const enumMembers = (Object.values(MESSAGE_TYPE) as unknown[]).filter(
  (value): value is MESSAGE_TYPE => typeof value === "number",
);

describe("wire registry <-> MESSAGE_TYPE contract", () => {
  test("every enum member is either registered or explicitly reserved", () => {
    const missing = enumMembers
      .filter((member) => !registeredTypes.has(member) && !RESERVED_TYPES.includes(member))
      .map((member) => `${MESSAGE_TYPE[member]} (0x${member.toString(16)})`);
    expect(missing).toEqual([]);
  });

  test("every registered entry carries an enum-named type byte", () => {
    const unnamed = MESSAGE_ENTRIES.filter((entry) => MESSAGE_TYPE[entry.type] === undefined).map(
      (entry) => `${entry.name} (0x${entry.type.toString(16)})`,
    );
    expect(unnamed).toEqual([]);
  });

  test("the reserved ids are not registered", () => {
    const reservedButRegistered = RESERVED_TYPES.filter((type) => registeredTypes.has(type)).map(
      (type) => `${MESSAGE_TYPE[type]} (0x${type.toString(16)})`,
    );
    expect(reservedButRegistered).toEqual([]);
  });

  test("no two entries share a type byte", () => {
    expect(registeredTypes.size).toBe(MESSAGE_ENTRIES.length);
  });
});
