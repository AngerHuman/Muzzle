/**
 * Executable spec for the phase/direction tables.
 *
 * The table is data, so the tests are the proof: completeness against the wire
 * registry, one golden row per domain message, and the derived per-role views
 * staying mutually consistent.
 */

import { describe, expect, test } from "bun:test";
import { MESSAGE_ENTRIES, MESSAGE_TYPE } from "@muzzle/wire";
import {
  INBOUND_ALLOWED,
  inboundSet,
  isInboundAllowed,
  isOutboundAllowed,
  MESSAGE_PHASE_RULES,
  type MessageDirection,
  OUTBOUND_ALLOWED,
  outboundSet,
  PHASE_ROLES,
  type PhaseRule,
  PROTOCOL_PHASES,
  type ProtocolPhase,
} from "./phases";
import type { WireMessageType } from "./types";

const KERNEL_PLANE: readonly number[] = [MESSAGE_TYPE.PING, MESSAGE_TYPE.PONG, MESSAGE_TYPE.BYE];

const RESERVED: readonly number[] = [MESSAGE_TYPE.ACK, MESSAGE_TYPE.WINDOW, MESSAGE_TYPE.ROTATE];

const DOMAIN_TYPES: readonly WireMessageType[] = MESSAGE_ENTRIES.map((entry) => entry.type)
  .filter((type) => !KERNEL_PLANE.includes(type))
  .sort((a, b) => a - b) as WireMessageType[];

/** The protocol as agreed: one row per domain message, in registry order. */
const GOLDEN: readonly (readonly [WireMessageType, MessageDirection, readonly ProtocolPhase[]])[] =
  [
    [MESSAGE_TYPE.HELLO, "exclaveToHub", ["handshaking"]],
    [MESSAGE_TYPE.WELCOME, "hubToExclave", ["handshaking"]],
    [MESSAGE_TYPE.ATTEST, "exclaveToHub", ["handshaking"]],
    [MESSAGE_TYPE.READY, "hubToExclave", ["handshaking"]],
    [MESSAGE_TYPE.OP, "exclaveToHub", ["ready", "draining"]],
    [MESSAGE_TYPE.RESULT, "hubToExclave", ["ready", "draining"]],
    [MESSAGE_TYPE.ERROR, "hubToExclave", ["handshaking", "ready", "draining"]],
    [MESSAGE_TYPE.EVENT, "hubToExclave", ["ready", "draining"]],
    [MESSAGE_TYPE.EVENT_ACK, "exclaveToHub", ["ready", "draining"]],
    [MESSAGE_TYPE.DRAIN, "hubToExclave", ["ready", "draining"]],
    [MESSAGE_TYPE.DRAIN_ACK, "exclaveToHub", ["ready", "draining"]],
    [MESSAGE_TYPE.ENROLL, "exclaveToHub", ["handshaking"]],
    [MESSAGE_TYPE.ENROLL_RESULT, "hubToExclave", ["handshaking"]],
    [MESSAGE_TYPE.RENEW, "exclaveToHub", ["ready", "draining"]],
    [MESSAGE_TYPE.CERT_NEXT, "hubToExclave", ["ready", "draining"]],
  ];

const ruleAt = (type: number): PhaseRule | undefined =>
  (MESSAGE_PHASE_RULES as Readonly<Record<number, PhaseRule>>)[type];

const sorted = (types: Iterable<WireMessageType>): WireMessageType[] =>
  [...types].sort((a, b) => a - b);

describe("phase rules", () => {
  test("cover exactly the 15 domain messages, no kernel-plane and no reserved ids", () => {
    expect(
      Object.keys(MESSAGE_PHASE_RULES)
        .map(Number)
        .sort((a, b) => a - b),
    ).toEqual([...DOMAIN_TYPES]);
    expect(DOMAIN_TYPES).toHaveLength(15);

    for (const type of KERNEL_PLANE) expect(ruleAt(type)).toBeUndefined();
    for (const type of RESERVED) expect(ruleAt(type)).toBeUndefined();
  });

  test("match the golden matrix row by row", () => {
    expect(GOLDEN).toHaveLength(DOMAIN_TYPES.length);

    for (const [type, direction, phases] of GOLDEN) {
      expect(MESSAGE_PHASE_RULES[type]).toEqual({ directions: [direction], phases });
    }
  });

  test("every row has at least one phase and one direction from the known sets", () => {
    for (const [type, rule] of Object.entries(MESSAGE_PHASE_RULES)) {
      expect(rule.phases.length).toBeGreaterThan(0);
      expect(rule.directions.length).toBeGreaterThan(0);
      for (const phase of rule.phases) expect(PROTOCOL_PHASES).toContain(phase);
      for (const direction of rule.directions) {
        expect(["exclaveToHub", "hubToExclave"]).toContain(direction);
      }
      expect(MESSAGE_TYPE[Number(type)]).toBeDefined();
    }
  });

  test("pins the decisions that are easy to undo by accident", () => {
    // DRAIN/OP race: the op survives, the hub answers with a retryable error.
    expect(isInboundAllowed("hub", "draining", MESSAGE_TYPE.OP)).toBe(true);
    // In-flight work may still finish while draining.
    expect(isInboundAllowed("exclave", "draining", MESSAGE_TYPE.RESULT)).toBe(true);
    expect(isInboundAllowed("exclave", "draining", MESSAGE_TYPE.CERT_NEXT)).toBe(true);
    // Admission refusal is a handshaking message with a null opId.
    expect(isInboundAllowed("exclave", "handshaking", MESSAGE_TYPE.ERROR)).toBe(true);
    // Handshake traffic never moves once ready.
    expect(isInboundAllowed("hub", "ready", MESSAGE_TYPE.HELLO)).toBe(false);
    expect(isInboundAllowed("exclave", "ready", MESSAGE_TYPE.READY)).toBe(false);
    // A renewal is initiated only in ready, but one already in flight when the
    // drain arrives is tolerated and answered with a retryable error.
    expect(isInboundAllowed("hub", "ready", MESSAGE_TYPE.RENEW)).toBe(true);
    expect(isInboundAllowed("hub", "draining", MESSAGE_TYPE.RENEW)).toBe(true);
    // New app traffic waits for admission and stops at the drain.
    expect(isInboundAllowed("hub", "handshaking", MESSAGE_TYPE.OP)).toBe(false);
    expect(isInboundAllowed("hub", "handshaking", MESSAGE_TYPE.DRAIN)).toBe(false);
    // Enrollment is the pre-hello alternative branch.
    expect(isInboundAllowed("hub", "handshaking", MESSAGE_TYPE.ENROLL)).toBe(true);
    expect(isInboundAllowed("hub", "ready", MESSAGE_TYPE.ENROLL)).toBe(false);
  });
});

describe("derived per-role views", () => {
  test("inbound of one role is outbound of the other, phase by phase", () => {
    for (const phase of PROTOCOL_PHASES) {
      expect(sorted(inboundSet("hub", phase))).toEqual(sorted(outboundSet("exclave", phase)));
      expect(sorted(inboundSet("exclave", phase))).toEqual(sorted(outboundSet("hub", phase)));
    }
  });

  test("roles share a message only when the rule is bidirectional", () => {
    for (const phase of PROTOCOL_PHASES) {
      const hub = inboundSet("hub", phase);
      for (const type of inboundSet("exclave", phase)) {
        expect(hub.has(type)).toBe(MESSAGE_PHASE_RULES[type].directions.length > 1);
      }
    }
  });

  test("every phase lets each role receive something", () => {
    for (const phase of PROTOCOL_PHASES) {
      for (const role of PHASE_ROLES) expect(inboundSet(role, phase).size).toBeGreaterThan(0);
    }
  });

  test("no kernel-plane or reserved id ever reaches a host", () => {
    for (const phase of PROTOCOL_PHASES) {
      for (const role of PHASE_ROLES) {
        for (const type of [...KERNEL_PLANE, ...RESERVED]) {
          expect(inboundSet(role, phase).has(type as WireMessageType)).toBe(false);
          expect(outboundSet(role, phase).has(type as WireMessageType)).toBe(false);
        }
      }
    }
  });

  test("the predicate and the set agree for every cell", () => {
    for (const phase of PROTOCOL_PHASES) {
      for (const role of PHASE_ROLES) {
        for (const type of DOMAIN_TYPES) {
          expect(isInboundAllowed(role, phase, type)).toBe(inboundSet(role, phase).has(type));
          expect(isOutboundAllowed(role, phase, type)).toBe(outboundSet(role, phase).has(type));
        }
      }
    }
  });

  test("the exported tables expose the same sets as the accessors", () => {
    for (const phase of PROTOCOL_PHASES) {
      for (const role of PHASE_ROLES) {
        expect(INBOUND_ALLOWED[role][phase]).toBe(inboundSet(role, phase));
        expect(OUTBOUND_ALLOWED[role][phase]).toBe(outboundSet(role, phase));
      }
    }
  });
});
