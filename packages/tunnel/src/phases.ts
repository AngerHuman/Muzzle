/**
 * Protocol phase and direction tables for the hosts.
 *
 * The kernel is phase-blind and the wire is a pure codec, so the question
 * "which message may this side send or receive right now?" is answered here,
 * in one place, and enforced by `ExclaveSession` / `HubServer`. The design doc
 * used to say both "tables live in `@muzzle/wire`" and "each host keeps its
 * own"; this module is the single source, and each host gets its own view of
 * it through `inboundSet` / `outboundSet`.
 *
 * Kernel-plane frames (`ping`/`pong`/`bye`) are absent on purpose: the kernel
 * consumes them before the host listener, and the frame reader rejects reserved
 * ids and skips `0x80+` optional frames, so a host never sees any of them.
 */

import { MESSAGE_TYPE } from "@muzzle/wire";
import type { WireMessageType } from "./types";

/** Phases a host moves through within one connection. The kernel never sees them. */
export const PROTOCOL_PHASES = ["handshaking", "ready", "draining"] as const;
export type ProtocolPhase = (typeof PROTOCOL_PHASES)[number];

/** The two hosts. The kernel is neither. */
export const PHASE_ROLES = ["exclave", "hub"] as const;
export type PhaseRole = (typeof PHASE_ROLES)[number];

/** Who may send a message. An array so a later bidirectional message needs no new shape. */
export type MessageDirection = "exclaveToHub" | "hubToExclave";

export interface PhaseRule {
  /** Phases in which the message may be sent at all. */
  readonly phases: readonly ProtocolPhase[];
  /** Who may send it. The other role is the only receiver. */
  readonly directions: readonly MessageDirection[];
}

/**
 * Every domain message, keyed by its discriminant. Typed as a full `Record`,
 * so adding a message class to the wire registry without a row here stops the
 * build instead of silently escaping the whitelist.
 *
 * `error` is allowed while handshaking because it carries an admission refusal
 * (`opId: null`) before the hub closes. `op` and `renew` are allowed while
 * draining to survive the DRAIN race: the exclave may have sent them just
 * before the drain arrived, and the hub answers with a retryable `error`
 * instead of tearing the tunnel down. The `phases` list says what may appear
 * on the wire; whether the host *initiates* a message in that phase (e.g. it
 * stops new ops and renewals once draining) is host policy.
 */
export const MESSAGE_PHASE_RULES: Readonly<Record<WireMessageType, PhaseRule>> = {
  [MESSAGE_TYPE.HELLO]: { directions: ["exclaveToHub"], phases: ["handshaking"] },
  [MESSAGE_TYPE.WELCOME]: { directions: ["hubToExclave"], phases: ["handshaking"] },
  [MESSAGE_TYPE.ATTEST]: { directions: ["exclaveToHub"], phases: ["handshaking"] },
  [MESSAGE_TYPE.READY]: { directions: ["hubToExclave"], phases: ["handshaking"] },
  [MESSAGE_TYPE.ENROLL]: { directions: ["exclaveToHub"], phases: ["handshaking"] },
  [MESSAGE_TYPE.ENROLL_RESULT]: { directions: ["hubToExclave"], phases: ["handshaking"] },
  [MESSAGE_TYPE.OP]: { directions: ["exclaveToHub"], phases: ["ready", "draining"] },
  [MESSAGE_TYPE.RESULT]: { directions: ["hubToExclave"], phases: ["ready", "draining"] },
  [MESSAGE_TYPE.ERROR]: {
    directions: ["hubToExclave"],
    phases: ["handshaking", "ready", "draining"],
  },
  [MESSAGE_TYPE.EVENT]: { directions: ["hubToExclave"], phases: ["ready", "draining"] },
  [MESSAGE_TYPE.EVENT_ACK]: { directions: ["exclaveToHub"], phases: ["ready", "draining"] },
  [MESSAGE_TYPE.DRAIN]: { directions: ["hubToExclave"], phases: ["ready", "draining"] },
  [MESSAGE_TYPE.DRAIN_ACK]: { directions: ["exclaveToHub"], phases: ["ready", "draining"] },
  [MESSAGE_TYPE.RENEW]: { directions: ["exclaveToHub"], phases: ["ready", "draining"] },
  [MESSAGE_TYPE.CERT_NEXT]: { directions: ["hubToExclave"], phases: ["ready", "draining"] },
};

type AllowedByPhase = Readonly<Record<ProtocolPhase, ReadonlySet<WireMessageType>>>;
export type PhaseTable = Readonly<Record<PhaseRole, AllowedByPhase>>;

function senderOf(direction: MessageDirection): PhaseRole {
  return direction === "exclaveToHub" ? "exclave" : "hub";
}

function receiverOf(direction: MessageDirection): PhaseRole {
  return direction === "exclaveToHub" ? "hub" : "exclave";
}

function buildTable(side: "inbound" | "outbound"): PhaseTable {
  const table = {} as Record<PhaseRole, Record<ProtocolPhase, Set<WireMessageType>>>;
  for (const role of PHASE_ROLES) {
    const byPhase = {} as Record<ProtocolPhase, Set<WireMessageType>>;
    for (const phase of PROTOCOL_PHASES) byPhase[phase] = new Set<WireMessageType>();
    table[role] = byPhase;
  }

  for (const [key, rule] of Object.entries(MESSAGE_PHASE_RULES)) {
    const type = Number(key) as WireMessageType;
    for (const phase of rule.phases) {
      for (const direction of rule.directions) {
        const role = side === "inbound" ? receiverOf(direction) : senderOf(direction);
        table[role][phase].add(type);
      }
    }
  }

  return table;
}

/** What each role may receive, per phase. */
export const INBOUND_ALLOWED: PhaseTable = buildTable("inbound");

/** What each role may send, per phase. */
export const OUTBOUND_ALLOWED: PhaseTable = buildTable("outbound");

/** Messages `role` may receive while in `phase`. */
export function inboundSet(role: PhaseRole, phase: ProtocolPhase): ReadonlySet<WireMessageType> {
  return INBOUND_ALLOWED[role][phase];
}

/** Messages `role` may send while in `phase`. */
export function outboundSet(role: PhaseRole, phase: ProtocolPhase): ReadonlySet<WireMessageType> {
  return OUTBOUND_ALLOWED[role][phase];
}

/** Whether `role` may receive `type` while in `phase`; hosts close 1002 when false. */
export function isInboundAllowed(
  role: PhaseRole,
  phase: ProtocolPhase,
  type: WireMessageType,
): boolean {
  return INBOUND_ALLOWED[role][phase].has(type);
}

/** Whether `role` may send `type` while in `phase`; a false here is a host bug. */
export function isOutboundAllowed(
  role: PhaseRole,
  phase: ProtocolPhase,
  type: WireMessageType,
): boolean {
  return OUTBOUND_ALLOWED[role][phase].has(type);
}
