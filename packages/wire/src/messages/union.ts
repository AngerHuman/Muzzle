import type { Bye, Drain, DrainAck, Ping, Pong } from "./control";
import type { CertNext, Enroll, EnrollResult, Renew } from "./enrollment";
import type { Event, EventAck } from "./events";
import type { Attest, Hello, Ready, Welcome } from "./handshake";
import type { ErrorMessage, Op, OpCancel, OpResult } from "./ops";

/**
 * The typed message union: what a host may send or receive, and what the
 * kernel encodes, frames and delivers.
 *
 * Every member carries a literal `type` discriminant. On the wire it is the
 * header's type byte; in the encoded JSON body it is absent — the encoders cut
 * it out, so a message can never describe itself as a different type than the
 * frame that carries it.
 */

/** Messages exchanged by the hosts; the kernel treats them as opaque payload. */
export type DomainMessage =
  | Hello
  | Welcome
  | Attest
  | Ready
  | Op
  | OpResult
  | OpCancel
  | ErrorMessage
  | Event
  | EventAck
  | Drain
  | DrainAck
  | Enroll
  | EnrollResult
  | Renew
  | CertNext;

/**
 * Kernel-plane messages. The kernel encodes and consumes them itself: they
 * never surface through a host-facing listener.
 */
export type KernelMessage = Ping | Pong | Bye;

/** Everything that travels inside a v2 frame. */
export type WireMessage = DomainMessage | KernelMessage;

// Host-facing discriminants deliberately live in `@muzzle/tunnel` as
// `WireMessageType` (= `DomainMessage["type"]`): hosts never see the kernel
// plane, and two same-named unions with different memberships were a trap.
