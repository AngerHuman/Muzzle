import type { AdminEvent } from "@muzzle/protocol";
import type { AppContext } from "../../core/context";
import type { ExclaveOpsHandler as CoreExclaveOpsHandler, OpsPeer } from "../../core/ops";
import type { CloseReason } from "./types";

export type { ExclaveOpsDescriptor, ExclaveOpsLimits } from "../../core/ops";

export interface ExclaveIdentity {
  exclaveId: string;
  remoteAddr: string | null;
  userAgent: string | null;
  /** Ambient per-socket context, re-entered in every WS event handler. */
  ctx: AppContext;
}

/**
 * Live connection as the domain sees it. No Bun types, no `.ws`: the WS
 * mechanics live in the adapter that created this object.
 */
export interface ExclaveConnection extends OpsPeer {
  readonly identity: ExclaveIdentity;
  /** Set by the hub once the session row exists (`admit`). */
  sessionId: string;
  lastActivity: number;
  closeReason?: CloseReason;
  /**
   * Sends a JSON payload; false ⇒ the frame did not leave whole (socket gone or its
   * send window full). Never throws. Not an ack — see `OpsPeer.send`.
   */
  send(payload: unknown): boolean;
  /** D7: the adapter maps the reason to the WS close code. Never throws. */
  close(reason: CloseReason): void;
  /** Transport keepalive; a no-op is allowed. Never throws. */
  ping(): void;
}

/**
 * Newcomer arbitration result; the ADAPTER turns "conflict" into close `4409`
 * (a protocol error, never a session close reason).
 */
export type AdmitDecision = { type: "accept" } | { type: "conflict" };

/** The hub routes op messages to this handler; it never closes sockets. The handler only sees the OpsPeer slice (identity + send). */
export type ExclaveOpsHandler = CoreExclaveOpsHandler<OpsPeer>;

export interface ExclaveTransportEvents {
  /** Slot arbitration happens here: one live connection per exclave. */
  admit(conn: ExclaveConnection): AdmitDecision;
  message(conn: ExclaveConnection, payload: Record<string, unknown>): void;
  /** A pre-parse frame over the cap; the ops handler owns the error frame. */
  oversize(conn: ExclaveConnection, bytes: number): void;
  /** A liveness signal that is not a domain message (WS pong frames today). */
  heartbeat(conn: ExclaveConnection, at?: number): void;
  /** The adapter already mapped the observed close code to a reason. */
  closed(conn: ExclaveConnection, reason: CloseReason): void;
}

export interface AdminChannel {
  /**
   * Sends a JSON payload; false ⇒ the frame did not leave whole (socket gone or its
   * send window full). Never throws.
   */
  send(payload: unknown): boolean;
  /**
   * Admin closes are code-driven (`4408`/`1001`), not session-reason driven.
   * Never throws.
   */
  close(code: number, reason: string): void;
  /** Transport keepalive; a no-op is allowed. Never throws. */
  ping(): void;
}

export interface AdminNotifications {
  /** The adapter calls this on open; the domain replies with a snapshot. */
  subscribe(channel: AdminChannel): void;
  unsubscribe(channel: AdminChannel): void;
  /** Any sign of life from an admin channel. */
  heartbeat(channel: AdminChannel): void;
  /**
   * A recognized request frame (`resync`, `logs.watch`, `logs.unwatch`)
   * already JSON-parsed by the adapter. Validation and deny-by-default live
   * here.
   */
  request(channel: AdminChannel, payload: Record<string, unknown>): void;
  broadcast(payload: AdminEvent): void;
  shutdown(): void;
}

/**
 * Type guard for the hub's dual-sided heartbeat/subscribe surface: an exclave
 * connection carries `identity`, an admin channel does not.
 */
export function isExclaveConnection(
  peer: ExclaveConnection | AdminChannel,
): peer is ExclaveConnection {
  return "identity" in peer;
}
