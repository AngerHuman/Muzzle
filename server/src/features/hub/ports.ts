import type { AppContext } from "../../core/context";
import type { CloseReason } from "./types";

export interface EnclaveIdentity {
  enclaveId: string;
  remoteAddr: string | null;
  userAgent: string | null;
  /** Ambient per-socket context, re-entered in every WS event handler. */
  ctx: AppContext;
}

/**
 * Live connection as the domain sees it. No Bun types, no `.ws`: the WS
 * mechanics live in the adapter that created this object.
 */
export interface EnclaveConnection {
  readonly identity: EnclaveIdentity;
  /** Set by the hub once the session row exists (`admit`). */
  sessionId: string;
  lastActivity: number;
  closeReason?: CloseReason;
  /** Sends a JSON payload; false ⇒ the channel is dead or full. Never throws. */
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

/** Limits the server advertises in `welcome.limits` (client mirrors them). */
export interface EnclaveOpsLimits {
  maxOpFrameBytes: number;
  maxConcurrentOps: number;
  opsPerWindow: number;
  windowMs: number;
  sessionStaleMs: number;
}

/** What the ops handler tells the hub to put in `welcome`. */
export interface EnclaveOpsDescriptor {
  protocolVersion: number;
  capabilities: readonly string[];
  limits: EnclaveOpsLimits;
}

/** The hub routes op messages to this handler; it never closes sockets. */
export interface EnclaveOpsHandler {
  describe(): EnclaveOpsDescriptor;
  handle(conn: EnclaveConnection, payload: Record<string, unknown>): void;
  /** An oversized frame; the handler owns the error code/message. */
  oversize(conn: EnclaveConnection, bytes: number): void;
}

/** The ops protocol version advertised in `welcome.protocolVersion`. */
export const ENCLAVE_PROTOCOL_VERSION = 1;

/**
 * Methods the server accepts in M2; served in `welcome.capabilities`.
 * M3 adds `"secrets.rest"` additively — old binaries light the tool up from it.
 */
export const ENCLAVE_OPS_CAPABILITIES = ["secrets.list", "secrets.get", "secrets.inject"] as const;

/** Per-connection in-flight op cap; enforced by the ops handler, advertised in welcome. */
export const MAX_CONCURRENT_OPS = 4;

export interface EnclaveTransportEvents {
  /** Slot arbitration happens here: one live connection per enclave. */
  admit(conn: EnclaveConnection): AdmitDecision;
  message(conn: EnclaveConnection, payload: Record<string, unknown>): void;
  /** A pre-parse frame over the cap; the ops handler owns the error frame. */
  oversize(conn: EnclaveConnection, bytes: number): void;
  /** A liveness signal that is not a domain message (WS pong frames today). */
  heartbeat(conn: EnclaveConnection): void;
  /** The adapter already mapped the observed close code to a reason. */
  closed(conn: EnclaveConnection, reason: CloseReason): void;
}

export interface AdminChannel {
  /** Sends a JSON payload; false ⇒ the channel is dead or full. Never throws. */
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
  broadcast(payload: unknown): void;
  shutdown(): void;
}
