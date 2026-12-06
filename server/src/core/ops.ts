/**
 * Transport-neutral ops contract shared by the hub domain and its ops adapter.
 *
 * It lives in `core/` so `features/hub` (which owns the port) and
 * `features/secrets` (which implements it) can both depend on it without
 * importing each other: hub already depends on stats, stats on secrets, so a
 * secrets → hub import would close a feature cycle.
 */

import type { OpLogStatus } from "@muzzle/protocol";

/** The slice of a live connection an ops handler is allowed to touch. */
export interface OpsPeer {
  readonly identity: { readonly exclaveId: string };
  /**
   * Sends a JSON payload; false ⇒ the frame did not leave whole (the socket is gone
   * or its send window is full). Never throws. Not an ack: true means the transport
   * accepted the bytes, not that the exclave received them.
   */
  send(payload: unknown): boolean;
}

/** Limits the server advertises in `welcome.limits` (client mirrors them). */
export interface ExclaveOpsLimits {
  maxOpFrameBytes: number;
  maxConcurrentOps: number;
  opsPerWindow: number;
  windowMs: number;
  sessionStaleMs: number;
}

/** What the ops handler tells the hub to put in `welcome`. */
export interface ExclaveOpsDescriptor {
  protocolVersion: number;
  capabilities: readonly string[];
  limits: ExclaveOpsLimits;
}

/** Outcome of dispatching one `op` frame, used for audit logging. */
export interface OpOutcome {
  status: OpLogStatus;
  errorCode: string | null;
  /** Set when the op touched an external source; absent for local ops. */
  sourceId?: string;
}

/**
 * The hub routes op messages to this handler; it never closes sockets and
 * promises never to reject (any defect becomes a `server_error` frame).
 */
export interface ExclaveOpsHandler<Peer extends OpsPeer = OpsPeer> {
  describe(): ExclaveOpsDescriptor;
  handle(conn: Peer, payload: Record<string, unknown>): Promise<OpOutcome>;
  /** An oversized frame; the handler owns the error code/message. */
  oversize(conn: Peer, bytes: number): void;
}
