/**
 * Transport-neutral ops contract shared by the hub domain and its ops adapter.
 *
 * It lives in `core/` so `features/hub` (which owns the port) and
 * `features/secrets` (which implements it) can both depend on it without
 * importing each other: hub already depends on stats, stats on secrets, so a
 * secrets → hub import would close a feature cycle.
 */

/** The slice of a live connection an ops handler is allowed to touch. */
export interface OpsPeer {
  readonly identity: { readonly enclaveId: string };
  /** Sends a JSON payload; false ⇒ the channel is dead or full. Never throws. */
  send(payload: unknown): boolean;
}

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
export interface EnclaveOpsHandler<Peer extends OpsPeer = OpsPeer> {
  describe(): EnclaveOpsDescriptor;
  handle(conn: Peer, payload: Record<string, unknown>): void;
  /** An oversized frame; the handler owns the error code/message. */
  oversize(conn: Peer, bytes: number): void;
}
