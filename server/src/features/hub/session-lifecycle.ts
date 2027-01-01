import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import { currentContext } from "../../core/context";
import { getExclaveRecord, recordConflict } from "../exclaves";
import {
  closeOpenExclaveSessions,
  closeSession,
  createSession,
  getSessionRow,
  toSessionRecord,
} from "../sessions";
import type { AdminBus } from "./admin-bus";
import type { AdmitDecision, ExclaveConnection } from "./ports";
import type { Presence } from "./presence";
import type { SlotRegistry } from "./slot-registry";
import type { CloseReason } from "./types";

/**
 * Session lifecycle: slot arbitration, session rows, and presence events.
 * Presence events and admin fan-out are delegated to `Presence` and `AdminBus`;
 * this module never inspects sockets. Op dispatch and audit logging live in
 * the transport adapter (`tunnel-ports.ts`).
 */
export class SessionLifecycle {
  constructor(
    private readonly db: Database,
    private readonly config: ServerConfig,
    private readonly slots: SlotRegistry,
    private readonly presence: Presence,
    private readonly adminBus: AdminBus,
    /**
     * Session-end notification (close, supersede, evict), fired exactly once
     * per session. Feature-owned audit policies close their in-memory state
     * through it; the hub's shutdown path notifies separately.
     */
    private readonly onSessionEnd?: (exclaveId: string, sessionId: string, reason: string) => void,
  ) {}

  /**
   * Slot arbitration for one newcomer: a fresh live slot is an incident (reject
   * the newcomer, keep the live session untouched), a stale one is displaced,
   * a free one is filled. The invariant "one active session per exclave" lives
   * here; the adapter translates the decision into close `4409`.
   */
  admit(conn: ExclaveConnection): AdmitDecision {
    const now = Date.now();
    const live = this.slots.get(conn.identity.exclaveId);

    if (live && now - live.lastActivity < this.config.sessionStaleMs) {
      this.rejectConflictingConnection(conn, now);
      return { type: "conflict" };
    }

    if (live) this.supersede(live);

    // T3: accept() reports its own failure — the newcomer must not be told
    // "accept" (and have staged handshake state committed for it) when the
    // session row could not be installed.
    return this.accept(conn, now) ? { type: "accept" } : { type: "error" };
  }

  /** The socket is gone: free the slot and close the session row. */
  closed(conn: ExclaveConnection, reason: CloseReason): void {
    const connection = this.slots.slotHolder(conn);
    if (!connection) return;

    this.slots.delete(connection.identity.exclaveId);
    this.presence.forget(connection);
    this.finishDisconnection(connection.identity.exclaveId, connection.sessionId, reason);
    this.onSessionEnd?.(connection.identity.exclaveId, connection.sessionId, reason);
  }

  /** Revocation: announce it, then kick the live socket (the close follows). */
  revokeExclave(exclaveId: string): void {
    const record = getExclaveRecord(this.db, exclaveId, this.presence);
    if (record) this.adminBus.broadcast({ type: "exclave.revoked", exclave: record });

    const connection = this.slots.get(exclaveId);
    if (connection) {
      connection.closeReason = "revoked";
      connection.close("revoked");
    }
  }

  /**
   * Hard delete: kick the live socket without broadcasting a `revoked` record
   * (the row is about to be gone, not revoked). The later `closed()` finds
   * no exclave row and stays silent — `exclaveDeleted` is the announcement.
   *
   * Deliberately NOT reused for conflict displacement (T3): this path skips
   * the session-row close and the disconnect broadcast on purpose, because
   * the row itself is being deleted. A conflict displace goes through
   * {@link supersedeExclave} instead.
   */
  evictExclave(exclaveId: string): void {
    const connection = this.slots.get(exclaveId);
    if (!connection) return;
    // Free the slot right away: between the kick landing and the row
    // deletion a binary can reconnect, and a doomed exclave must not make
    // it pay a 4409 kick plus a durable conflict count. `closed()` later
    // no-ops via `slotHolder`; session rows die with the FK cascade.
    // The touch bookkeeping must be dropped here, not there — the late
    // `closed()` never reaches its cleanup for an evicted connection.
    connection.closeReason = "revoked";
    this.slots.delete(exclaveId);
    this.presence.forget(connection);
    connection.close("revoked");
    // The late `closed()` no-ops via `slotHolder`, so the session-end
    // notification fires here, exactly once.
    this.onSessionEnd?.(exclaveId, connection.sessionId, "revoked");
  }

  /** Closes the session row and shows the disconnect to the admin channels. */
  finishDisconnection(exclaveId: string, sessionId: string, reason: CloseReason): void {
    closeSession(this.db, sessionId, reason);

    const exclave = getExclaveRecord(this.db, exclaveId, this.presence);
    const session = getSessionRow(this.db, sessionId);
    if (!exclave || !session) return;

    this.adminBus.broadcast({
      type: "exclave.disconnected",
      exclave,
      session: toSessionRecord(session),
    });
  }

  /**
   * Creates the session row and installs the slot. The v2 WELCOME is sent by
   * the tunnel kernel in `onHello` (tunnel-ports.ts), not here. Returns false
   * when the row could not be installed — every partial mutation is rolled
   * back (T3) so a failed admission leaves no slot, no row and no staged
   * state behind.
   */
  private accept(conn: ExclaveConnection, now: number): boolean {
    const { exclaveId, remoteAddr, userAgent } = conn.identity;
    let sessionId: string | undefined;
    try {
      // Guard: an open session row with no live connection (a leftover the
      // startup reconcile should have closed) must not linger behind the newcomer.
      closeOpenExclaveSessions(this.db, exclaveId, "server_restart");

      // The v2 transport mints the session id in `onHello` — the WELCOME the
      // client already saw carries it — so the row reuses it instead of
      // generating a second id; a connection without one gets a fresh UUID.
      const session = createSession(this.db, {
        exclaveId,
        remoteAddr,
        userAgent,
        ...(conn.sessionId ? { id: conn.sessionId } : {}),
      });
      sessionId = session.id;
      conn.sessionId = session.id;
      conn.lastActivity = now;
      this.slots.set(conn);

      const exclaveRecord = getExclaveRecord(this.db, exclaveId, this.presence);
      if (exclaveRecord) {
        this.adminBus.broadcast({
          type: "exclave.connected",
          exclave: exclaveRecord,
          session: toSessionRecord(session),
        });
      }
      return true;
    } catch {
      // T3: roll back everything accept() installed before failing — the
      // newcomer must not hold a slot (or an open row) it never earned.
      if (this.slots.slotHolder(conn)) this.slots.delete(exclaveId);
      if (sessionId) closeSession(this.db, sessionId, "error");
      conn.close("error");
      return false;
    }
  }

  /**
   * Domain invariant "one active session per exclave": a second connection
   * while a fresh one is live is an incident. Count it, tell the admins and
   * reject the newcomer; the live session keeps working untouched.
   */
  private rejectConflictingConnection(conn: ExclaveConnection, now: number): void {
    const occurredAt = new Date(now).toISOString();
    recordConflict(this.db, conn.identity.exclaveId, occurredAt);

    const record = getExclaveRecord(this.db, conn.identity.exclaveId, this.presence);
    if (record) {
      this.adminBus.broadcast({
        type: "session.conflict",
        exclave: record,
        remoteAddr: conn.identity.remoteAddr,
        occurredAt,
      });
    }

    const requestId = currentContext()?.requestId;
    console.warn(
      `[muzzle-server] session conflict${requestId ? ` req=${requestId}` : ""}:` +
        ` exclave ${conn.identity.exclaveId} rejected a connection` +
        ` from ${conn.identity.remoteAddr ?? "unknown"} while its session is active`,
    );
  }

  /** Stale-aware takeover: displace the silent connection so the newcomer connects. */
  private supersede(connection: ExclaveConnection): void {
    connection.closeReason = "superseded";
    this.slots.delete(connection.identity.exclaveId);
    this.presence.forget(connection);
    connection.close("superseded");
    this.finishDisconnection(connection.identity.exclaveId, connection.sessionId, "superseded");
    this.onSessionEnd?.(connection.identity.exclaveId, connection.sessionId, "superseded");
  }

  /**
   * Conflict displace by exclave id (T3): the kernel's slot policy chose
   * evict-old but the domain still read the live slot as fresh (a boundary
   * race) — the newcomer already got its READY, so the old slot is displaced
   * with full supersede semantics: session row closed, disconnect broadcast,
   * session-end notification. This is NOT {@link evictExclave} — the
   * hard-delete path skips the row close and the broadcast on purpose, and
   * using it here left a zombie open session row behind the displaced
   * connection.
   */
  supersedeExclave(exclaveId: string): void {
    const connection = this.slots.get(exclaveId);
    if (!connection) return;
    this.supersede(connection);
  }
}
