import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import { currentContext } from "../../core/context";
import { getExclaveRecord, recordConflict } from "../exclaves";
import { insertOpLog } from "../logs";
import {
  closeOpenExclaveSessions,
  closeSession,
  createSession,
  getSessionRow,
  toSessionRecord,
} from "../sessions";
import type { AdminBus } from "./admin-bus";
import type { AdmitDecision, ExclaveConnection, ExclaveOpsHandler } from "./ports";
import type { Presence } from "./presence";
import type { SlotRegistry } from "./slot-registry";
import type { CloseReason } from "./types";

/**
 * Session lifecycle: slot arbitration, session rows, the `welcome` frame, and
 * the audit line for every op. Presence events and admin fan-out are delegated
 * to `Presence` and `AdminBus`; this module never inspects sockets.
 */
export class SessionLifecycle {
  constructor(
    private readonly db: Database,
    private readonly config: ServerConfig,
    private readonly slots: SlotRegistry,
    private readonly presence: Presence,
    private readonly adminBus: AdminBus,
    private readonly ops?: ExclaveOpsHandler,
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

    this.accept(conn, now);
    return { type: "accept" };
  }

  /** Routes one validated inbound frame: `ping` is answered, `op` is executed. */
  message(conn: ExclaveConnection, payload: Record<string, unknown>): void {
    const connection = this.slots.slotHolder(conn);
    if (!connection) return;

    const now = Date.now();
    connection.lastActivity = now;
    this.presence.touch(connection, now);

    if (payload.type === "ping") {
      connection.send({
        type: "pong",
        ts: typeof payload.ts === "number" ? payload.ts : null,
        serverTime: new Date(now).toISOString(),
      });
      return;
    }

    if (payload.type === "op" && this.ops) {
      const startedAt = performance.now();
      const ts = new Date(now).toISOString();
      const recordOp = (outcome: {
        status: "ok" | "err";
        errorCode: string | null;
        sourceId?: string;
      }) => {
        try {
          const record = insertOpLog(this.db, {
            ts,
            exclaveId: connection.identity.exclaveId,
            sessionId: connection.sessionId,
            opId:
              typeof payload.opId === "number" && Number.isSafeInteger(payload.opId)
                ? payload.opId
                : null,
            method: typeof payload.method === "string" ? payload.method : null,
            params: payload.params ?? null,
            status: outcome.status,
            errorCode: outcome.errorCode,
            durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
            sourceId: outcome.sourceId ?? null,
          });
          this.adminBus.broadcastLogEntry(record);
        } catch (error) {
          console.warn("[ops-log] failed to record op:", (error as Error).message);
        }
      };

      void this.ops
        .handle(connection, payload)
        .then(recordOp)
        .catch(() => recordOp({ status: "err", errorCode: "server_error" }));
      return;
    }
    // Unknown payload types are ignored (deny-by-default), and the ops path
    // never closes the socket: only the frozen CloseReason table does that.
  }

  /** Frame-size errors are protocol frames, so the ops handler builds them. */
  oversize(conn: ExclaveConnection, bytes: number): void {
    const connection = this.slots.slotHolder(conn);
    if (!connection) return;
    this.ops?.oversize?.(connection, bytes);
  }

  /** The socket is gone: free the slot and close the session row. */
  closed(conn: ExclaveConnection, reason: CloseReason): void {
    const connection = this.slots.slotHolder(conn);
    if (!connection) return;

    this.slots.delete(connection.identity.exclaveId);
    this.presence.forget(connection);
    this.finishDisconnection(connection.identity.exclaveId, connection.sessionId, reason);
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
   * Creates the session row, installs the slot and sends `welcome`. A failure
   * after the row exists closes the row and fails the connection closed.
   */
  private accept(conn: ExclaveConnection, now: number): void {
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

      const descriptor = this.ops?.describe();
      conn.send({
        type: "welcome",
        sessionId: session.id,
        exclaveId,
        serverTime: new Date(now).toISOString(),
        heartbeatIntervalMs: this.config.heartbeatIntervalMs,
        ...(descriptor
          ? {
              protocolVersion: descriptor.protocolVersion,
              limits: descriptor.limits,
              capabilities: [...descriptor.capabilities],
            }
          : {}),
      });

      const exclaveRecord = getExclaveRecord(this.db, exclaveId, this.presence);
      if (exclaveRecord) {
        this.adminBus.broadcast({
          type: "exclave.connected",
          exclave: exclaveRecord,
          session: toSessionRecord(session),
        });
      }
    } catch {
      if (sessionId) closeSession(this.db, sessionId, "error");
      conn.close("error");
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
  }
}
