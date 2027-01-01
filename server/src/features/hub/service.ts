import type { Database } from "bun:sqlite";
import type { AdminEvent } from "@muzzle/protocol";
import type { ServerConfig } from "../../core/config";
import type { ExclavePresence, ExclaveRecord, PresenceSource } from "../exclaves";
import type { OpLogRecord } from "../logs";
import { closeAllOpenSessions } from "../sessions";
import { type AdminActiveTakeoversSource, type AdminApprovalsSource, AdminBus } from "./admin-bus";
import type { AdminReqId } from "./admin-requests";
import { Heartbeat } from "./heartbeat";
import {
  type AdminChannel,
  type AdminNotifications,
  type AdmitDecision,
  type ExclaveConnection,
  isExclaveConnection,
} from "./ports";
import { Presence } from "./presence";
import { SessionLifecycle } from "./session-lifecycle";
import { SlotRegistry } from "./slot-registry";
import type { CloseReason } from "./types";

/**
 * Session-end notification: fired exactly once per session when it ends —
 * close, supersede, evict or shutdown. Feature-owned audit hooks use this
 * seam to close their in-memory state; the reason is the hub's `CloseReason`
 * vocabulary (an open string here so the domain stays decoupled from any
 * one feature's payload shapes).
 */
export type SessionEndHandler = (exclaveId: string, sessionId: string, reason: string) => void;

/**
 * The hub domain: slot arbitration (one live connection per exclave), session
 * rows, presence and admin events. Transport mechanics — sockets, auth, WS
 * close codes — live in the adapters that drive it; this class only sees the
 * port interfaces from `ports.ts`.
 *
 * Each responsibility lives in its own module (slot registry, presence, session
 * lifecycle, admin bus, heartbeat); this file is composition and the thin
 * delegation over them.
 */
export class Hub implements PresenceSource, AdminNotifications {
  private readonly slots = new SlotRegistry();
  private readonly presence: Presence;
  private readonly adminBus: AdminBus;
  private readonly lifecycle: SessionLifecycle;
  private readonly heartbeatLoop: Heartbeat;
  private sessionEndHandler: SessionEndHandler | null = null;

  constructor(
    private readonly db: Database,
    config: ServerConfig,
    approvals?: AdminApprovalsSource,
    activeTakeovers?: AdminActiveTakeoversSource,
  ) {
    this.presence = new Presence(db, this.slots);
    this.adminBus = new AdminBus(db, this.presence, approvals, activeTakeovers);
    this.lifecycle = new SessionLifecycle(
      db,
      config,
      this.slots,
      this.presence,
      this.adminBus,
      (exclaveId, sessionId, reason) => this.emitSessionEnd(exclaveId, sessionId, reason),
    );
    this.heartbeatLoop = new Heartbeat(config, this.slots, this.adminBus);
  }

  /**
   * Feature seam: sets the one session-end handler (close, supersede, evict,
   * shutdown — exactly once per session), wired by the ports adapter to its
   * audit recorder. A throwing handler is warned about and never breaks
   * teardown.
   */
  setSessionEndHandler(handler: SessionEndHandler | null): void {
    this.sessionEndHandler = handler;
  }

  private emitSessionEnd(exclaveId: string, sessionId: string, reason: string): void {
    try {
      this.sessionEndHandler?.(exclaveId, sessionId, reason);
    } catch (error) {
      console.warn("[muzzle-server] session-end handler threw:", (error as Error).message);
    }
  }

  /** Presence is derived from the slot map: the slot is either held or free. */
  getPresence(exclaveId: string): ExclavePresence {
    return this.presence.getPresence(exclaveId);
  }

  connectedExclaveCount(): number {
    return this.presence.connectedExclaveCount();
  }

  revokeExclave(exclaveId: string): void {
    this.lifecycle.revokeExclave(exclaveId);
  }

  /** Hard delete: kick the socket without announcing a `revoked` record. */
  evictExclave(exclaveId: string): void {
    this.lifecycle.evictExclave(exclaveId);
  }

  /**
   * Conflict displace (T3): full supersede semantics for the live slot —
   * used by the ports adapter when the kernel already promised READY to a
   * newcomer that the domain initially read as a conflict.
   */
  supersedeExclave(exclaveId: string): void {
    this.lifecycle.supersedeExclave(exclaveId);
  }

  /** Build completed: announce the new row to every admin channel. */
  exclaveCreated(record: ExclaveRecord): void {
    this.adminBus.broadcast({ type: "exclave.created", exclave: record });
  }

  /**
   * An existing row changed without a build (self-update release recorded, a
   * rebuild staged, a rollback): every admin channel gets the fresh record.
   */
  exclaveUpdated(record: ExclaveRecord): void {
    this.adminBus.broadcast({ type: "exclave.updated", exclave: record });
  }

  /** Hard delete completed: the row is gone; nothing trustworthy remains. */
  exclaveDeleted(exclaveId: string): void {
    this.adminBus.broadcast({ type: "exclave.deleted", exclaveId });
  }

  broadcast(payload: AdminEvent): void {
    this.adminBus.broadcast(payload);
  }

  /** Live log tail: only admin channels whose filter matches receive it. */
  broadcastLogEntry(entry: OpLogRecord): void {
    this.adminBus.broadcastLogEntry(entry);
  }

  shutdown(): void {
    this.heartbeatLoop.stop();
    closeAllOpenSessions(this.db, "server_shutdown");

    const exclaves = this.slots.clear();
    this.presence.clear();
    for (const connection of exclaves) {
      connection.close("server_shutdown");
    }
    // Best-effort finish rows for feature-owned in-memory state (e.g. active
    // download attempts) land here, while the database and the admin bus are
    // still open; a late `closed()` no-ops via the cleared slots, so each
    // session is notified exactly once.
    for (const connection of exclaves) {
      this.emitSessionEnd(connection.identity.exclaveId, connection.sessionId, "server_shutdown");
    }
    this.adminBus.shutdown();
  }

  admit(conn: ExclaveConnection): AdmitDecision {
    return this.lifecycle.admit(conn);
  }

  /**
   * T17: the live slot's generation signal — aborted the moment the slot is
   * released (evict, supersede, close, shutdown). In-flight op work combines
   * it with its own deadline signal so a released slot cancels its work.
   * Undefined when the exclave holds no slot.
   */
  slotSignal(exclaveId: string): AbortSignal | undefined {
    return this.slots.signal(exclaveId);
  }

  /** Any sign of life keeps the slot (and its session row) fresh. */
  heartbeat(peer: ExclaveConnection | AdminChannel, at = Date.now()): void {
    if (!isExclaveConnection(peer)) {
      this.adminBus.heartbeat(peer);
      return;
    }

    const connection = this.slots.slotHolder(peer);
    if (!connection) return;
    connection.lastActivity = at;
    this.presence.touch(connection, at);
  }

  closed(conn: ExclaveConnection, reason: CloseReason): void {
    this.lifecycle.closed(conn, reason);
  }

  subscribe(channel: AdminChannel, reqId?: AdminReqId): void {
    this.adminBus.subscribe(channel, reqId);
  }

  unsubscribe(channel: AdminChannel): void {
    this.adminBus.unsubscribe(channel);
  }

  request(channel: AdminChannel, payload: Record<string, unknown>): void {
    this.adminBus.request(channel, payload);
  }

  /** Test seam: backdates live connections so the stale takeover path is reachable. */
  ageConnectionsForTest(ms: number): void {
    this.slots.ageConnectionsForTest(ms);
  }
}
