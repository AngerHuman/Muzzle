import type { Database } from "bun:sqlite";
import type { AdminEvent, AdminOperationProjection } from "@muzzle/protocol";
import { ADMIN_EVENT_MAX_BYTES } from "@muzzle/protocol/admin";
import { listExclaves } from "../exclaves";
import { matchesLogFilter, type OpLogRecord } from "../logs";
import { listSessions } from "../sessions";
import { getStats } from "../stats";
import {
  ADMIN_RESYNC_MIN_INTERVAL_MS,
  type AdminLogFilter,
  type AdminReqId,
  parseAdminRequest,
} from "./admin-requests";
import type { AdminChannel } from "./ports";
import type { Presence } from "./presence";

/**
 * The pending-approval queue seam (0.10.0 PR 2): the composition root
 * injects the approvals feature's bounded projection through this port, so
 * the hub stays generic — it never imports the approvals feature and never
 * sees a row, only finished `AdminOperationProjection`s.
 */
export interface AdminApprovalsSource {
  /** The `waiting_human` + `requires_approval = 1` rows, newest first, capped by `limit`. */
  listPendingApprovals(limit: number): AdminOperationProjection[];
}

/**
 * HITP Phase 1 PR 4: the active-takeover count seam. The composition root
 * injects a reader over the browser feature's in-memory takeover state, so
 * the hub stays generic — it never imports the browser feature and never
 * sees a session, only the finished count.
 */
export type AdminActiveTakeoversSource = () => number;

/**
 * Row cap of the snapshot's `pendingApprovals` (0.10.0 PR 2). The byte budget
 * below is the real bound; this cap keeps the common case a single cheap
 * indexed read.
 */
export const PENDING_APPROVALS_SNAPSHOT_CAP = 100;

/**
 * Byte budget of the snapshot's assembled `pendingApprovals` array: half the
 * admin frame cap, leaving the other half for stats/exclaves/sessions. A
 * snapshot that cannot fit its queue honestly degrades to a shorter list —
 * the console re-reads the full queue over `GET /api/approvals` anyway.
 */
const PENDING_APPROVALS_MAX_BYTES = Math.floor(ADMIN_EVENT_MAX_BYTES / 2);

/** Per-channel admin bookkeeping: liveness, the resync floor, the log tail. */
interface AdminState {
  lastActivity: number;
  /** Last accepted `resync`; a snapshot read must not become a SQL loop. */
  lastResyncAt: number;
  /** Active log tail filter; null when the channel never watched / unwatched. */
  logs: AdminLogFilter | null;
}

/**
 * Admin notification fan-out: subscribe/snapshot, the small request surface
 * (`resync`, `logs.watch`, `logs.unwatch`), the live log tail and liveness.
 * It owns no sockets — a failed write closes the port honestly.
 */
export class AdminBus {
  /** Admin channels keyed by identity; the value tracks liveness and rate. */
  private readonly adminChannels = new Map<AdminChannel, AdminState>();

  constructor(
    private readonly db: Database,
    private readonly presence: Presence,
    private readonly approvals?: AdminApprovalsSource,
    private readonly activeTakeovers?: AdminActiveTakeoversSource,
  ) {}

  subscribe(channel: AdminChannel, reqId?: AdminReqId): void {
    this.adminChannels.set(channel, {
      lastActivity: Date.now(),
      lastResyncAt: 0,
      logs: null,
    });
    this.sendSnapshot(channel, reqId);
  }

  unsubscribe(channel: AdminChannel): void {
    this.adminChannels.delete(channel);
  }

  /** Any sign of life from an admin channel. */
  heartbeat(channel: AdminChannel): void {
    const state = this.adminChannels.get(channel);
    if (state) state.lastActivity = Date.now();
  }

  broadcast(payload: AdminEvent): void {
    // Size guard (F63): a frame the socket's send window cannot take whole
    // answers `false`, which would evict a healthy admin channel. Oversized
    // events are dropped with a log instead — the console re-reads state
    // over REST, so a dropped nudge costs a refresh, not the session.
    const bytes = Buffer.byteLength(JSON.stringify(payload), "utf8");
    if (bytes > ADMIN_EVENT_MAX_BYTES) {
      console.warn(
        `[admin] dropping oversized ${payload.type} event (${bytes} bytes > ${ADMIN_EVENT_MAX_BYTES})`,
      );
      return;
    }
    for (const [channel] of Array.from(this.adminChannels)) {
      if (!channel.send(payload)) this.evictChannel(channel);
    }
  }

  /**
   * Request frames from the admin transport. Parsing and bounds live in
   * `admin-requests.ts`; this is routing, state changes and honest errors.
   * Unknown types were already dropped by the parser (`null`) — they never
   * produce a reply and never re-arm a lost channel.
   *
   * The surface is three verbs: `resync` (a fresh snapshot floor), `logs.watch`
   * (a tail filter) and `logs.unwatch`. Pagination and session history are
   * REST reads, so no request here returns rows.
   */
  request(channel: AdminChannel, payload: Record<string, unknown>): void {
    const parsed = parseAdminRequest(payload);
    if (!parsed) return;

    // Nothing to stop on a dead channel: unwatch must not resurrect it with
    // a snapshot nobody consumes.
    if (parsed.ok && parsed.request.kind === "logs.unwatch") {
      const current = this.adminChannels.get(channel);
      if (current) current.logs = null;
      return;
    }

    const state = this.adminChannels.get(channel);
    if (!state) {
      // T20: a lost state means an earlier failed send evicted this channel
      // and the bus closed its socket honestly. The request is answered by
      // silence — the channel is NEVER resurrected here with a snapshot
      // nobody consumed; a re-subscribe would undo the honest close.
      return;
    }

    if (!parsed.ok) {
      // The parsed error already carries the optional reqId echo; only the
      // `ok` discriminant stays off the wire.
      const { ok: _ok, ...error } = parsed;
      this.respond(channel, { type: "admin.error", ...error });
      return;
    }

    switch (parsed.request.kind) {
      case "resync": {
        const now = Date.now();
        if (now - state.lastResyncAt < ADMIN_RESYNC_MIN_INTERVAL_MS) {
          // Echo the request's optional reqId; the `kind` discriminant stays
          // off the wire.
          const { kind: _kind, ...echo } = parsed.request;
          this.respond(channel, {
            type: "admin.error",
            for: "resync",
            code: "rate_limited",
            message: "Too many resync requests. Slow down.",
            ...echo,
          });
          return;
        }
        state.lastResyncAt = now;
        this.sendSnapshot(channel, parsed.request.reqId);
        return;
      }
      case "logs.watch":
        // Fire-and-forget: the tail starts, no answer frame is owed. A filter
        // change replaces the previous one wholesale.
        state.logs = parsed.request.filter;
        return;
      case "logs.unwatch":
        state.logs = null;
        return;
    }
  }

  /** Live tail: one stored record to every channel whose filter matches. */
  broadcastLogEntry(entry: OpLogRecord): void {
    // Size guard (T20): the same rule as broadcast — an oversized log frame
    // is dropped with a log instead of being sent into a send window that
    // cannot take it whole (which would evict a healthy channel).
    const bytes = Buffer.byteLength(JSON.stringify({ type: "logs.entry", entry }), "utf8");
    if (bytes > ADMIN_EVENT_MAX_BYTES) {
      console.warn(
        `[admin] dropping oversized logs.entry event (${bytes} bytes > ${ADMIN_EVENT_MAX_BYTES})`,
      );
      return;
    }
    for (const [channel, state] of Array.from(this.adminChannels)) {
      const filter = state.logs;
      if (!filter || !matchesLogFilter(filter, entry)) continue;
      if (!channel.send({ type: "logs.entry", entry })) this.evictChannel(channel);
    }
  }

  pingAll(): void {
    for (const [channel] of Array.from(this.adminChannels)) {
      channel.ping();
    }
  }

  /** Closes admin channels that stopped showing signs of life. */
  sweep(now: number, timeoutMs: number): void {
    for (const [channel, state] of Array.from(this.adminChannels)) {
      if (now - state.lastActivity <= timeoutMs) continue;
      channel.close(4408, "heartbeat_timeout");
      this.adminChannels.delete(channel);
    }
  }

  shutdown(): void {
    const channels = Array.from(this.adminChannels.keys());
    this.adminChannels.clear();
    for (const channel of channels) channel.close(1001, "server_shutdown");
  }

  private sendSnapshot(channel: AdminChannel, reqId?: AdminReqId): void {
    // T20: the snapshot is assembled INSIDE the admin frame budget. Sessions
    // (newest first, so the tail is the oldest) and the pending-approval
    // queue are trimmed until the frame fits — an oversized snapshot must
    // not be sent into a send window that cannot take it whole, which would
    // evict a healthy channel. The console re-reads the full lists over REST.
    const stats = getStats(this.db, this.presence.connectedExclaveCount());
    const exclaves = listExclaves(this.db, this.presence);
    let sessions = listSessions(this.db, { limit: 100 });
    // The pending-approval queue rides along when the composition root
    // wired the approvals source (0.10.0 PR 2); unwired hubs (PR 1 tests,
    // headless uses) keep the exact legacy snapshot shape.
    let approvals = this.approvals === undefined ? undefined : this.pendingApprovalsForSnapshot();
    // HITP Phase 1 PR 4: the active-takeover count rides along only when the
    // composition root wired the source; unwired hubs keep the exact legacy
    // snapshot shape. A single small integer — it cannot push the frame over
    // the budget, so it does not participate in the trimming loop.
    const takeoverCount = this.activeTakeovers === undefined ? undefined : this.activeTakeovers();
    const assemble = () => ({
      type: "snapshot",
      stats,
      exclaves,
      sessions,
      ...(approvals === undefined ? {} : { pendingApprovals: approvals }),
      ...(takeoverCount === undefined ? {} : { activeTakeovers: takeoverCount }),
      ...(reqId === undefined ? {} : { reqId }),
    });
    let payload = assemble();
    let bytes = Buffer.byteLength(JSON.stringify(payload), "utf8");
    while (bytes > ADMIN_EVENT_MAX_BYTES) {
      if (sessions.length > 0) {
        sessions = sessions.slice(0, -1);
      } else if (approvals !== undefined && approvals.length > 0) {
        approvals = approvals.slice(0, -1);
      } else {
        // Even the bare stats/exclaves frame cannot fit: drop the snapshot
        // with a log rather than evict a healthy channel.
        console.warn(
          `[admin] dropping oversized snapshot (${bytes} bytes > ${ADMIN_EVENT_MAX_BYTES})`,
        );
        return;
      }
      payload = assemble();
      bytes = Buffer.byteLength(JSON.stringify(payload), "utf8");
    }
    const ok = channel.send(payload);
    if (!ok) this.evictChannel(channel);
  }

  /**
   * The snapshot's pending-approval queue: the source's bounded projections,
   * additionally byte-capped so the assembled array stays inside its half of
   * the admin frame budget (a queue of dense projections must not push the
   * whole snapshot past what the socket's send window takes whole).
   */
  private pendingApprovalsForSnapshot(): AdminOperationProjection[] {
    const source = this.approvals;
    if (source === undefined) return [];
    const kept: AdminOperationProjection[] = [];
    let bytes = 2; // the surrounding [ ]
    for (const projection of source.listPendingApprovals(PENDING_APPROVALS_SNAPSHOT_CAP)) {
      const size = Buffer.byteLength(JSON.stringify(projection), "utf8") + 1; // the comma
      if (bytes + size > PENDING_APPROVALS_MAX_BYTES) break;
      kept.push(projection);
      bytes += size;
    }
    return kept;
  }

  /**
   * A request answer that never left is worse than silence elsewhere: the
   * consumer sits at "Loading…" with nothing to retry on. Same rule as the
   * broadcast path — a failed write closes the channel honestly.
   */
  private respond(channel: AdminChannel, payload: unknown): void {
    if (!channel.send(payload)) this.evictChannel(channel);
  }

  /**
   * A failed write means this feed is broken (gone socket or full window).
   * Forgetting the channel while leaving the socket open makes a zombie:
   * the transport keepalive keeps answering pings, the client stays
   * `live`, and every event after the failure is lost in silence. Close
   * honestly — the client degrades immediately and re-subscribes.
   */
  private evictChannel(channel: AdminChannel): void {
    this.adminChannels.delete(channel);
    channel.close(1001, "send_failed");
  }
}
