/**
 * v2 hub ports for the server domain layer.
 *
 * The transport adapter (`transport-tcp-exclave.ts`) owns sockets and caps;
 * this module owns the translation between `@muzzle/tunnel/hub` ports and the
 * existing hub/auth/vault domain objects.
 *
 * Wiring notes (Step 6):
 * - Enrollment/renewal stay off: client certificates are baked into the
 *   binaries, so `onEnroll`/`onRenew` are simply not provided and
 *   `resolvePeer` never answers `{ ok: true, exclaveId: null }`.
 * - The domain is reused as-is: `notifyPort.onAdmitted` calls `hub.admit()`,
 *   which creates the session row, installs the slot and broadcasts
 *   `exclave.connected` exactly like the v1 transport did. Ops go through
 *   `deps.ops.handle()` (the v1 handler) with an audit line mirroring
 *   `SessionLifecycle.message` — `hub.message()` is NOT used, because the
 *   bridge connection is installed in the `SlotRegistry` by `admit()` and
 *   `SessionLifecycle.message` would re-run the whole v1 frame routing.
 * - Enroll/drain/event-ack ports stay unwired: the kernel-plane traffic and
 *   the event channel have no v1 counterpart yet.
 */

import type { Database } from "bun:sqlite";
import { pinsHashOfFingerprints } from "@muzzle/protocol/x509";
import type { Tunnel, TunnelCloseCode } from "@muzzle/tunnel";
import { MESSAGE_TYPE } from "@muzzle/tunnel";
import type {
  ExclaveId,
  HubAuthPort,
  HubNotifyPort,
  HubOpsPort,
  HubServerOptions,
  PeerIdentity,
} from "@muzzle/tunnel/hub";
import type { ServerConfig } from "../../core/config";
import type { AppContext } from "../../core/context";
import { appContext, newRequestId } from "../../core/context";
import type { OpOutcome } from "../../core/ops";
import type { Auth } from "../auth";
import {
  getExclaveRecord,
  getExclaveRowByCertFingerprint,
  recordConflict,
  SHA256_HEX_RE,
  touchExclaveSeen,
} from "../exclaves";
import { insertOpLog } from "../logs";
import type { ExclaveConnection, ExclaveIdentity, ExclaveOpsHandler } from "./ports";
import type { Hub } from "./service";
import type { CloseReason } from "./types";

export interface HubPortsV2Deps {
  auth: Auth;
  db: Database;
  hub: Hub;
  config: ServerConfig;
  /** The v1 op handler built in `app.ts`; its `handle()` is reused as-is. */
  ops: ExclaveOpsHandler;
}

export interface HubPortsV2 {
  authPort: HubAuthPort;
  opsPort: HubOpsPort;
  notifyPort: HubNotifyPort;
  slotPolicy: NonNullable<HubServerOptions["slotPolicy"]>;
}

/**
 * The frozen `CloseReason` table mapped onto wire close codes — the same
 * table `transport-tcp-exclave.ts` carries, kept local so this module stays
 * independent of the v1 adapter it replaces.
 */
const TUNNEL_CLOSE: Record<CloseReason, { code: TunnelCloseCode; reason: string }> = {
  exclave_closed: { code: 1000, reason: "exclave_closed" },
  error: { code: 1011, reason: "session_failed" },
  heartbeat_timeout: { code: 4408, reason: "heartbeat_timeout" },
  revoked: { code: 4403, reason: "revoked" },
  server_restart: { code: 1001, reason: "server_restart" },
  server_shutdown: { code: 1001, reason: "server_shutdown" },
  superseded: { code: 4410, reason: "superseded" },
};

/** The observed close code/reason back to the frozen `CloseReason` vocabulary. */
function closeReasonFor(code: TunnelCloseCode, reason: string): CloseReason {
  switch (code) {
    case 4403:
      return "revoked";
    case 4408:
      return "heartbeat_timeout";
    case 4410:
      return "superseded";
    case 1011:
      return "error";
    // 1001 is shared by a planned restart and a shutdown; the BYE reason is
    // the only thing that separates them.
    case 1001:
      return reason === "server_restart" ? "server_restart" : "server_shutdown";
    default:
      return "exclave_closed";
  }
}

/** Op error codes a peer may legitimately retry (the v1 table has no such flag). */
const RETRYABLE_OP_ERRORS: ReadonlySet<string> = new Set([
  "busy",
  "rate_limited",
  "server_error",
  "upstream_unavailable",
  "upstream_timeout",
  "upstream_rate_limited",
]);

/** READY lifetime: the attestation expires an hour after it was taken. */
const READY_TTL_MS = 60 * 60 * 1000;

/**
 * The domain-side connection over a v2 tunnel. The hub domain only ever sees
 * the v1 port surface (`ExclaveConnection`); this object translates the v1
 * JSON frames the ops handler and `SessionLifecycle` emit into v2 wire
 * messages, and maps domain close reasons back onto wire close codes.
 */
class TunnelExclaveConnection implements ExclaveConnection {
  sessionId = "";
  closeReason: CloseReason | undefined;
  /** opId -> start time; fills the `durationMs` of the RESULT frame. */
  private readonly opStartedAt = new Map<number, number>();
  private domainLastActivity = Date.now();

  constructor(
    private readonly tunnel: Tunnel,
    readonly identity: ExclaveIdentity,
  ) {}

  /**
   * Liveness is the newer of the domain activity and the kernel's own
   * last-inbound frame (any plane, including the kernel ping/pong the domain
   * never sees): a healthy idle tunnel must not look stale to the slot policy
   * or the heartbeat sweep, exactly like a v1 socket kept fresh by pongs.
   */
  get lastActivity(): number {
    return Math.max(this.domainLastActivity, this.tunnel.lastActivityAt);
  }

  set lastActivity(value: number) {
    this.domainLastActivity = value;
  }

  /** Called before dispatching one op; the RESULT frame times itself from it. */
  noteOpStart(opId: number): void {
    this.opStartedAt.set(opId, performance.now());
  }

  send(payload: unknown): boolean {
    if (typeof payload !== "object" || payload === null) return true;
    const frame = payload as Record<string, unknown>;

    if (frame.type === "ok") {
      const opId = typeof frame.opId === "number" ? frame.opId : undefined;
      // An `ok` without a usable op id cannot be addressed on the v2 stream;
      // unreachable in practice (the ops handler validates opId first).
      if (opId === undefined) return true;
      const startedAt = this.opStartedAt.get(opId);
      this.opStartedAt.delete(opId);
      return this.tunnel.send({
        type: MESSAGE_TYPE.RESULT,
        opId,
        result: frame.result,
        durationMs:
          startedAt === undefined ? 0 : Math.max(0, Math.round(performance.now() - startedAt)),
      });
    }

    if (frame.type === "err") {
      const code = typeof frame.code === "string" ? frame.code : "server_error";
      return this.tunnel.send({
        type: MESSAGE_TYPE.ERROR,
        opId: typeof frame.opId === "number" ? frame.opId : null,
        code,
        message: typeof frame.message === "string" ? frame.message : code,
        retryable: RETRYABLE_OP_ERRORS.has(code),
        ...(frame.details === undefined ? {} : { details: frame.details }),
      });
    }

    // v1 frames with no v2 counterpart (`welcome`/`pong` from the domain
    // handshake): the v2 handshake already answered them, so deny-by-default.
    return true;
  }

  close(reason: CloseReason): void {
    const { code, reason: text } = TUNNEL_CLOSE[reason];
    this.tunnel.close(code, text);
  }

  ping(): void {
    // The kernel owns keepalive on its own ping/pong plane; a domain ping
    // would only add a redundant frame.
  }
}

export function createHubPortsV2(deps: HubPortsV2Deps): HubPortsV2 {
  const { config, db, hub, ops } = deps;

  /** Live domain connections, keyed by the tunnel they ride on. */
  const connections = new Map<Tunnel, TunnelExclaveConnection>();
  /**
   * Last resolved remote address per exclave. The port callbacks never carry
   * the `PeerIdentity`, so the address captured in `resolvePeer` (which runs
   * immediately before the tunnel exists) is the closest available source for
   * session rows and conflict events.
   */
  const remoteAddrByExclave = new Map<ExclaveId, string>();

  function connectionFor(exclaveId: ExclaveId, tunnel: Tunnel): TunnelExclaveConnection {
    const existing = connections.get(tunnel);
    if (existing) return existing;

    const ctx: AppContext = {
      kind: "ws",
      requestId: newRequestId(),
      exclaveId,
      sessionId: crypto.randomUUID(),
    };
    const connection = new TunnelExclaveConnection(tunnel, {
      exclaveId,
      remoteAddr: remoteAddrByExclave.get(exclaveId) ?? "",
      userAgent: null,
      ctx,
    });
    connections.set(tunnel, connection);
    return connection;
  }

  // ---------------------------------------------------------------------------
  // Auth/admission port
  // ---------------------------------------------------------------------------

  const authPort: HubAuthPort = {
    async resolvePeer(peer: PeerIdentity) {
      // The fingerprint arrives normalized from the adapter; an empty one is
      // simply an unknown certificate.
      const exclave = peer.fingerprint
        ? getExclaveRowByCertFingerprint(db, peer.fingerprint)
        : undefined;
      const ip = peer.remoteAddress ?? "unknown";

      if (!exclave) {
        deps.auth.recordFailure(ip);
        return { ok: false, code: 4401, reason: "invalid_certificate" };
      }
      if (exclave.revoked_at) {
        deps.auth.recordFailure(ip);
        return { ok: false, code: 4403, reason: "revoked" };
      }

      // Stamped only after the revoked check: a revoked exclave must not
      // update last_seen_at (the same rule the v1 transport followed).
      remoteAddrByExclave.set(exclave.id, ip);
      touchExclaveSeen(db, exclave.id);
      return { ok: true, exclaveId: exclave.id };
    },

    async onHello(_exclaveId: ExclaveId) {
      const descriptor = ops.describe();
      return {
        ok: true as const,
        welcome: {
          type: MESSAGE_TYPE.WELCOME,
          version: descriptor.protocolVersion,
          sessionId: crypto.randomUUID(),
          serverNonce: crypto.randomUUID(),
          heartbeatMs: config.heartbeatIntervalMs,
          ackEvery: 1,
          trustEpoch: 0,
          resume: false,
          limits: {
            maxBody: config.opsFrameBytes,
            maxInflight: config.opsMaxConcurrent,
            opsPerWindow: config.opsLimit,
            windowMs: config.opsWindowMs,
            sendWindowBytes: 0,
            eventWindow: 0,
          },
          capabilities: [...descriptor.capabilities],
          serverTime: new Date().toISOString(),
        },
      };
    },

    async onAttest(exclaveId: ExclaveId, attest) {
      // Rotation-gate attestation: the binary reports the fingerprints of the
      // server-pin set baked into it. Malformed entries are dropped; a fully
      // valid set is hashed exactly like the v1 `pins` frame hash was.
      const pinsHash =
        attest.pins.length > 0 && attest.pins.every((pin) => SHA256_HEX_RE.test(pin))
          ? pinsHashOfFingerprints(attest.pins)
          : undefined;
      touchExclaveSeen(db, exclaveId, undefined, pinsHash);

      return {
        ok: true as const,
        ready: {
          type: MESSAGE_TYPE.READY,
          capabilities: [...ops.describe().capabilities],
          sudoEnabled: false,
          expiresAt: new Date(Date.now() + READY_TTL_MS).toISOString(),
          trustEpoch: 0,
        },
      };
    },
    // onEnroll/onRenew intentionally absent: client certificates stay baked
    // into the binaries, so an unknown certificate is a 4401, never an enroll.
  };

  // ---------------------------------------------------------------------------
  // Ops port
  // ---------------------------------------------------------------------------

  const opsPort: HubOpsPort = {
    async onOp(exclaveId: ExclaveId, tunnel: Tunnel, op) {
      const connection = connectionFor(exclaveId, tunnel);
      connection.noteOpStart(op.opId);
      const startedAt = performance.now();
      const ts = new Date().toISOString();
      // The v1 wire form the existing ops handler expects.
      const payload: Record<string, unknown> = {
        type: "op",
        opId: op.opId,
        method: op.method,
        params: op.params,
      };

      await appContext.run(connection.identity.ctx, async () => {
        // Any sign of op life refreshes the slot, exactly like a v1 message
        // frame does (`SessionLifecycle.message`). No-op when the connection
        // holds no slot.
        hub.heartbeat(connection);

        const record = (outcome: OpOutcome): void => {
          try {
            const entry = insertOpLog(db, {
              ts,
              exclaveId,
              sessionId: connection.sessionId,
              opId: op.opId,
              method: op.method,
              params: op.params,
              status: outcome.status,
              errorCode: outcome.errorCode,
              durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
              sourceId: outcome.sourceId ?? null,
            });
            hub.broadcastLogEntry(entry);
          } catch (error) {
            console.warn("[ops-log] failed to record op:", (error as Error).message);
          }
        };

        try {
          record(await ops.handle(connection, payload));
        } catch {
          record({ status: "err", errorCode: "server_error" });
        }
      });
    },
    // onEventAck/onDrainAck intentionally absent: no v1 counterpart yet.
  };

  // ---------------------------------------------------------------------------
  // Notification port
  // ---------------------------------------------------------------------------

  const notifyPort: HubNotifyPort = {
    onAdmitted(exclaveId: ExclaveId, tunnel: Tunnel) {
      const connection = connectionFor(exclaveId, tunnel);
      appContext.run(connection.identity.ctx, () => {
        let decision = hub.admit(connection);
        if (decision.type === "conflict") {
          // slotPolicy called the live slot stale, but the domain still reads
          // it as fresh (a boundary race). The hub server already promised
          // READY on this tunnel, so displace the old session and admit.
          hub.evictExclave(exclaveId);
          decision = hub.admit(connection);
        }
        if (decision.type === "conflict") {
          console.warn(
            `[muzzle-server] session conflict after eviction:` +
              ` exclave ${exclaveId} could not be admitted`,
          );
        }
      });
    },

    onEvicted() {
      // The displaced tunnel is already closed (4410) by the hub server; its
      // domain teardown (session row, slot, presence, the `exclave.disconnected`
      // event) runs inside `onAdmitted`'s `hub.admit()`, which supersedes the
      // stale slot exactly like `SessionLifecycle.admit` does. Nothing to do.
    },

    onConflict(exclaveId: ExclaveId, _existing: Tunnel, challenger: Tunnel) {
      const occurredAt = new Date().toISOString();
      recordConflict(db, exclaveId, occurredAt);

      const record = getExclaveRecord(db, exclaveId, hub);
      if (!record) return;
      const remoteAddr =
        connections.get(challenger)?.identity.remoteAddr ??
        remoteAddrByExclave.get(exclaveId) ??
        null;
      hub.broadcast({ type: "session.conflict", exclave: record, remoteAddr, occurredAt });
    },

    onClosed(_exclaveId: ExclaveId, tunnel: Tunnel, info) {
      const connection = connections.get(tunnel);
      connections.delete(tunnel);
      if (!connection) return;
      // `hub.closed` no-ops via `slotHolder` when the slot was already
      // released (supersede/evict), so a late close never double-closes.
      appContext.run(connection.identity.ctx, () => {
        hub.closed(connection, closeReasonFor(info.code, info.reason));
      });
    },
  };

  // ---------------------------------------------------------------------------
  // Slot policy
  // ---------------------------------------------------------------------------

  /**
   * Replays `SessionLifecycle.admit`: a live slot with no activity for
   * `sessionStaleMs` is displaced (`evict-old`), a fresh one wins the slot
   * (`reject-new`). The liveness read goes through the same domain connection
   * `admit()` will consult, so the two decisions cannot disagree.
   */
  const slotPolicy: NonNullable<HubServerOptions["slotPolicy"]> = (_exclaveId, existing) => {
    const live = connections.get(existing);
    const lastActivity = live?.lastActivity ?? existing.lastActivityAt;
    return Date.now() - lastActivity < config.sessionStaleMs ? "reject-new" : "evict-old";
  };

  return { authPort, opsPort, notifyPort, slotPolicy };
}
