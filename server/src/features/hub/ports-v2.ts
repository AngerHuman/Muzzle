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
 * - Enroll/drain ports stay unwired: the kernel-plane traffic has no v1
 *   counterpart yet. The event-ack port IS wired (Step 0.3): an `EventAck`
 *   refreshes the live connection's liveness and reaches `deps.onEventAck`.
 */

import type { Database } from "bun:sqlite";
import { MAX_PRODUCT_VERSION_LENGTH, PRODUCT_VERSION_RE } from "@muzzle/protocol/vocabulary";
import { pinsHashOfFingerprints } from "@muzzle/protocol/x509";
import type { EventAck, Hello, Tunnel } from "@muzzle/tunnel";
import type {
  ExclaveId,
  HubAuthPort,
  HubNotifyPort,
  HubOpsPort,
  HubServerOptions,
  PeerIdentity,
} from "@muzzle/tunnel/hub";
import { IsBlankAsAbsent, IsString, Matches, MaxLength, Trim, Validator } from "@muzzle/validator";
import { ErrorMessage, OP_FRAME_MAX_BYTES, OpResult, Ready, Welcome } from "@muzzle/wire";
import type { ServerConfig } from "../../core/config";
import type { AppContext } from "../../core/context";
import { appContext, newRequestId } from "../../core/context";
import type { OpOutcome } from "../../core/ops";
import type { Auth } from "../auth";
import {
  getExclaveRecord,
  promoteNextCertFingerprint,
  recordConflict,
  resolveExclaveByCertFingerprint,
  SHA256_HEX_RE,
  touchExclaveSeen,
  updateExclaveBinaryVersion,
  updateExclavePosture,
} from "../exclaves";
import { insertOpLog } from "../logs";
import { CLOSE_CODES, closeReasonFor } from "./close";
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
  /**
   * Computes `Ready.sudoEnabled` from persisted state + the attested posture.
   * Phase 0 wires no callback, so every exclave answers `false`; Phase 1
   * supplies the sudo-domain resolver.
   */
  resolveSudoEnabled?: (exclaveId: string, posture: Record<string, unknown>) => boolean;
  /** Notified inline when an exclave acknowledges a hub `Event`. */
  onEventAck?: (exclaveId: string, eventId: number) => void;
}

/** Cap on the persisted `Attest.posture` JSON (the wire `Attest` frame caps at 16 KiB). */
const MAX_POSTURE_BYTES = 8 * 1024;

/**
 * The `Attest.binaryVersion` this Hub is willing to persist: a trimmed product
 * SemVer, exactly the shape `version.txt` holds. The messages read as the tail
 * of the warning below, because an invalid value is reported and dropped — a
 * blank one is dropped silently. Nothing here ever fails the handshake.
 */
class AttestBinaryVersionDto extends Validator {
  @Matches(PRODUCT_VERSION_RE, {
    message: (args) => `is not a product SemVer (${JSON.stringify(args.value)})`,
  })
  @MaxLength(MAX_PRODUCT_VERSION_LENGTH, {
    message: (args) =>
      `is ${String(args.value).length} characters (cap ${MAX_PRODUCT_VERSION_LENGTH})`,
  })
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  binaryVersion?: string;
}

/** True for non-null, non-array objects: the posture frame is a plain JSON object. */
function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export interface HubPortsV2 {
  authPort: HubAuthPort;
  opsPort: HubOpsPort;
  notifyPort: HubNotifyPort;
  slotPolicy: NonNullable<HubServerOptions["slotPolicy"]>;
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
  /** The tunnel's `lastActivityAt` as of the last presence write; see {@link ping}. */
  private lastSyncedAt: number;

  constructor(
    private readonly tunnel: Tunnel,
    readonly identity: ExclaveIdentity,
    private readonly hub: Hub,
  ) {
    // Start from the admission frame, not zero: the first heartbeat tick must
    // not rejuvenate a tunnel that has sent nothing since it was admitted.
    this.lastSyncedAt = tunnel.lastActivityAt;
  }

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

  /**
   * Drops the op's timing entry when it settled WITHOUT an `ok`/`err` frame —
   * the handler crashed before `send()` ran (`opsPort.onOp`'s catch). The
   * `ok`/`err` branches of {@link send} consume the entry themselves.
   */
  noteOpAbort(opId: number): void {
    this.opStartedAt.delete(opId);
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
      return this.tunnel.send(
        OpResult.build({
          opId,
          result: frame.result,
          durationMs:
            startedAt === undefined ? 0 : Math.max(0, Math.round(performance.now() - startedAt)),
        }),
      );
    }

    if (frame.type === "err") {
      const code = typeof frame.code === "string" ? frame.code : "server_error";
      const opId = typeof frame.opId === "number" ? frame.opId : null;
      // The err branch consumes the timing entry exactly like the ok one;
      // without this a failed op would leak its start time forever.
      if (opId !== null) this.opStartedAt.delete(opId);
      return this.tunnel.send(
        ErrorMessage.build({
          opId,
          code,
          message: typeof frame.message === "string" ? frame.message : code,
          retryable: RETRYABLE_OP_ERRORS.has(code),
          ...(frame.details === undefined ? {} : { details: frame.details }),
        }),
      );
    }

    // v1 frames with no v2 counterpart (`welcome`/`pong` from the domain
    // handshake): the v2 handshake already answered them, so deny-by-default.
    return true;
  }

  close(reason: CloseReason): void {
    const { code, reason: text } = CLOSE_CODES[reason];
    this.tunnel.close(code, text);
  }

  ping(): void {
    // The kernel owns keepalive on its own ping/pong plane, so no frame is
    // sent here. Presence is refreshed only when the kernel saw a NEW
    // inbound frame (any plane, including the kernel PONG): our own ping
    // must not rejuvenate a dead tunnel, because the slot policy and
    // Heartbeat.sweep read `lastActivity` and a silent peer has to age out.
    // `hub.heartbeat` never calls `ping` back: no recursion.
    const inboundAt = this.tunnel.lastActivityAt;
    if (inboundAt <= this.lastSyncedAt) return;
    this.lastSyncedAt = inboundAt;
    this.hub.heartbeat(this, inboundAt);
  }
}

export function createHubPortsV2(deps: HubPortsV2Deps): HubPortsV2 {
  const { config, db, hub, ops } = deps;

  // The welcome must not advertise more than the wire carries: `Op`'s body
  // cap is a codec constant (`OP_FRAME_MAX_BYTES`); an operator-raised
  // MUZZLE_OPS_FRAME_BYTES above it is clamped for the welcome.
  if (config.opsFrameBytes > OP_FRAME_MAX_BYTES) {
    console.warn(
      `[muzzle-server] MUZZLE_OPS_FRAME_BYTES=${config.opsFrameBytes} exceeds the ` +
        `${OP_FRAME_MAX_BYTES}-byte Op wire cap; the welcome advertises ` +
        `${OP_FRAME_MAX_BYTES}`,
    );
  }

  /** Live domain connections, keyed by the tunnel they ride on. */
  const connections = new Map<Tunnel, TunnelExclaveConnection>();
  /**
   * Reverse index `exclaveId -> tunnel` for the notify port's admissions.
   * `HubOpsPort.onEventAck` arrives keyed by exclave id only (no tunnel), so
   * the event-ack handler needs this to find the live connection whose
   * liveness the ack confirms. Maintained by `onAdmitted` (the admitted
   * tunnel owns the slot) and pruned by `onClosed` only when the closing
   * tunnel is still the indexed one (a superseded tunnel's late close must
   * not drop the replacement).
   */
  const tunnelsByExclave = new Map<ExclaveId, Tunnel>();
  /**
   * The session id minted per tunnel in `onHello` — the WELCOME carries it,
   * so the client only ever knows this id. `onAdmitted` hands it to the
   * session row (via the connection), keeping the client's id and the domain
   * id one and the same. Cleaned up on close and on a rejected conflict.
   * Weak keys: a tunnel that closes between HELLO and admit() must not be
   * held alive by the map.
   */
  const sessionIdsByTunnel = new WeakMap<Tunnel, string>();

  function connectionFor(
    exclaveId: ExclaveId,
    tunnel: Tunnel,
    remoteAddr: string | null,
  ): TunnelExclaveConnection {
    const existing = connections.get(tunnel);
    if (existing) return existing;

    // Empty when the tunnel was admitted without a hello (a test rig does
    // exactly that): `SessionLifecycle.accept` then mints the row id itself.
    const sessionId = sessionIdsByTunnel.get(tunnel) ?? "";
    const ctx: AppContext = {
      kind: "ws",
      requestId: newRequestId(),
      exclaveId,
      ...(sessionId ? { sessionId } : {}),
    };
    const connection = new TunnelExclaveConnection(
      tunnel,
      { exclaveId, remoteAddr, userAgent: null, ctx },
      hub,
    );
    connection.sessionId = sessionId;
    connections.set(tunnel, connection);
    return connection;
  }

  // ---------------------------------------------------------------------------
  // Auth/admission port
  // ---------------------------------------------------------------------------

  const authPort: HubAuthPort = {
    async resolvePeer(peer: PeerIdentity) {
      // The fingerprint arrives normalized from the adapter; an empty one is
      // simply an unknown certificate. Three fingerprints can resolve one
      // exclave (`docs/design/self-update.md`): the current identity, the
      // rebuilt one waiting for its first handshake, and the previous one
      // inside its grace window (a host that fell back to `.prev`).
      const resolved = peer.fingerprint
        ? resolveExclaveByCertFingerprint(db, peer.fingerprint)
        : undefined;
      const ip = peer.remoteAddress ?? "unknown";

      if (!resolved) {
        deps.auth.recordFailure(ip);
        return { ok: false, code: 4401, reason: "invalid_certificate" };
      }
      const exclave = resolved.row;
      if (exclave.revoked_at) {
        deps.auth.recordFailure(ip);
        return { ok: false, code: 4403, reason: "revoked" };
      }

      // The rebuilt binary's first successful handshake promotes its identity:
      // from here on this certificate is `cert_fingerprint`, and the one it
      // replaced keeps working until the grace window closes — the rollback
      // path. Guarded by `next_cert_fingerprint`, so two racing handshakes
      // promote once; the revoked check above has already run.
      if (resolved.match === "next" && peer.fingerprint) {
        promoteNextCertFingerprint(db, exclave.id, peer.fingerprint, config.updateCertGraceMs);
      }

      // Stamped only after the revoked check: a revoked exclave must not
      // update last_seen_at (the same rule the v1 transport followed). The
      // remote address travels with the `PeerIdentity` the kernel hands to
      // `onAdmitted`/`onConflict`, so no side table is needed here.
      touchExclaveSeen(db, exclave.id);
      return { ok: true, exclaveId: exclave.id };
    },

    async onHello(_exclaveId: ExclaveId, _hello: Hello, tunnel: Tunnel) {
      const descriptor = ops.describe();
      // One id per tunnel, minted exactly once: the WELCOME carries it and
      // `onAdmitted` reuses it for the session row.
      const sessionId = crypto.randomUUID();
      sessionIdsByTunnel.set(tunnel, sessionId);
      return {
        ok: true as const,
        welcome: Welcome.build({
          sessionId,
          serverNonce: crypto.randomUUID(),
          heartbeatMs: config.heartbeatIntervalMs,
          ackEvery: 1,
          trustEpoch: 0,
          resume: false,
          limits: {
            maxBody: Math.min(config.opsFrameBytes, OP_FRAME_MAX_BYTES),
            maxInflight: config.opsMaxConcurrent,
            opsPerWindow: config.opsLimit,
            windowMs: config.opsWindowMs,
            sendWindowBytes: 0,
            eventWindow: 0,
          },
          capabilities: [...descriptor.capabilities],
          serverTime: new Date().toISOString(),
        }),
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

      // Posture persistence (Step 0.3): a non-empty plain object is stored as
      // JSON when it fits the cap. An empty `{}` (what the current binaries
      // attest) leaves `last_posture_json` untouched — a posture-less
      // handshake must not wipe a posture an earlier one recorded. Oversize
      // postures warn and are dropped: telemetry must never break the
      // handshake.
      const posture = attest.posture;
      if (isPlainRecord(posture) && Object.keys(posture).length > 0) {
        const postureJson = JSON.stringify(posture);
        const postureBytes = Buffer.byteLength(postureJson, "utf8");
        if (postureBytes <= MAX_POSTURE_BYTES) {
          updateExclavePosture(db, exclaveId, postureJson);
        } else {
          console.warn(
            `[muzzle-server] attest posture for exclave ${exclaveId} is ${postureBytes} bytes ` +
              `(cap ${MAX_POSTURE_BYTES}); dropped without breaking the handshake`,
          );
        }
      }

      // The product version the binary was built with (`Attest.binaryVersion`).
      // Stored as software telemetry, never as a gate: a missing, malformed or
      // oversized value is reported and ignored (the previous one stays), and a
      // version older than this Hub only earns a soft badge in the console.
      // Mismatches must never break the handshake or the connection.
      const attestedVersion = AttestBinaryVersionDto.validate({
        binaryVersion: attest.binaryVersion,
      });
      if (!attestedVersion.ok) {
        console.warn(
          `[muzzle-server] attest binaryVersion for exclave ${exclaveId} ` +
            `${attestedVersion.issues[0]?.message ?? "is invalid"}; ignored`,
        );
      } else if (attestedVersion.value.binaryVersion !== undefined) {
        updateExclaveBinaryVersion(db, exclaveId, attestedVersion.value.binaryVersion);
      }

      return {
        ok: true as const,
        ready: Ready.build({
          capabilities: [...ops.describe().capabilities],
          // Phase 0 wires no resolver: `Boolean(undefined)` keeps every exclave
          // at `sudoEnabled: false` (the zero-behavior-change invariant).
          sudoEnabled: Boolean(deps.resolveSudoEnabled?.(exclaveId, attest.posture)),
          expiresAt: new Date(Date.now() + READY_TTL_MS).toISOString(),
          trustEpoch: 0,
        }),
      };
    },
    // onEnroll/onRenew intentionally absent: client certificates stay baked
    // into the binaries, so an unknown certificate is a 4401, never an enroll.
  };

  // ---------------------------------------------------------------------------
  // Ops port
  // ---------------------------------------------------------------------------

  /**
   * The connection an ephemeral (pre-HELLO) op rides on. No HELLO ran, so
   * there is no session id, no slot and no session row; the connection exists
   * only to translate this one op's answer frames onto the tunnel. It is
   * deliberately NOT cached in `connections`: an ephemeral tunnel is never
   * admitted, so `notifyPort.onClosed` never fires for it and a cached entry
   * would leak.
   */
  function ephemeralConnection(exclaveId: ExclaveId, tunnel: Tunnel): TunnelExclaveConnection {
    const ctx: AppContext = { kind: "ws", requestId: newRequestId(), exclaveId };
    const connection = new TunnelExclaveConnection(
      tunnel,
      { exclaveId, remoteAddr: null, userAgent: null, ctx },
      hub,
    );
    connection.sessionId = "";
    return connection;
  }

  const opsPort: HubOpsPort = {
    async onOp(exclaveId: ExclaveId, tunnel: Tunnel, op) {
      // The connection always exists here: the kernel dispatches ops only
      // after READY, and `onAdmitted` (which carries the peer identity) ran
      // first. The lookup is the defensive path only.
      const connection = connectionFor(
        exclaveId,
        tunnel,
        connections.get(tunnel)?.identity.remoteAddr ?? null,
      );
      connection.noteOpStart(op.opId);
      const startedAt = performance.now();
      const ts = new Date().toISOString();
      // The v1 wire form the existing ops handler expects, plus the v2 op
      // metadata (`deadlineMs`, `idempotencyKey`): the v1 handler ignores both
      // today, so this is zero behavior change — the fields are here so a
      // v2-aware handler can consume them without a ports rewrite.
      const payload: Record<string, unknown> = {
        type: "op",
        opId: op.opId,
        method: op.method,
        params: op.params,
        deadlineMs: op.deadlineMs,
        ...(op.idempotencyKey !== undefined ? { idempotencyKey: op.idempotencyKey } : {}),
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
          // The handler crashed before any frame went out: consume the
          // timing entry the `ok`/`err` frames would have consumed.
          connection.noteOpAbort(op.opId);
          record({ status: "err", errorCode: "server_error" });
        }
      });
    },

    onEventAck(exclaveId: ExclaveId, ack: EventAck): void {
      // An `EventAck` is a sign of life on the event plane: a peer that
      // answers an EVENT is alive, so refresh the slot exactly like an op
      // does — but only when the indexed tunnel is still live (a stale ack
      // for an evicted/disconnected exclave finds nothing to refresh).
      const tunnel = tunnelsByExclave.get(exclaveId);
      const connection = tunnel === undefined ? undefined : connections.get(tunnel);
      if (connection) hub.heartbeat(connection);
      deps.onEventAck?.(exclaveId, ack.eventId);
    },

    /**
     * The ephemeral pre-HELLO op (e.g. the installer's `sudo.execdDownloadToken`
     * mint): the peer certificate already named the exclave in
     * `resolvePeer`, but no session exists — the ops_log row carries a null
     * `sessionId`, no slot is touched and no 4409 arbitration runs. The peer
     * waits on exactly one answer, so a handler that crashed before sending
     * must still get an error frame rather than a silent hang.
     */
    async onEphemeralOp(exclaveId: ExclaveId, tunnel: Tunnel, op) {
      const connection = ephemeralConnection(exclaveId, tunnel);
      connection.noteOpStart(op.opId);
      const startedAt = performance.now();
      const ts = new Date().toISOString();
      const payload: Record<string, unknown> = {
        type: "op",
        opId: op.opId,
        method: op.method,
        params: op.params,
        deadlineMs: op.deadlineMs,
        ...(op.idempotencyKey !== undefined ? { idempotencyKey: op.idempotencyKey } : {}),
      };

      await appContext.run(connection.identity.ctx, async () => {
        const record = (outcome: OpOutcome): void => {
          try {
            const entry = insertOpLog(db, {
              ts,
              exclaveId,
              // No session ever existed on this connection.
              sessionId: null,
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
          connection.noteOpAbort(op.opId);
          // The peer is blocked on this one answer: answer the crash with a
          // server_error frame instead of letting it time out silently.
          connection.send({
            type: "err",
            opId: op.opId,
            code: "server_error",
            message: "Internal server error.",
          });
          record({ status: "err", errorCode: "server_error" });
        }
      });
    },
    // onDrainAck intentionally absent: no v1 counterpart yet.
  };

  // ---------------------------------------------------------------------------
  // Notification port
  // ---------------------------------------------------------------------------

  const notifyPort: HubNotifyPort = {
    onAdmitted(exclaveId: ExclaveId, tunnel: Tunnel, _ready: Ready, peer: PeerIdentity) {
      // The address comes from the kernel's accepted-socket identity, not
      // from a resolvePeer side table: a concurrent peer resolution for the
      // same exclave cannot overwrite it before the admit lands.
      const connection = connectionFor(exclaveId, tunnel, peer.remoteAddress ?? null);
      // The admitted tunnel owns the slot from here on: index it for the
      // exclave-id-only lookups (`opsPort.onEventAck`).
      tunnelsByExclave.set(exclaveId, tunnel);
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

    onConflict(exclaveId: ExclaveId, _existing: Tunnel, challenger: Tunnel, peer: PeerIdentity) {
      const occurredAt = new Date().toISOString();
      recordConflict(db, exclaveId, occurredAt);
      // The challenger lost the slot and never admitted a session: drop the
      // welcome id it minted, so the map holds live tunnels only.
      sessionIdsByTunnel.delete(challenger);

      const record = getExclaveRecord(db, exclaveId, hub);
      if (!record) return;
      hub.broadcast({
        type: "session.conflict",
        exclave: record,
        remoteAddr: peer.remoteAddress ?? null,
        occurredAt,
      });
    },

    onClosed(exclaveId: ExclaveId, tunnel: Tunnel, info) {
      const connection = connections.get(tunnel);
      connections.delete(tunnel);
      sessionIdsByTunnel.delete(tunnel);
      // Drop the reverse index only when the closing tunnel is still the
      // indexed one: a superseded tunnel's late close must not un-index the
      // replacement that already took the slot.
      if (tunnelsByExclave.get(exclaveId) === tunnel) tunnelsByExclave.delete(exclaveId);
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
