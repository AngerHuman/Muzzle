/**
 * Ingress session pool: the canonical owner of every ingress session's
 * mutable state (READY pool, active/pending/media streams, waiters, grant
 * expiry and media-retention timers) plus the revoked-id tombstones.
 *
 * Split out of navigator/src/egress-ingress.ts (ticket fd6e5): the pool owns
 * registerSession / revokeSession / suspendForMediaRetention /
 * revokeStaleSessions, the derived per-session counters, the waiter
 * notification and the grant authentication sequence shared by phase 1
 * (POST /egress/ready) and the media path (GET /media/artifacts/:id).
 *
 * Invariants (fail-closed, unchanged from the monolith): unknown session and
 * bad token both answer 401 auth (no enumeration oracle); a tombstoned id
 * answers 410 revoked; grant expiry revokes the pool + active streams and
 * wipes the session's artifacts; revocation scrubs token material and leaves
 * an id-only tombstone; only the id string is retained, never the token.
 */
import { timingSafeEqual } from "node:crypto";
import type http from "node:http";
import type tls from "node:tls";
import {
  EGRESS_HEADER_EXCLAVE_ID,
  EGRESS_HEADER_GRANT_EXPIRES_AT,
  EGRESS_HEADER_HUB_BOOT_ID,
  EGRESS_HEADER_SESSION_ID,
  EGRESS_READY_POOL_CAP,
  type EgressReadyErrorCode,
  type MediaErrorCode,
} from "@muzzle/protocol/egress-policy";
import {
  ID_SEGMENT_RE,
  SHA256_HEX_RE,
  UUID_RE as SHARED_UUID_RE,
} from "@muzzle/protocol/wire-shapes";
import { CoerceNumber, IsInt, IsString, Matches, Min, Validator } from "@muzzle/validator";
import type { StoredArtifact } from "../artifact-store";
import type { IngressConnBook } from "./conn-registry";

/** Max READY (idle, authenticated) connections parked per session — the shared EGRESS_READY_POOL_CAP. */
export const MAX_READY_PER_SESSION = EGRESS_READY_POOL_CAP;
/**
 * How long a revoked session id is remembered (tombstone) so re-READies are
 * answered 410 revoked instead of 401 auth. Only the id string is retained —
 * never the token or grant material.
 */
export const REVOKED_TOMBSTONE_MS = 10 * 60_000;
/** setTimeout clamps delays above 2^31-1 ms; re-arm loops never schedule past this. */
const MAX_TIMER_MS = 2_147_483_647; // 2^31 - 1

/**
 * The artifact lookup slice the ingress serves media downloads from (the
 * navigator's ArtifactStore implements it). Null means no media route: every
 * /media/ request answers 404 not_found (fail-closed).
 */
export interface ArtifactLookup {
  get(
    sessionId: string,
    artifactId: string,
    exclaveId: string,
    hubBootId: string,
  ): StoredArtifact | null;
  /**
   * Wipe every artifact of one session (optional; the navigator's
   * ArtifactStore implements it). Called from revokeSession so grant expiry
   * and revocation wipe the RAM bytes immediately, not only on session
   * close or the artifact TTL.
   */
  wipeSession?(sessionId: string): number;
}

export interface IngressSessionConfig {
  sessionId: string;
  exclaveId: string;
  /** Per-session 256-bit token (hex) from the Hub grant. */
  token: string;
  /** Epoch ms; the session lifetime bound (checked at phase 1 and claim). */
  grantExpiresAt: number;
  /** Hub process boot id; a Hub restart invalidates old grants. */
  hubBootId: string;
}

/**
 * Session/exclave id shape (matches the control-API SessionPathDto) — the
 * shared @muzzle/protocol/wire-shapes ID_SEGMENT_RE. Alnum-first: a leading
 * dot would make "."/".." valid ids. Minted ids (bs_<uuid>, ex_<hex>) start
 * alphanumeric.
 */
const ID_RE = ID_SEGMENT_RE;
/** Per-session 256-bit token, hex-encoded (32 bytes) — the shared SHA256_HEX_RE. */
const TOKEN_RE = SHA256_HEX_RE;
/** Hub boot id: randomUUID() per Hub process — the shared UUID_RE. */
const UUID_RE = SHARED_UUID_RE;

/**
 * Phase-1 grant headers, DTO-validated before use (AGENTS.md). Header values
 * arrive as strings from node:http; grantExpiresAt is coerced.
 * Decorator order is TC39 bottom-up: @IsString (bottom) applies first,
 * then @CoerceNumber, then @IsInt/@Min.
 */
class EgressReadyHeadersDto extends Validator {
  @Matches(ID_RE)
  @IsString()
  sessionId: string;

  @Matches(ID_RE)
  @IsString()
  exclaveId: string;

  @Matches(UUID_RE)
  @IsString()
  hubBootId: string;

  @Min(0)
  @IsInt()
  @CoerceNumber()
  @IsString()
  grantExpiresAt: number;

  @Matches(TOKEN_RE)
  @IsString()
  token: string;
}

export interface ReadyHeaders {
  sessionId: string;
  exclaveId: string;
  hubBootId: string;
  grantExpiresAt: number;
  token: string;
}

/** Parse + DTO-validate the phase-1 grant headers. Null on any invalid shape. */
export function parseReadyHeaders(headers: http.IncomingHttpHeaders): ReadyHeaders | null {
  // The authorization header is wire parsing, not DTO shape: node:http gives
  // string | string[] | undefined, and a duplicated/ambiguous header fails
  // closed to an empty token (the DTO then rejects it).
  const rawAuth = headers.authorization;
  const auth = typeof rawAuth === "string" ? rawAuth : "";
  const token = auth.startsWith("Bearer ") ? auth.slice("Bearer ".length) : "";
  // The remaining grant headers go straight into the DTO: node:http's
  // string | string[] | undefined values are rejected by @IsString (a
  // duplicated header is ambiguous — fail closed), and grantExpiresAt is
  // coerced by @CoerceNumber only after @IsString has rejected non-strings
  // (bottom-up decorator order), so arrays never reach the coercion.
  const result = EgressReadyHeadersDto.validate({
    sessionId: headers[EGRESS_HEADER_SESSION_ID],
    exclaveId: headers[EGRESS_HEADER_EXCLAVE_ID],
    hubBootId: headers[EGRESS_HEADER_HUB_BOOT_ID],
    grantExpiresAt: headers[EGRESS_HEADER_GRANT_EXPIRES_AT],
    token,
  });
  if (!result.ok) return null;
  return result.value as ReadyHeaders;
}

export interface PooledConn {
  sock: tls.TLSSocket;
  idleTimer: ReturnType<typeof setTimeout>;
}

export interface SessionState {
  cfg: IngressSessionConfig;
  revoked: boolean;
  readyPool: PooledConn[];
  activeStreams: Set<tls.TLSSocket>;
  /**
   * Active media downloads (GET /media/artifacts/:id responses in flight).
   * Tracked separately from activeStreams (CONNECT) with their own cap, so
   * revokeSession/grant expiry/session close destroy them synchronously.
   */
  activeMediaStreams: Set<tls.TLSSocket>;
  /**
   * Sockets claimed from the pool whose CONNECT negotiation is in flight.
   * Tracked separately from activeStreams so revokeSession/expiry destroy
   * them too — a socket is never untracked between pool-shift and 200.
   */
  pendingStreams: Set<tls.TLSSocket>;
  waiters: (() => void)[];
  grantExpiryTimer: ReturnType<typeof setTimeout> | null;
  /**
   * Media-only retention after a session close that produced a recording
   * (Phase 1 video): the READY pool and every stream are dead, but media
   * downloads (GET /media/artifacts/:id) stay authorized until
   * mediaOnlyUntil (bounded by the grant expiry), when the session is fully
   * revoked (wipe + tombstone). READY/CONNECT on a media-only session answer
   * 410 revoked.
   */
  mediaOnly: boolean;
  mediaOnlyUntil: number;
  mediaRetentionTimer: ReturnType<typeof setTimeout> | null;
}

/**
 * Per-connection bookkeeping shared between the raw handler and phase 1 —
 * the canonical registry book (navigator/src/egress/conn-registry.ts)
 * instantiated with this module's SessionState. Phase counts derive from
 * the registry's iterable book set; there are no manual counters.
 */
export type ConnBook = IngressConnBook<SessionState>;

/** Terminal-reject code: phase-1 (READY) codes plus the media-path codes. */
export type RejectCode = EgressReadyErrorCode | MediaErrorCode;

function tokenOk(presented: string, expected: string): boolean {
  const a = Buffer.from(presented, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

export interface IngressSessionPoolOptions {
  /** Revoked-session tombstone TTL ms. */
  revokedTombstoneMs: number;
  /** Artifact store wiped on revoke/expiry (wired by the facade). */
  artifacts: ArtifactLookup | null;
  /** Structured log sink; event names + ids only, never tokens. */
  log: (fields: Record<string, unknown>) => void;
}

/**
 * The canonical session pool: owns the sessions map, the revoked-id
 * tombstones, the grant-expiry and media-retention timers, and the grant
 * authentication sequence. The acceptor, connect negotiator and media
 * handler all delegate session auth/pooling here.
 */
export class IngressSessionPool {
  private readonly sessions = new Map<string, SessionState>();
  /**
   * Revoked session ids (id → revokedAt ms). Retained so re-READies are
   * answered 410 revoked after the session entry (and its token) is gone;
   * expired lazily. Bounded by the TTL × revoke rate.
   */
  private readonly revokedTombstones = new Map<string, number>();
  private readonly revokedTombstoneMs: number;
  private artifacts: ArtifactLookup | null;
  private readonly log: (fields: Record<string, unknown>) => void;

  constructor(opts: IngressSessionPoolOptions) {
    this.revokedTombstoneMs = opts.revokedTombstoneMs;
    this.artifacts = opts.artifacts;
    this.log = opts.log;
  }

  /** Register a session (Hub control API openSession). Duplicate ids throw. */
  registerSession(cfg: IngressSessionConfig): void {
    if (this.sessions.has(cfg.sessionId)) {
      throw new Error(`duplicate session id: ${cfg.sessionId}`);
    }
    this.sweepTombstones();
    // A fresh registration supersedes any tombstone of the same id.
    this.revokedTombstones.delete(cfg.sessionId);
    // Observing a different hubBootId on openSession means the Hub
    // restarted — every older-boot session is stale. Revoke them here (the
    // Hub also calls revokeStaleSessions at startup; this covers the case
    // where that call was missed). Single-Hub deployment is assumed.
    for (const [id, session] of [...this.sessions]) {
      if (session.cfg.hubBootId !== cfg.hubBootId) {
        this.revokeSession(id, "stale_hub_boot");
      }
    }
    const session: SessionState = {
      // Copy the config: revokeSession scrubs the token material of the
      // stored copy without mutating the caller's object.
      cfg: { ...cfg },
      revoked: false,
      readyPool: [],
      activeStreams: new Set(),
      activeMediaStreams: new Set(),
      pendingStreams: new Set(),
      waiters: [],
      grantExpiryTimer: null,
      mediaOnly: false,
      mediaOnlyUntil: 0,
      mediaRetentionTimer: null,
    };
    // grantExpiresAt is the session lifetime bound (no renewal). At expiry
    // the whole ingress session (pool + pending + active streams) is revoked;
    // openStream additionally refuses expired claims before the timer fires.
    const ttlMs = cfg.grantExpiresAt - Date.now();
    if (ttlMs <= 0) {
      throw new Error("grant already expired");
    }
    this.scheduleGrantExpiry(session, cfg.sessionId);
    this.sessions.set(cfg.sessionId, session);
    this.log({ event: "egress.session.registered", sessionId: cfg.sessionId });
  }

  /**
   * Arm the grant-expiry revoke timer, re-arming safely past the 2^31-1 ms
   * setTimeout overflow limit: a very long TTL schedules at most MAX_TIMER_MS
   * ahead and re-checks the remaining time when the timer fires.
   */
  private scheduleGrantExpiry(session: SessionState, sessionId: string): void {
    const arm = (): void => {
      const remaining = session.cfg.grantExpiresAt - Date.now();
      if (remaining <= 0) {
        this.revokeSession(sessionId, "grant_expired");
        return;
      }
      session.grantExpiryTimer = setTimeout(
        () => {
          session.grantExpiryTimer = null;
          arm();
        },
        Math.min(remaining, MAX_TIMER_MS),
      );
      session.grantExpiryTimer.unref?.();
    };
    arm();
  }

  /**
   * Revoke: kill the session's READY pool and every active stream, scrub the
   * token material, remove the session from the map and remember the id in a
   * TTL tombstone so further phase-1 requests are answered 410 revoked.
   * Idempotent.
   */
  revokeSession(sessionId: string, reason: string): boolean {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    session.revoked = true;
    this.log({ event: "egress.session.revoked", sessionId, reason });
    if (session.grantExpiryTimer !== null) {
      clearTimeout(session.grantExpiryTimer);
      session.grantExpiryTimer = null;
    }
    if (session.mediaRetentionTimer !== null) {
      clearTimeout(session.mediaRetentionTimer);
      session.mediaRetentionTimer = null;
    }
    session.mediaOnly = false;
    for (const conn of [...session.readyPool]) {
      this.removeFromPool(session, conn);
      conn.sock.destroy();
    }
    // In-flight CONNECT negotiations must die with the session too — their
    // sockets are claimed from the pool but not yet in activeStreams.
    for (const sock of [...session.pendingStreams]) {
      sock.destroy();
    }
    session.pendingStreams.clear();
    for (const sock of [...session.activeStreams]) {
      sock.destroy();
    }
    session.activeStreams.clear();
    // Active media downloads die with the session too — revoke, grant expiry
    // and session close destroy them synchronously through this path.
    for (const sock of [...session.activeMediaStreams]) {
      sock.destroy();
    }
    session.activeMediaStreams.clear();
    // Wipe the session's stored media artifacts (RAM) on revoke/expiry too —
    // not only on session close or the per-artifact TTL (review fix).
    this.artifacts?.wipeSession?.(sessionId);
    this.notifyWaiters(session);
    // Drop the entry so session/token retention cannot grow unbounded.
    // In-flight openStream callers hold their own reference and observe
    // session.revoked; new lookups miss the map and hit the tombstone.
    session.cfg.token = "";
    session.cfg.hubBootId = "";
    this.sessions.delete(sessionId);
    this.revokedTombstones.set(sessionId, Date.now());
    this.sweepTombstones();
    return true;
  }

  /**
   * Media-only retention after a session close that produced a recording
   * (Phase 1 video): destroy the READY pool, pending/active streams and any
   * in-flight media downloads IMMEDIATELY (same kill set as revokeSession),
   * but keep the session registered so `GET /media/artifacts/:id` stays
   * grant-authenticated for a short bounded window (bounded by the grant
   * expiry) while the agent fetches the finalized recording. At the window
   * end the session is fully revoked (artifacts wiped + tombstone). READY /
   * CONNECT on a media-only session answer 410 revoked. Returns false when
   * the session is unknown or already revoked.
   */
  suspendForMediaRetention(sessionId: string, retentionMs: number): boolean {
    const session = this.sessions.get(sessionId);
    if (session === undefined || session.revoked) return false;
    // Re-entry safe: never leak the previously armed retention timer — clear
    // it before (re)arming below, and keep a single media-only window.
    if (session.mediaRetentionTimer !== null) {
      clearTimeout(session.mediaRetentionTimer);
      session.mediaRetentionTimer = null;
    }
    session.mediaOnly = true;
    session.mediaOnlyUntil = Math.min(Date.now() + retentionMs, session.cfg.grantExpiresAt);
    this.log({ event: "egress.session.media_retention", sessionId });
    for (const conn of [...session.readyPool]) {
      this.removeFromPool(session, conn);
      conn.sock.destroy();
    }
    for (const sock of [...session.pendingStreams]) {
      sock.destroy();
    }
    session.pendingStreams.clear();
    for (const sock of [...session.activeStreams]) {
      sock.destroy();
    }
    session.activeStreams.clear();
    for (const sock of [...session.activeMediaStreams]) {
      sock.destroy();
    }
    session.activeMediaStreams.clear();
    this.notifyWaiters(session);
    const arm = (): void => {
      const remaining = session.mediaOnlyUntil - Date.now();
      if (remaining <= 0) {
        session.mediaRetentionTimer = null;
        this.revokeSession(sessionId, "media_retention_expired");
        return;
      }
      session.mediaRetentionTimer = setTimeout(
        () => {
          session.mediaRetentionTimer = null;
          arm();
        },
        Math.min(remaining, MAX_TIMER_MS),
      );
      session.mediaRetentionTimer.unref?.();
    };
    arm();
    return true;
  }

  /**
   * Revoke every session whose registered hubBootId differs from the
   * given one (Hub startup after a restart). Returns the revoke count.
   */
  revokeStaleSessions(hubBootId: string): number {
    let revoked = 0;
    for (const [id, session] of [...this.sessions]) {
      if (session.cfg.hubBootId !== hubBootId) {
        if (this.revokeSession(id, "stale_hub_boot")) revoked += 1;
      }
    }
    return revoked;
  }

  /** Revoke every live session (ingress stop()); the map is snapshotted first. */
  revokeAllSessions(reason: string): void {
    for (const sessionId of [...this.sessions.keys()]) {
      this.revokeSession(sessionId, reason);
    }
  }

  /** Drop every tombstone (ingress stop(): no retention past shutdown). */
  clearTombstones(): void {
    this.revokedTombstones.clear();
  }

  /** Remove tombstones older than the TTL (lazy, bounded retention). */
  sweepTombstones(): void {
    const cutoff = Date.now() - this.revokedTombstoneMs;
    for (const [id, at] of this.revokedTombstones) {
      if (at < cutoff) this.revokedTombstones.delete(id);
    }
  }

  /** The live session entry for an id (acceptor/negotiator/media lookups). */
  getSession(sessionId: string): SessionState | undefined {
    return this.sessions.get(sessionId);
  }

  /** Live session entries held in the map (tests + health introspection). */
  get trackedSessionCount(): number {
    return this.sessions.size;
  }

  /** Live READY pool size of a session (tests + health introspection). */
  readyCount(sessionId: string): number {
    return this.sessions.get(sessionId)?.readyPool.length ?? 0;
  }

  /** Active stream count of a session (tests + health introspection). */
  activeCount(sessionId: string): number {
    return this.sessions.get(sessionId)?.activeStreams.size ?? 0;
  }

  /** In-flight CONNECT count of a session (tests + health introspection). */
  pendingCount(sessionId: string): number {
    return this.sessions.get(sessionId)?.pendingStreams.size ?? 0;
  }

  /** Active media-download count of a session (tests + health introspection). */
  activeMediaCount(sessionId: string): number {
    return this.sessions.get(sessionId)?.activeMediaStreams.size ?? 0;
  }

  /** Wire the artifact store that serves GET /media/artifacts/:id. */
  setArtifacts(artifacts: ArtifactLookup | null): void {
    this.artifacts = artifacts;
  }

  removeFromPool(session: SessionState, conn: PooledConn): void {
    const idx = session.readyPool.indexOf(conn);
    if (idx !== -1) session.readyPool.splice(idx, 1);
  }

  notifyWaiters(session: SessionState): void {
    const waiters = session.waiters;
    session.waiters = [];
    for (const fn of waiters) fn();
  }

  /**
   * The grant authentication sequence shared by phase 1 (POST /egress/ready)
   * and the media path (GET /media/artifacts/:id) — identical semantics:
   * unknown session and bad token both answer 401 auth (no enumeration
   * oracle), a tombstoned id answers 410 revoked, then exclave id,
   * timing-safe token, grant-expiry equality + future, Hub boot id.
   */
  authenticateGrant(
    headers: ReadyHeaders,
  ): { ok: true; session: SessionState } | { ok: false; code: RejectCode } {
    const found = this.sessions.get(headers.sessionId);
    if (found === undefined || found.revoked) {
      // Unknown session and bad token both answer 401 auth — no
      // session-enumeration oracle. A tombstoned id answers 410 revoked so
      // the revocation stays observable until the tombstone expires.
      if (this.revokedTombstones.has(headers.sessionId)) {
        return { ok: false, code: "revoked" };
      }
      return { ok: false, code: "auth" };
    }
    if (headers.exclaveId !== found.cfg.exclaveId) {
      return { ok: false, code: "auth" };
    }
    if (!tokenOk(headers.token, found.cfg.token)) {
      return { ok: false, code: "auth" };
    }
    if (headers.grantExpiresAt !== found.cfg.grantExpiresAt) {
      return { ok: false, code: "auth" };
    }
    if (headers.grantExpiresAt <= Date.now()) {
      return { ok: false, code: "grant_expired" };
    }
    if (headers.hubBootId !== found.cfg.hubBootId) {
      return { ok: false, code: "boot_id_mismatch" };
    }
    return { ok: true, session: found };
  }
}
