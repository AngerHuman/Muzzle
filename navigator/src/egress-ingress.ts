/**
 * Navigator egress ingress: the dedicated TLS listener (default :9444) the
 * exclave host dials OUT to, one connection per browser TCP stream.
 *
 * Transport: standard HTTP/1.1 over TLS (node:http parsing/serialization on
 * both sides — no handwritten framing). Phase 1: the exclave sends
 * POST /egress/ready with Connection: Upgrade and the grant headers; valid
 * requests are answered 101 Switching Protocols and the socket is parked in
 * the session's READY pool. Phase 2: openStream claims a parked socket and
 * sends HTTP CONNECT <authority> over it; the exclave answers 200 and raw
 * bytes are piped both ways (coalesced head bytes are preserved exactly).
 *
 * Local invariants (fail-closed): pre-TLS and pre-auth connections are
 * capped globally with handshake/header deadlines; phase 1 is header-only
 * (body framing rejected); the grant token is compared timing-safe and
 * unknown session / bad token both answer 401 (no enumeration oracle);
 * grant expiry revokes the pool + active streams; revocation kills every
 * socket, scrubs token material and leaves an id-only tombstone answered
 * 410; stale READY sockets are retried a bounded number of times.
 *
 * This module is the thin EgressIngress facade (ticket fd6e5): the
 * implementation lives in cohesive modules under navigator/src/egress/ —
 * conn-registry.ts (canonical socket/book registry), session-pool.ts
 * (sessions, tombstones, grant auth), acceptor.ts (raw + phase-1 servers,
 * terminal reject), connect-negotiator.ts (openStream/CONNECT) and
 * media-handler.ts (GET /media/artifacts/:id). All constants, types and
 * reasonPhrase are re-exported here so callers need no import changes.
 *
 * Full design: docs/design/navigator-egress-transport.md.
 */
import type tls from "node:tls";
import { MAX_ACTIVE_MEDIA_STREAMS_PER_SESSION } from "@muzzle/protocol/egress-policy";
import {
  IngressAcceptor,
  KEEPALIVE_MS,
  MAX_PRE_AUTH_CONNS_GLOBAL,
  MAX_PRE_TLS_CONNS_GLOBAL,
  PHASE1_HEADERS_TIMEOUT_MS,
  PHASE1_MAX_HEADER_BYTES,
  READY_IDLE_MS,
  reasonPhrase,
  TLS_HANDSHAKE_TIMEOUT_MS,
} from "./egress/acceptor";
import { IngressConnRegistry } from "./egress/conn-registry";
import {
  ConnectNegotiator,
  MAX_ACTIVE_STREAMS_PER_SESSION,
  MAX_STALE_RETRIES,
  OPEN_TIMEOUT_MS,
} from "./egress/connect-negotiator";
import { MediaHandler } from "./egress/media-handler";
import {
  type ArtifactLookup,
  type IngressSessionConfig,
  IngressSessionPool,
  MAX_READY_PER_SESSION,
  REVOKED_TOMBSTONE_MS,
  type SessionState,
} from "./egress/session-pool";

export type { ArtifactLookup, IngressSessionConfig };
export {
  KEEPALIVE_MS,
  MAX_ACTIVE_MEDIA_STREAMS_PER_SESSION,
  MAX_ACTIVE_STREAMS_PER_SESSION,
  MAX_PRE_AUTH_CONNS_GLOBAL,
  MAX_PRE_TLS_CONNS_GLOBAL,
  MAX_READY_PER_SESSION,
  MAX_STALE_RETRIES,
  OPEN_TIMEOUT_MS,
  PHASE1_HEADERS_TIMEOUT_MS,
  PHASE1_MAX_HEADER_BYTES,
  READY_IDLE_MS,
  REVOKED_TOMBSTONE_MS,
  reasonPhrase,
  TLS_HANDSHAKE_TIMEOUT_MS,
};

export interface EgressIngressOptions {
  /** Bind address (0.0.0.0 in compose: the exclave reaches it L4-direct). */
  host: string;
  port: number;
  tlsKeyPath: string;
  tlsCertPath: string;
  tlsHandshakeTimeoutMs?: number;
  phase1HeadersTimeoutMs?: number;
  openTimeoutMs?: number;
  maxReadyPerSession?: number;
  maxActiveStreamsPerSession?: number;
  /** Max active media downloads per session. Default 4 (see protocol). */
  maxActiveMediaStreamsPerSession?: number;
  maxPreTlsConnsGlobal?: number;
  maxPreAuthConnsGlobal?: number;
  readyIdleMs?: number;
  /** Revoked-session tombstone TTL ms. Default 10 min. */
  revokedTombstoneMs?: number;
  /** Artifact store serving GET /media/artifacts/:id (wired by main.ts). */
  artifacts?: ArtifactLookup | null;
  /** Structured log sink; event names + ids only, never tokens. */
  log?: (fields: Record<string, unknown>) => void;
}

/**
 * The egress ingress facade: composes the canonical connection registry,
 * the session pool, the acceptor, the connect negotiator and the media
 * handler, and preserves the exact public API of the pre-split monolith
 * (main.ts, sessions.ts, tests and client e2e tests import it unchanged).
 */
export class EgressIngress {
  /**
   * Canonical iterable connection-book registry: owns the live books, the
   * socket -> book map (raw + wrapped TLS sockets share one book) and the
   * allConns socket set. preTlsCount/preAuthCount derive from it.
   */
  private readonly registry = new IngressConnRegistry<SessionState>();
  private readonly pool: IngressSessionPool;
  private readonly acceptor: IngressAcceptor;
  private readonly negotiator: ConnectNegotiator;
  private readonly mediaHandler: MediaHandler;

  constructor(opts: EgressIngressOptions) {
    const log = opts.log ?? (() => {});
    const artifacts = opts.artifacts ?? null;
    this.pool = new IngressSessionPool({
      revokedTombstoneMs: opts.revokedTombstoneMs ?? REVOKED_TOMBSTONE_MS,
      artifacts,
      log,
    });
    this.mediaHandler = new MediaHandler({
      registry: this.registry,
      pool: this.pool,
      maxActiveMediaStreamsPerSession:
        opts.maxActiveMediaStreamsPerSession ?? MAX_ACTIVE_MEDIA_STREAMS_PER_SESSION,
      artifacts,
      log,
    });
    this.acceptor = new IngressAcceptor({
      host: opts.host,
      port: opts.port,
      tlsKeyPath: opts.tlsKeyPath,
      tlsCertPath: opts.tlsCertPath,
      tlsHandshakeTimeoutMs: opts.tlsHandshakeTimeoutMs ?? TLS_HANDSHAKE_TIMEOUT_MS,
      phase1HeadersTimeoutMs: opts.phase1HeadersTimeoutMs ?? PHASE1_HEADERS_TIMEOUT_MS,
      maxPreTlsConnsGlobal: opts.maxPreTlsConnsGlobal ?? MAX_PRE_TLS_CONNS_GLOBAL,
      maxPreAuthConnsGlobal: opts.maxPreAuthConnsGlobal ?? MAX_PRE_AUTH_CONNS_GLOBAL,
      maxReadyPerSession: opts.maxReadyPerSession ?? MAX_READY_PER_SESSION,
      readyIdleMs: opts.readyIdleMs ?? READY_IDLE_MS,
      registry: this.registry,
      pool: this.pool,
      onMediaRequest: (req, res) => this.mediaHandler.onMediaRequest(req, res),
      log,
    });
    this.negotiator = new ConnectNegotiator({
      pool: this.pool,
      registry: this.registry,
      openTimeoutMs: opts.openTimeoutMs ?? OPEN_TIMEOUT_MS,
      maxActiveStreamsPerSession: opts.maxActiveStreamsPerSession ?? MAX_ACTIVE_STREAMS_PER_SESSION,
      log,
    });
  }

  /** The bound port (0 before start). */
  get port(): number {
    return this.acceptor.port;
  }

  start(): Promise<number> {
    return this.acceptor.start();
  }

  /** Register a session (Hub control API openSession). Duplicate ids throw. */
  registerSession(cfg: IngressSessionConfig): void {
    this.pool.registerSession(cfg);
  }

  /**
   * Revoke: kill the session's READY pool and every active stream, scrub the
   * token material, remove the session from the map and remember the id in a
   * TTL tombstone so further phase-1 requests are answered 410 revoked.
   * Idempotent. Owned by the session pool.
   */
  revokeSession(sessionId: string, reason: string): boolean {
    return this.pool.revokeSession(sessionId, reason);
  }

  /**
   * Media-only retention after a session close that produced a recording:
   * the READY pool and every stream die immediately, but media downloads
   * stay grant-authenticated for a short bounded window. Owned by the
   * session pool.
   */
  suspendForMediaRetention(sessionId: string, retentionMs: number): boolean {
    return this.pool.suspendForMediaRetention(sessionId, retentionMs);
  }

  /**
   * Revoke every session whose registered hubBootId differs from the
   * given one (Hub startup after a restart). Returns the revoke count.
   */
  revokeStaleSessions(hubBootId: string): number {
    return this.pool.revokeStaleSessions(hubBootId);
  }

  /** Live session entries held in the map (tests + health introspection). */
  get trackedSessionCount(): number {
    return this.pool.trackedSessionCount;
  }

  /** Live READY pool size of a session (tests + health introspection). */
  readyCount(sessionId: string): number {
    return this.pool.readyCount(sessionId);
  }

  /** Active stream count of a session (tests + health introspection). */
  activeCount(sessionId: string): number {
    return this.pool.activeCount(sessionId);
  }

  /** In-flight CONNECT count of a session (tests + health introspection). */
  pendingCount(sessionId: string): number {
    return this.pool.pendingCount(sessionId);
  }

  /** Active media-download count of a session (tests + health introspection). */
  activeMediaCount(sessionId: string): number {
    return this.pool.activeMediaCount(sessionId);
  }

  /** Wire the artifact store that serves GET /media/artifacts/:id. */
  setArtifacts(artifacts: ArtifactLookup | null): void {
    this.pool.setArtifacts(artifacts);
    this.mediaHandler.setArtifacts(artifacts);
  }

  /** Pre-TLS raw connection count, derived from the canonical registry (tests + health introspection). */
  get preTlsCount(): number {
    return this.registry.preTlsCount;
  }

  /** Pre-auth (post-handshake, pre-phase-1-auth) connection count, derived from the registry. */
  get preAuthCount(): number {
    return this.registry.preAuthCount;
  }

  async stop(): Promise<void> {
    this.pool.revokeAllSessions("ingress shutdown");
    this.pool.clearTombstones();
    // Pre-auth connections belong to no session yet; destroy every live
    // socket so server.close() cannot hang on them.
    this.registry.destroyAll();
    await this.acceptor.close();
  }

  /**
   * Claim a READY connection of the session, send the HTTP CONNECT for
   * (host, port) over it and wait for the exclave's response. A socket that
   * dies before the response (stale NAT-killed READY) is retried on the next
   * READY connection up to MAX_STALE_RETRIES within the open timeout.
   * Resolves with the raw pipe socket (paused, head bytes pushed back).
   * Rejects with EgressOpenError (code + loopback HTTP status) on policy,
   * expiry, cap, timeout and abort failures. Owned by the connect negotiator.
   */
  openStream(
    sessionId: string,
    host: string,
    port: number,
    signal?: AbortSignal,
  ): Promise<tls.TLSSocket> {
    return this.negotiator.openStream(sessionId, host, port, signal);
  }
}
