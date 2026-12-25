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
 * Full design: docs/design/navigator-egress-transport.md.
 */
import { randomUUID, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import { MediaRangeHeaderDto } from "@muzzle/protocol/egress-dto";
import {
  downloadContentDisposition,
  EGRESS_HEADER_ERROR,
  EGRESS_HEADER_EXCLAVE_ID,
  EGRESS_HEADER_GRANT_EXPIRES_AT,
  EGRESS_HEADER_HUB_BOOT_ID,
  EGRESS_HEADER_SESSION_ID,
  EGRESS_OPEN_STATUS_NO_READY,
  EGRESS_OPEN_STATUS_TIMEOUT,
  EGRESS_READY_ERROR_STATUS,
  EGRESS_READY_PATH,
  EGRESS_READY_POOL_CAP,
  EGRESS_UPGRADE_TOKEN,
  EgressOpenError,
  type EgressReadyErrorCode,
  formatConnectAuthority,
  MAX_ACTIVE_MEDIA_STREAMS_PER_SESSION,
  MEDIA_ARTIFACT_ID_RE,
  MEDIA_ARTIFACTS_PATH_PREFIX,
  MEDIA_ERROR_STATUS,
  type MediaErrorCode,
  mediaContentRange,
  mediaUnsatisfiableContentRange,
  resolveMediaRange,
} from "@muzzle/protocol/egress-policy";
import {
  ID_SEGMENT_RE,
  SHA256_HEX_RE,
  UUID_RE as SHARED_UUID_RE,
} from "@muzzle/protocol/wire-shapes";
import { CoerceNumber, IsInt, IsString, Matches, Min, Validator } from "@muzzle/validator";
import type { StoredArtifact } from "./artifact-store";

/** Max time a raw pre-TLS connection has to complete the TLS handshake. */
export const TLS_HANDSHAKE_TIMEOUT_MS = 5_000;
/** Max time a post-handshake pre-auth connection has to send phase-1 headers. */
export const PHASE1_HEADERS_TIMEOUT_MS = 5_000;
/** Max phase-1 HTTP header bytes (node:http maxHeaderSize). */
export const PHASE1_MAX_HEADER_BYTES = 8192;
/** Max time to claim a READY connection and negotiate CONNECT. */
export const OPEN_TIMEOUT_MS = 10_000;
/** Max READY (idle, authenticated) connections parked per session — the shared EGRESS_READY_POOL_CAP. */
export const MAX_READY_PER_SESSION = EGRESS_READY_POOL_CAP;
/** Max active (CONNECT-negotiated) streams per session. */
export const MAX_ACTIVE_STREAMS_PER_SESSION = 64;
/**
 * Max active media downloads (GET /media/artifacts/:id) per session —
 * deliberately separate from the CONNECT stream cap above. Default from
 * @muzzle/protocol/egress-policy (4).
 */
export { MAX_ACTIVE_MEDIA_STREAMS_PER_SESSION };
/** Max raw connections worldwide still pre-TLS-handshake. */
export const MAX_PRE_TLS_CONNS_GLOBAL = 64;
/** Max connections worldwide post-handshake but pre-phase-1-auth. */
export const MAX_PRE_AUTH_CONNS_GLOBAL = 64;
/** Stale READY socket retries within one openStream claim. */
export const MAX_STALE_RETRIES = 2;
/** TCP keepalive probe interval for ingress sockets (idle streams survive). */
export const KEEPALIVE_MS = 30_000;
/** Parked READY sockets idle beyond this are destroyed (exclave refills). */
export const READY_IDLE_MS = 10 * 60_000;
/**
 * How long a revoked session id is remembered (tombstone) so re-READies are
 * answered 410 revoked instead of 401 auth. Only the id string is retained —
 * never the token or grant material.
 */
export const REVOKED_TOMBSTONE_MS = 10 * 60_000;
/** Destroy fallback after a terminal reject's end() (allowHalfOpen safety). */
const TERMINAL_DESTROY_FALLBACK_MS = 500;
/**
 * Fallback that destroys a media-download socket whose response was sent but
 * whose peer never closed (a wedged client must not hold a media slot).
 */
const MEDIA_STREAM_DESTROY_FALLBACK_MS = 10_000;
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

interface ReadyHeaders {
  sessionId: string;
  exclaveId: string;
  hubBootId: string;
  grantExpiresAt: number;
  token: string;
}

/**
 * Media path segment DTO: /media/artifacts/<artifactId> where the id is a
 * 128-bit random hex string (AGENTS.md: DTO-validated, not handwritten).
 */
class MediaArtifactIdDto extends Validator {
  @Matches(MEDIA_ARTIFACT_ID_RE)
  @IsString()
  artifactId: string;
}

/**
 * Body-framing check shared by the phase-1 READY handler and the media
 * handler — one set of framing rules for both header-only paths (the copies
 * this replaces were duplicated and could drift).
 *
 * Bun's node:http client AUTO-APPENDS `Content-Length: 0` to empty POSTs (it
 * cannot be suppressed via headers), so a zero Content-Length is a genuinely
 * empty body and is accepted. Rejected: any Transfer-Encoding, a non-zero
 * Content-Length, or a malformed Content-Length value. (Low-level wire
 * framing, not DTO shape — AGENTS.md documented exception.)
 */
function hasRequestBody(headers: http.IncomingHttpHeaders): boolean {
  const contentLength = headers["content-length"];
  const transferEncoding = headers["transfer-encoding"];
  return (
    transferEncoding !== undefined ||
    (contentLength !== undefined &&
      (typeof contentLength !== "string" ||
        !/^[0-9]+$/.test(contentLength) ||
        Number(contentLength) > 0))
  );
}

/** Parse + DTO-validate the phase-1 grant headers. Null on any invalid shape. */
function parseReadyHeaders(headers: http.IncomingHttpHeaders): ReadyHeaders | null {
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

interface PooledConn {
  sock: tls.TLSSocket;
  idleTimer: ReturnType<typeof setTimeout>;
}

interface SessionState {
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

/** Per-connection bookkeeping shared between the raw handler and phase 1. */
interface ConnBook {
  phase: "pre-tls" | "pre-auth" | "ready" | "stream" | "media";
  session: SessionState | null;
  authed: boolean;
  counted: boolean;
  phase1Timer: ReturnType<typeof setTimeout> | null;
}

/**
 * A READY socket died before the CONNECT completed — claim may retry. It is
 * an EgressOpenError (not a plain Error) so exhaustion of the stale retries
 * maps to the documented browser-facing 503 instead of the codeless 502
 * fallback in connect-proxy.
 */
class StaleConnError extends EgressOpenError {
  constructor() {
    super("stale_conn", EGRESS_OPEN_STATUS_NO_READY, "tunnel connection closed during CONNECT");
    this.name = "StaleConnError";
  }
}

const STATUS_TEXT: Record<number, string> = {
  400: "Bad Request",
  401: "Unauthorized",
  404: "Not Found",
  409: "Conflict",
  410: "Gone",
  416: "Range Not Satisfiable",
  429: "Too Many Requests",
};

function tokenOk(presented: string, expected: string): boolean {
  const a = Buffer.from(presented, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

/** Terminal-reject code: phase-1 (READY) codes plus the media-path codes. */
type RejectCode = EgressReadyErrorCode | MediaErrorCode;

function rejectStatus(code: RejectCode): number {
  if (code in EGRESS_READY_ERROR_STATUS) {
    return EGRESS_READY_ERROR_STATUS[code as EgressReadyErrorCode];
  }
  return MEDIA_ERROR_STATUS[code as MediaErrorCode];
}

export class EgressIngress {
  private readonly sessions = new Map<string, SessionState>();
  /**
   * Revoked session ids (id → revokedAt ms). Retained so re-READies are
   * answered 410 revoked after the session entry (and its token) is gone;
   * expired lazily. Bounded by the TTL × revoke rate.
   */
  private readonly revokedTombstones = new Map<string, number>();
  private rawServer: net.Server | null = null;
  private readonly phase1Server: http.Server;
  private readonly secureContext: tls.SecureContext;
  private boundPort = 0;
  private preTlsConns = 0;
  private preAuthConns = 0;
  /** Every live ingress socket (raw, pre-auth, pooled, active) — destroyed at stop. */
  private readonly allConns = new Set<net.Socket>();
  /** Per-socket bookkeeping shared with the phase-1 server handlers. */
  private readonly books = new WeakMap<net.Socket, ConnBook>();
  private readonly tlsHandshakeTimeoutMs: number;
  private readonly phase1HeadersTimeoutMs: number;
  private readonly openTimeoutMs: number;
  private readonly maxReadyPerSession: number;
  private readonly maxActiveStreamsPerSession: number;
  private readonly maxActiveMediaStreamsPerSession: number;
  private readonly maxPreTlsConnsGlobal: number;
  private readonly maxPreAuthConnsGlobal: number;
  private readonly readyIdleMs: number;
  private readonly revokedTombstoneMs: number;
  private artifacts: ArtifactLookup | null;
  private readonly log: (fields: Record<string, unknown>) => void;

  constructor(private readonly opts: EgressIngressOptions) {
    this.tlsHandshakeTimeoutMs = opts.tlsHandshakeTimeoutMs ?? TLS_HANDSHAKE_TIMEOUT_MS;
    this.phase1HeadersTimeoutMs = opts.phase1HeadersTimeoutMs ?? PHASE1_HEADERS_TIMEOUT_MS;
    this.openTimeoutMs = opts.openTimeoutMs ?? OPEN_TIMEOUT_MS;
    this.maxReadyPerSession = opts.maxReadyPerSession ?? MAX_READY_PER_SESSION;
    this.maxActiveStreamsPerSession =
      opts.maxActiveStreamsPerSession ?? MAX_ACTIVE_STREAMS_PER_SESSION;
    this.maxActiveMediaStreamsPerSession =
      opts.maxActiveMediaStreamsPerSession ?? MAX_ACTIVE_MEDIA_STREAMS_PER_SESSION;
    this.maxPreTlsConnsGlobal = opts.maxPreTlsConnsGlobal ?? MAX_PRE_TLS_CONNS_GLOBAL;
    this.maxPreAuthConnsGlobal = opts.maxPreAuthConnsGlobal ?? MAX_PRE_AUTH_CONNS_GLOBAL;
    this.readyIdleMs = opts.readyIdleMs ?? READY_IDLE_MS;
    this.revokedTombstoneMs = opts.revokedTombstoneMs ?? REVOKED_TOMBSTONE_MS;
    this.artifacts = opts.artifacts ?? null;
    this.log = opts.log ?? (() => {});
    this.secureContext = tls.createSecureContext({
      key: fs.readFileSync(opts.tlsKeyPath),
      cert: fs.readFileSync(opts.tlsCertPath),
    });
    // maxHeaderSize is honored by Bun via createServer options: oversized
    // headers -> HPE_HEADER_OVERFLOW -> clientError -> destroy.
    this.phase1Server = http.createServer({ maxHeaderSize: PHASE1_MAX_HEADER_BYTES });
    // Bun ignores server.headersTimeout (observed on 1.4.5; the explicit
    // timer below is kept regardless — a slowloris connection must not stay
    // open past the deadline), so the phase-1 header deadline is enforced by
    // an explicit per-connection timer in onRawConnection instead. The
    // assignment below is kept for Node compat.
    this.phase1Server.headersTimeout = this.phase1HeadersTimeoutMs;
    this.phase1Server.requestTimeout = 0;
    this.phase1Server.on("upgrade", (req, socket, head) =>
      this.onPhase1Upgrade(req, socket as tls.TLSSocket, head),
    );
    this.phase1Server.on("request", (req, res) => {
      // Header-only binary media downloads ride the same per-stream TLS
      // connection, authenticated by the same grant headers as phase 1.
      if (req.method === "GET" && req.url?.startsWith(MEDIA_ARTIFACTS_PATH_PREFIX) === true) {
        void this.onMediaRequest(req, res).catch(() => {
          // A defect in the media handler must not escape into the http
          // server's event emission: answer generically and destroy.
          this.log({ event: "egress.ingress.media_error" });
          try {
            res.destroy();
          } catch {
            // already gone
          }
        });
        return;
      }
      // Any other non-upgrade request on the ingress is a protocol violation.
      this.log({ event: "egress.ingress.bad_request", method: req.method, url: req.url });
      res.writeHead(400, {
        [EGRESS_HEADER_ERROR]: "bad_request",
        Connection: "close",
        "Content-Length": "0",
      });
      res.end();
    });
    this.phase1Server.on("clientError", (err, socket) => {
      this.log({ event: "egress.ingress.client_error", error: err.message });
      socket.destroy();
    });
  }

  /** The bound port (0 before start). */
  get port(): number {
    return this.boundPort;
  }

  async start(): Promise<number> {
    const server = net.createServer({ allowHalfOpen: true }, (rawSock) =>
      this.onRawConnection(rawSock),
    );
    this.rawServer = server;
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(this.opts.port, this.opts.host, () => resolve());
    });
    const address = server.address();
    this.boundPort =
      typeof address === "object" && address !== null ? address.port : this.opts.port;
    this.log({
      event: "egress.ingress.listening",
      host: this.opts.host,
      port: this.boundPort,
    });
    return this.boundPort;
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

  /** Remove tombstones older than the TTL (lazy, bounded retention). */
  private sweepTombstones(): void {
    const cutoff = Date.now() - this.revokedTombstoneMs;
    for (const [id, at] of this.revokedTombstones) {
      if (at < cutoff) this.revokedTombstones.delete(id);
    }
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

  /** Pre-TLS raw connection count (tests + health introspection). */
  get preTlsCount(): number {
    return this.preTlsConns;
  }

  /** Pre-auth (post-handshake, pre-phase-1-auth) connection count. */
  get preAuthCount(): number {
    return this.preAuthConns;
  }

  async stop(): Promise<void> {
    for (const sessionId of [...this.sessions.keys()]) {
      this.revokeSession(sessionId, "ingress shutdown");
    }
    this.revokedTombstones.clear();
    // Pre-auth connections belong to no session yet; destroy every live
    // socket so server.close() cannot hang on them.
    for (const sock of [...this.allConns]) {
      sock.destroy();
    }
    const server = this.rawServer;
    this.rawServer = null;
    if (server !== null) {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    }
    this.phase1Server.close();
  }

  /**
   * Claim a READY connection of the session, send the HTTP CONNECT for
   * (host, port) over it and wait for the exclave's response. A socket that
   * dies before the response (stale NAT-killed READY) is retried on the next
   * READY connection up to MAX_STALE_RETRIES within the open timeout.
   * Resolves with the raw pipe socket (paused, head bytes pushed back).
   * Rejects with EgressOpenError (code + loopback HTTP status) on policy,
   * expiry, cap, timeout and abort failures.
   */
  async openStream(
    sessionId: string,
    host: string,
    port: number,
    signal?: AbortSignal,
  ): Promise<tls.TLSSocket> {
    const session = this.sessions.get(sessionId);
    if (session === undefined || session.revoked || session.mediaOnly) {
      throw new EgressOpenError("revoked", EGRESS_READY_ERROR_STATUS.revoked);
    }
    if (session.cfg.grantExpiresAt <= Date.now()) {
      throw new EgressOpenError("grant_expired", EGRESS_READY_ERROR_STATUS.grant_expired);
    }
    // Function form, not a narrowed value: TS would otherwise narrow
    // signal?.aborted after the first check and flag later comparisons.
    const isAborted = (): boolean => signal?.aborted === true;
    if (isAborted()) {
      throw new EgressOpenError("aborted", 499);
    }
    const deadline = Date.now() + this.openTimeoutMs;
    let staleRetries = 0;
    for (;;) {
      if (isAborted()) {
        throw new EgressOpenError("aborted", 499);
      }
      if (session.revoked || !this.sessions.has(sessionId)) {
        throw new EgressOpenError("revoked", EGRESS_READY_ERROR_STATUS.revoked);
      }
      if (session.cfg.grantExpiresAt <= Date.now()) {
        throw new EgressOpenError("grant_expired", EGRESS_READY_ERROR_STATUS.grant_expired);
      }
      // Check active + in-flight CONNECT count before claiming a READY socket.
      // Re-checked each loop iteration so waiters waking concurrently and
      // stale retries cannot claim past the cap; the 200 path still guards
      // the final race.
      if (
        session.activeStreams.size + session.pendingStreams.size >=
        this.maxActiveStreamsPerSession
      ) {
        throw new EgressOpenError("active_stream_cap", EGRESS_OPEN_STATUS_NO_READY);
      }
      const conn = session.readyPool.shift();
      if (conn !== undefined) {
        clearTimeout(conn.idleTimer);
        // Track the claimed socket as pending until the CONNECT settles, so
        // revokeSession/expiry destroy it mid-negotiation.
        session.pendingStreams.add(conn.sock);
        try {
          return await this.negotiateConnect(session, conn.sock, host, port, deadline, signal);
        } catch (err) {
          if (err instanceof StaleConnError && staleRetries < MAX_STALE_RETRIES) {
            staleRetries += 1;
            this.log({
              event: "egress.open.stale_retry",
              sessionId,
              attempt: staleRetries,
            });
            continue;
          }
          throw err;
        }
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new EgressOpenError("timeout", EGRESS_OPEN_STATUS_TIMEOUT);
      }
      await new Promise<void>((resolve) => {
        const done = (): void => {
          clearTimeout(timer);
          signal?.removeEventListener("abort", onAbort);
          // Remove ourselves from the waiter list on timeout/abort too — a
          // waiter that already resolved must not linger until the next
          // notifyWaiters (bounded retention under repeated timeouts).
          const idx = session.waiters.indexOf(done);
          if (idx !== -1) session.waiters.splice(idx, 1);
          resolve();
        };
        const timer = setTimeout(done, remaining);
        const onAbort = (): void => done();
        signal?.addEventListener("abort", onAbort, { once: true });
        session.waiters.push(done);
      });
    }
  }

  // ---------------------------------------------------------------------------
  // Raw connection handling (pre-TLS cap + handshake timeout + TLS wrap)
  // ---------------------------------------------------------------------------

  private onRawConnection(rawSock: net.Socket): void {
    this.sweepTombstones();
    if (this.preTlsConns >= this.maxPreTlsConnsGlobal) {
      this.log({ event: "egress.ingress.pre_tls_cap" });
      rawSock.destroy();
      return;
    }
    this.preTlsConns += 1;
    this.allConns.add(rawSock);
    rawSock.setKeepAlive(true, KEEPALIVE_MS);
    const book: ConnBook = {
      phase: "pre-tls",
      session: null,
      authed: false,
      counted: true,
      phase1Timer: null,
    };
    this.books.set(rawSock, book);

    let tlsSock: tls.TLSSocket | null = null;
    const handshakeTimer = setTimeout(() => {
      if (book.phase === "pre-tls") {
        this.log({ event: "egress.ingress.handshake_timeout" });
        rawSock.destroy();
      }
    }, this.tlsHandshakeTimeoutMs);

    const onRawClose = (): void => {
      clearTimeout(handshakeTimer);
      this.allConns.delete(rawSock);
      if (book.counted && book.phase === "pre-tls") {
        book.counted = false;
        this.preTlsConns -= 1;
      }
      if (tlsSock !== null) this.allConns.delete(tlsSock);
      this.finishBook(book, rawSock);
    };
    rawSock.once("close", onRawClose);
    rawSock.once("error", () => rawSock.destroy());

    // Wrap the raw socket in TLS as the SERVER, so the pre-TLS cap and
    // handshake timeout apply BEFORE any TLS bytes are processed.
    // allowHalfOpen passes through the wrap (half-close propagation works)
    // but is missing from Bun's TLSSocketOptions type.
    tlsSock = new tls.TLSSocket(rawSock, {
      isServer: true,
      secureContext: this.secureContext,
      allowHalfOpen: true,
    } as tls.TLSSocketOptions);
    this.allConns.add(tlsSock);
    this.books.set(tlsSock, book);
    tlsSock.on("secure", () => {
      clearTimeout(handshakeTimer);
      if (book.phase !== "pre-tls") return; // destroyed while handshaking
      book.phase = "pre-auth";
      this.preTlsConns -= 1;
      book.counted = false;
      if (this.preAuthConns >= this.maxPreAuthConnsGlobal) {
        this.log({ event: "egress.ingress.pre_auth_cap" });
        tlsSock.destroy();
        return;
      }
      this.preAuthConns += 1;
      book.counted = true;
      // Explicit phase-1 header deadline — Bun ignores
      // server.headersTimeout, so the slowloris bound is
      // this timer: from TLS-secure to phase-1 auth completion.
      const phase1Timer = setTimeout(() => {
        if (book.phase === "pre-auth") {
          this.log({ event: "egress.ingress.phase1_timeout" });
          tlsSock.destroy();
        }
      }, this.phase1HeadersTimeoutMs);
      phase1Timer.unref?.();
      book.phase1Timer = phase1Timer;
      // Hand the TLS socket to the standard node:http phase-1 parser.
      this.phase1Server.emit("connection", tlsSock);
    });
    tlsSock.on("error", () => tlsSock.destroy());
    tlsSock.once("close", () => {
      this.allConns.delete(tlsSock as tls.TLSSocket);
      this.finishBook(book, tlsSock as tls.TLSSocket);
    });
  }

  /** Decrement the pre-auth counter exactly once when a book leaves pre-auth. */
  private finishBook(book: ConnBook, sock: net.Socket): void {
    if (book.phase1Timer !== null) {
      clearTimeout(book.phase1Timer);
      book.phase1Timer = null;
    }
    if (book.counted && book.phase === "pre-auth") {
      book.counted = false;
      this.preAuthConns -= 1;
    }
    this.books.delete(sock);
  }

  // ---------------------------------------------------------------------------
  // Phase 1: HTTP POST /egress/ready with Upgrade
  // ---------------------------------------------------------------------------

  private onPhase1Upgrade(req: http.IncomingMessage, sock: tls.TLSSocket, head: Buffer): void {
    // Bun 1.5.0 note: for an upgrade request that carries body framing
    // (Content-Length/Transfer-Encoding), the upgrade event's `socket` is an
    // UpgradeStream wrapper while `req.socket` remains the wrapped TLSSocket
    // that was registered in books. Look up by req.socket first, then the
    // event socket, so bad body-framed requests are rejected explicitly
    // instead of being destroyed without a response.
    const book = this.books.get(req.socket as tls.TLSSocket) ?? this.books.get(sock);
    if (book === undefined || book.phase !== "pre-auth") {
      sock.destroy();
      return;
    }
    // Reject body framing and pipelined bytes: phase 1 is header-only.
    // hasRequestBody owns the framing rules (Bun's client auto-appends
    // `Content-Length: 0` to empty POSTs, so a zero Content-Length is a
    // genuinely empty body and is accepted; any Transfer-Encoding, non-zero
    // or malformed Content-Length is rejected).
    const connection = (req.headers.connection ?? "").toLowerCase();
    const upgrade = (req.headers.upgrade ?? "").toLowerCase();
    if (
      req.method !== "POST" ||
      req.url !== EGRESS_READY_PATH ||
      !connection.includes("upgrade") ||
      upgrade !== EGRESS_UPGRADE_TOKEN ||
      hasRequestBody(req.headers) ||
      head.length > 0
    ) {
      this.log({ event: "egress.ingress.bad_request" });
      this.terminalReject(sock, book, "bad_request");
      return;
    }
    const headers = parseReadyHeaders(req.headers);
    if (headers === null) {
      this.terminalReject(sock, book, "bad_request");
      return;
    }
    const authed = this.authenticateGrant(headers);
    if (!authed.ok) {
      this.terminalReject(sock, book, authed.code);
      return;
    }
    const found = authed.session;
    // A media-retention (closed recording) session authorizes artifact
    // downloads only — its READY pool is dead, so phase 1 answers 410.
    if (found.mediaOnly) {
      this.terminalReject(sock, book, "revoked");
      return;
    }
    if (found.readyPool.length >= this.maxReadyPerSession) {
      this.terminalReject(sock, book, "pool_full");
      return;
    }
    // Authenticated: answer 101 and park the socket in the READY pool.
    book.phase = "ready";
    book.authed = true;
    book.session = found;
    if (book.phase1Timer !== null) {
      clearTimeout(book.phase1Timer);
      book.phase1Timer = null;
    }
    if (book.counted) {
      book.counted = false;
      this.preAuthConns -= 1;
    }
    sock.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
        `Connection: Upgrade\r\nUpgrade: ${EGRESS_UPGRADE_TOKEN}\r\n\r\n`,
    );
    const conn: PooledConn = {
      sock,
      idleTimer: setTimeout(() => {
        this.log({ event: "egress.conn.idle_expired", sessionId: headers.sessionId });
        this.removeFromPool(found, conn);
        sock.destroy();
        this.notifyWaiters(found);
      }, this.readyIdleMs),
    };
    conn.idleTimer.unref?.();
    found.readyPool.push(conn);
    this.notifyWaiters(found);
    this.log({
      event: "egress.conn.ready",
      sessionId: headers.sessionId,
      pool: found.readyPool.length,
    });
    // Control-phase close bookkeeping: a parked socket whose peer disappears
    // must leave the pool and wake waiters; an active stream must leave the
    // activeStreams set (bounded cap) when it closes.
    sock.once("close", () => {
      clearTimeout(conn.idleTimer);
      if (book.session !== null) {
        if (book.phase !== "stream") this.removeFromPool(book.session, conn);
        book.session.activeStreams.delete(sock);
        this.notifyWaiters(book.session);
      }
    });
    sock.once("end", () => {
      // allowHalfOpen: a peer FIN surfaces as 'end'. A control-phase
      // connection whose peer is gone is useless — destroy it so the close
      // handler does the bookkeeping. Active streams are left to the raw
      // pipe, which propagates the half-close itself.
      if (book.phase !== "stream") sock.destroy();
    });
  }

  /**
   * The grant authentication sequence shared by phase 1 (POST /egress/ready)
   * and the media path (GET /media/artifacts/:id) — identical semantics:
   * unknown session and bad token both answer 401 auth (no enumeration
   * oracle), a tombstoned id answers 410 revoked, then exclave id,
   * timing-safe token, grant-expiry equality + future, Hub boot id.
   */
  private authenticateGrant(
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

  // ---------------------------------------------------------------------------
  // Media path: header-only GET /media/artifacts/:id (binary artifact download)
  // ---------------------------------------------------------------------------

  /**
   * Serve one artifact download. Header-only GET authenticated by the same
   * grant as phase 1 (reused verbatim: EgressReadyHeadersDto, timing-safe
   * tokenOk, tombstones 410, grantExpiresAt, hubBootId). Rejects non-GET
   * (routed away before this), Transfer-Encoding, any non-zero or malformed
   * Content-Length (a request body is a smuggling vector), malformed path
   * ids and grant headers. The 200 response streams the raw bytes with
   * Content-Length, Content-Type, X-Content-Type-Options: nosniff and no
   * caching; the socket is tracked in the session's activeMediaStreams
   * (bounded, separate from the CONNECT cap) so revokeSession / grant expiry
   * / session close destroy it synchronously.
   */
  private async onMediaRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const sock = req.socket as tls.TLSSocket;
    const book = this.books.get(sock);
    if (book === undefined || book.phase !== "pre-auth") {
      // Not a live pre-auth connection (e.g. a pipelined second request on a
      // media socket): nothing to answer, just destroy.
      sock.destroy();
      return;
    }
    // Body framing: phase-1 rules verbatim via the shared hasRequestBody
    // helper — a zero Content-Length is a genuinely empty body (Bun's client
    // auto-appends it), anything else — Transfer-Encoding, non-zero or
    // malformed Content-Length — is rejected.
    if (hasRequestBody(req.headers)) {
      this.log({ event: "egress.ingress.media_body_rejected" });
      this.terminalReject(sock, book, "bad_request");
      return;
    }
    // Path: /media/artifacts/<artifactId> with the id DTO-validated.
    const segment = (req.url ?? "").slice(MEDIA_ARTIFACTS_PATH_PREFIX.length);
    const parsedId = MediaArtifactIdDto.validate({ artifactId: segment });
    if (!parsedId.ok || segment.includes("/")) {
      this.log({ event: "egress.ingress.media_bad_path" });
      this.terminalReject(sock, book, "bad_request");
      return;
    }
    const artifactId = parsedId.value.artifactId;
    const headers = parseReadyHeaders(req.headers);
    if (headers === null) {
      this.terminalReject(sock, book, "bad_request");
      return;
    }
    const authed = this.authenticateGrant(headers);
    if (!authed.ok) {
      this.terminalReject(sock, book, authed.code);
      return;
    }
    const session = authed.session;
    // The artifact must exist AND be bound to this (session, exclave, boot).
    const artifact = this.artifacts?.get(
      headers.sessionId,
      artifactId,
      headers.exclaveId,
      headers.hubBootId,
    );
    if (artifact === null || artifact === undefined) {
      this.log({ event: "egress.ingress.media_not_found", sessionId: headers.sessionId });
      this.terminalReject(sock, book, "not_found");
      return;
    }
    // A media-retention (closed recording) session whose window has lapsed is
    // dead — the retention timer revokes it; this is the in-path re-check.
    if (session.mediaOnly && Date.now() >= session.mediaOnlyUntil) {
      this.terminalReject(sock, book, "revoked");
      return;
    }
    if (session.activeMediaStreams.size >= this.maxActiveMediaStreamsPerSession) {
      this.log({ event: "egress.ingress.media_cap", sessionId: headers.sessionId });
      this.terminalReject(sock, book, "media_stream_cap");
      return;
    }
    // Range (RFC 9110, Phase 1): the header SHAPE is DTO-validated here; the
    // shared resolver classifies single/multi/satisfiable. Invalid syntax ->
    // 400 bad_request; multi-range or unsatisfiable -> 416 with
    // Content-Range: bytes */total (single ranges only, never multipart).
    const rangeParsed = MediaRangeHeaderDto.validate({ range: req.headers.range });
    if (!rangeParsed.ok) {
      this.log({ event: "egress.ingress.media_bad_range" });
      this.terminalReject(sock, book, "bad_request");
      return;
    }
    const resolution = resolveMediaRange(rangeParsed.value.range, artifact.byteLength);
    if (resolution.kind === "syntax") {
      this.log({ event: "egress.ingress.media_bad_range" });
      this.terminalReject(sock, book, "bad_request");
      return;
    }
    if (resolution.kind === "multi" || resolution.kind === "unsatisfiable") {
      this.log({ event: "egress.ingress.media_range_rejected", kind: resolution.kind });
      this.terminalReject(sock, book, "range_not_satisfiable", {
        "Content-Range": mediaUnsatisfiableContentRange(artifact.byteLength),
        "Accept-Ranges": "bytes",
      });
      return;
    }
    // Authenticated: leave pre-auth (release the pre-auth slot + phase-1
    // timer) exactly like the READY path, then track the download.
    book.phase = "media";
    book.authed = true;
    book.session = session;
    if (book.phase1Timer !== null) {
      clearTimeout(book.phase1Timer);
      book.phase1Timer = null;
    }
    if (book.counted) {
      book.counted = false;
      this.preAuthConns -= 1;
    }
    session.activeMediaStreams.add(sock);
    // The bounded destroy fallback (a peer that never closes after the
    // response must not hold a media slot forever) is cleared on EVERY
    // release path — res.end completion and socket close/error — so no
    // timer is retained after a normal or aborted download (review fix).
    let fallback: ReturnType<typeof setTimeout> | null = null;
    const release = (): void => {
      if (fallback !== null) {
        clearTimeout(fallback);
        fallback = null;
      }
      session.activeMediaStreams.delete(sock);
    };
    sock.once("close", release);
    sock.once("error", () => {
      release();
      sock.destroy();
    });
    this.log({
      event: "egress.media.open",
      sessionId: headers.sessionId,
      artifactId,
      byteLength: artifact.byteLength,
      ...(resolution.kind === "range" ? { range: `${resolution.start}-${resolution.end}` } : {}),
    });
    // Raw bytes with the exact framing: Content-Length, Content-Type,
    // nosniff, no caching, Accept-Ranges: bytes. A download artifact (one
    // stored with a sanitized filename) additionally carries
    // Content-Disposition: attachment so the exclave's fetch saves it under
    // the downloaded file's name. The header value is always plain ASCII
    // (downloadContentDisposition emits an RFC 5987 filename* ext-value for
    // non-ASCII names), so writeHead can never throw ERR_INVALID_CHAR here.
    // A single Range answers 206 with
    // Content-Range and the exact slice length; no Range answers 200 with
    // the whole artifact. Connection: close — the socket is single-use.
    const baseHeaders = {
      "Content-Type": artifact.mimeType,
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store",
      "Accept-Ranges": "bytes",
      Connection: "close",
      ...(artifact.filename !== undefined
        ? { "Content-Disposition": downloadContentDisposition(artifact.filename) }
        : {}),
    } as const;
    if (resolution.kind === "range") {
      const { start, end } = resolution;
      const slice = artifact.data.subarray(start, end + 1); // view, no copy
      res.writeHead(206, {
        ...baseHeaders,
        "Content-Range": mediaContentRange(start, end, artifact.byteLength),
        "Content-Length": String(end - start + 1),
      });
      res.end(slice, () => {
        release();
        sock.destroy();
      });
    } else {
      res.writeHead(200, {
        ...baseHeaders,
        "Content-Length": String(artifact.byteLength),
      });
      res.end(artifact.data, () => {
        release();
        sock.destroy();
      });
    }
    // Arm the fallback only when the socket is still alive; release() clears it.
    if (!sock.destroyed) {
      fallback = setTimeout(() => {
        fallback = null;
        release();
        sock.destroy();
      }, MEDIA_STREAM_DESTROY_FALLBACK_MS);
      fallback.unref?.();
    }
  }

  /**
   * Single terminal reject: answer the standard error status with
   * X-Muzzle-Error + Connection: close, then end+destroy exactly once
   * (end callback destroy plus a bounded fallback — never a bare end with
   * allowHalfOpen, which would leave the write side open forever).
   */
  private terminalReject(
    sock: tls.TLSSocket,
    book: ConnBook,
    code: RejectCode,
    extraHeaders?: Record<string, string>,
  ): void {
    const status = rejectStatus(code);
    this.log({ event: "egress.ingress.rejected", code, status });
    if (book.phase1Timer !== null) {
      clearTimeout(book.phase1Timer);
      book.phase1Timer = null;
    }
    book.phase = "pre-auth"; // stays pre-auth until close; counted once
    const extra = Object.entries(extraHeaders ?? {})
      .map(([name, value]) => `${name}: ${value}\r\n`)
      .join("");
    const body =
      `HTTP/1.1 ${status} ${STATUS_TEXT[status] ?? "Error"}\r\n` +
      `${EGRESS_HEADER_ERROR}: ${code}\r\n` +
      extra +
      "Connection: close\r\nContent-Length: 0\r\n\r\n";
    let destroyed = false;
    const destroy = (): void => {
      if (destroyed) return;
      destroyed = true;
      sock.destroy();
    };
    sock.end(body, () => destroy());
    const fallback = setTimeout(destroy, TERMINAL_DESTROY_FALLBACK_MS);
    fallback.unref?.();
  }

  // ---------------------------------------------------------------------------
  // Phase 2: CONNECT negotiation over a claimed READY socket
  // ---------------------------------------------------------------------------

  private removeFromPool(session: SessionState, conn: PooledConn): void {
    const idx = session.readyPool.indexOf(conn);
    if (idx !== -1) session.readyPool.splice(idx, 1);
  }

  private notifyWaiters(session: SessionState): void {
    const waiters = session.waiters;
    session.waiters = [];
    for (const fn of waiters) fn();
  }

  private negotiateConnect(
    session: SessionState,
    sock: tls.TLSSocket,
    host: string,
    port: number,
    deadline: number,
    signal?: AbortSignal,
  ): Promise<tls.TLSSocket> {
    return new Promise((resolve, reject) => {
      const book = this.books.get(sock);
      const authority = formatConnectAuthority(host, port);
      const remaining = Math.max(1, deadline - Date.now());
      let settled = false;
      const finish = (): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        // The CONNECT settled one way or another — the socket leaves the
        // pending set (the 200 path moves it to activeStreams).
        session.pendingStreams.delete(sock);
      };
      const fail = (err: Error): void => {
        if (settled) return;
        finish();
        sock.destroy();
        reject(err);
      };
      const timer = setTimeout(() => {
        fail(new EgressOpenError("timeout", EGRESS_OPEN_STATUS_TIMEOUT));
      }, remaining);
      const onAbort = (): void => {
        fail(new EgressOpenError("aborted", 499));
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      sock.once("close", () => {
        if (settled) return;
        finish();
        reject(new StaleConnError());
      });
      sock.once("end", () => {
        if (settled) return;
        finish();
        reject(new StaleConnError());
      });
      sock.once("error", () => {
        if (settled) return;
        finish();
        reject(new StaleConnError());
      });

      // Bun note: createConnection is honored only with NO agent option;
      // the unique fake host keeps the global agent key unique so this
      // parked socket can never be handed to another request, and the real
      // authority rides in the explicit Host header.
      const req = http.request({
        method: "CONNECT",
        path: authority,
        host: `parked-${randomUUID()}`,
        port: 1,
        headers: { Host: authority },
        createConnection: () => sock,
      });
      req.on("connect", (res, _socket, head) => {
        if (settled) return;
        const status = res.statusCode ?? 0;
        if (status === 200) {
          // Re-check revocation/registration/expiry before resolving: a
          // revoke or grant expiry during the in-flight CONNECT must not
          // yield a live stream (the socket is in pendingStreams, so
          // revokeSession already destroyed it — this check covers the
          // race where the 200 arrived first).
          const expired = session.cfg.grantExpiresAt <= Date.now();
          const stale =
            expired || session.revoked || this.sessions.get(session.cfg.sessionId) !== session;
          finish();
          if (stale) {
            sock.destroy();
            reject(
              new EgressOpenError(
                expired ? "grant_expired" : "revoked",
                EGRESS_READY_ERROR_STATUS[expired ? "grant_expired" : "revoked"],
              ),
            );
            return;
          }
          if (session.activeStreams.size >= this.maxActiveStreamsPerSession) {
            sock.destroy();
            reject(new EgressOpenError("active_stream_cap", EGRESS_OPEN_STATUS_NO_READY));
            return;
          }
          if (book !== undefined) book.phase = "stream";
          session.activeStreams.add(sock);
          // Hand the socket to the proxy's raw pipe: push back any data-phase
          // bytes that arrived coalesced with the 200 headers, then pause
          // until the proxy attaches its listeners.
          if (head.length > 0) sock.unshift(head);
          sock.pause();
          this.log({
            event: "egress.stream.open",
            sessionId: session.cfg.sessionId,
            host,
            port,
          });
          resolve(sock);
          return;
        }
        const codeHeader = res.headers[EGRESS_HEADER_ERROR];
        const code = typeof codeHeader === "string" ? codeHeader : "dial_failed";
        fail(new EgressOpenError(code, status || 502));
      });
      req.on("response", (res) => {
        // A non-CONNECT response to a CONNECT request is a protocol error.
        fail(new EgressOpenError("bad_response", res.statusCode ?? 502));
      });
      req.on("error", () => {
        if (settled) return;
        finish();
        reject(new StaleConnError());
      });
      req.end();
    });
  }
}
