/**
 * Navigator egress ingress: the dedicated TLS listener (default :9444) the
 * exclave host dials OUT to, one connection per browser TCP stream.
 *
 * Per-session READY pools: the Hub registers a session over the control API
 * (openSession) with its egress token, grant expiry and Hub boot id; the
 * exclave then opens poolSize outbound TLS connections, each presenting a
 * HELLO. A valid HELLO is answered READY and the connection waits in the
 * session's pool until the per-session loopback CONNECT proxy claims it for
 * one browser stream (OPEN {host,port} → OK|ERR → raw pipe).
 *
 * Fail-closed properties:
 * - HELLO must present the exact sessionId/exclaveId, the timing-safe
 *   per-session token, the registered grant expiry (still in the future) and
 *   the current Hub boot id; anything else gets ERR <code> and a close.
 * - a revoked session kills its whole pool and every active stream, is
 *   removed from the session map with its token material scrubbed, and
 *   re-HELLOs are answered ERR revoked while a TTL tombstone (id only, no
 *   token) remembers the revocation;
 * - pre-auth connections are capped globally and must complete HELLO within
 *   helloTimeoutMs;
 * - a stale READY socket (killed by NAT, detected when OPEN is answered with
 *   a close/error) is retried on the next READY connection, up to
 *   MAX_STALE_RETRIES attempts within the open timeout, then the claim fails
 *   (the proxy answers 502 — browser.open stays fail-closed client-side).
 *
 * Idle READY connections and active streams are NEVER killed by a timer;
 * TCP keepalive (~30s) handles dead peers.
 */
import { timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import tls from "node:tls";
import type { EgressHelloErrorCode } from "@muzzle/protocol/egress-policy";
import { LineReader, parseEgressHello } from "./egress-protocol";

/** Max time a pre-auth connection has to present a valid HELLO. */
export const HELLO_TIMEOUT_MS = 5_000;
/** Max time to claim a READY connection and negotiate OPEN. */
export const OPEN_TIMEOUT_MS = 10_000;
/** Max READY (idle, authenticated) connections parked per session. */
export const MAX_READY_PER_SESSION = 8;
/** Max active (OPEN-negotiated) streams per session. */
export const MAX_ACTIVE_STREAMS_PER_SESSION = 64;
/** Max connections worldwide still in the pre-auth HELLO phase. */
export const MAX_PRE_AUTH_CONNS_GLOBAL = 64;
/** Stale READY socket retries within one openStream claim. */
export const MAX_STALE_RETRIES = 2;
/** TCP keepalive probe interval for ingress sockets (idle streams survive). */
export const KEEPALIVE_MS = 30_000;
/**
 * How long a revoked session id is remembered (tombstone) so re-HELLOs are
 * answered ERR revoked instead of wrong_session. Only the id string is
 * retained — never the token or grant material.
 */
export const REVOKED_TOMBSTONE_MS = 10 * 60_000;

export interface IngressSessionConfig {
  sessionId: string;
  exclaveId: string;
  /** Per-session 256-bit token (hex) from the Hub grant. */
  token: string;
  /** Epoch ms; must equal the HELLO value and be in the future. */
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
  helloTimeoutMs?: number;
  openTimeoutMs?: number;
  maxReadyPerSession?: number;
  maxActiveStreamsPerSession?: number;
  maxPreAuthConnsGlobal?: number;
  /** Revoked-session tombstone TTL ms. Default 10 min. */
  revokedTombstoneMs?: number;
  /** Structured log sink; event names + ids only, never tokens. */
  log?: (fields: Record<string, unknown>) => void;
}

type Phase = "hello" | "ready" | "stream";

interface PooledConn {
  sock: tls.TLSSocket;
  reader: LineReader;
  phase: Phase;
  onLine: ((line: string) => void) | null;
  ingressHandler: ((chunk: Buffer) => void) | null;
}

interface SessionState {
  cfg: IngressSessionConfig;
  revoked: boolean;
  readyPool: PooledConn[];
  activeStreams: Set<tls.TLSSocket>;
  waiters: (() => void)[];
}

/** A READY socket died before OK — claim may retry on the next READY conn. */
class StaleConnError extends Error {
  constructor() {
    super("tunnel connection closed during OPEN");
    this.name = "StaleConnError";
  }
}

function tokenOk(presented: string, expected: string): boolean {
  const a = Buffer.from(presented, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

export class EgressIngress {
  private readonly sessions = new Map<string, SessionState>();
  /**
   * Revoked session ids (id → revokedAt ms). Retained so re-HELLOs are
   * answered ERR revoked after the session entry (and its token) is gone;
   * expired lazily. Bounded by the TTL × revoke rate.
   */
  private readonly revokedTombstones = new Map<string, number>();
  private server: tls.Server | null = null;
  private boundPort = 0;
  private preAuthConns = 0;
  /** Every live ingress socket (pre-auth, pooled, active) — destroyed at stop. */
  private readonly allConns = new Set<tls.TLSSocket>();
  private readonly helloTimeoutMs: number;
  private readonly openTimeoutMs: number;
  private readonly maxReadyPerSession: number;
  private readonly maxActiveStreamsPerSession: number;
  private readonly maxPreAuthConnsGlobal: number;
  private readonly revokedTombstoneMs: number;
  private readonly log: (fields: Record<string, unknown>) => void;

  constructor(private readonly opts: EgressIngressOptions) {
    this.helloTimeoutMs = opts.helloTimeoutMs ?? HELLO_TIMEOUT_MS;
    this.openTimeoutMs = opts.openTimeoutMs ?? OPEN_TIMEOUT_MS;
    this.maxReadyPerSession = opts.maxReadyPerSession ?? MAX_READY_PER_SESSION;
    this.maxActiveStreamsPerSession =
      opts.maxActiveStreamsPerSession ?? MAX_ACTIVE_STREAMS_PER_SESSION;
    this.maxPreAuthConnsGlobal = opts.maxPreAuthConnsGlobal ?? MAX_PRE_AUTH_CONNS_GLOBAL;
    this.revokedTombstoneMs = opts.revokedTombstoneMs ?? REVOKED_TOMBSTONE_MS;
    this.log = opts.log ?? (() => {});
  }

  /** The bound port (0 before start). */
  get port(): number {
    return this.boundPort;
  }

  async start(): Promise<number> {
    const server = tls.createServer(
      {
        key: fs.readFileSync(this.opts.tlsKeyPath),
        cert: fs.readFileSync(this.opts.tlsCertPath),
        allowHalfOpen: true,
      },
      (sock) => this.onConnection(sock),
    );
    this.server = server;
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
    this.sessions.set(cfg.sessionId, {
      // Copy the config: revokeSession scrubs the token material of the
      // stored copy without mutating the caller's object.
      cfg: { ...cfg },
      revoked: false,
      readyPool: [],
      activeStreams: new Set(),
      waiters: [],
    });
    this.log({ event: "egress.session.registered", sessionId: cfg.sessionId });
  }

  /**
   * Revoke: kill the session's READY pool and every active stream, scrub the
   * token material, remove the session from the map and remember the id in a
   * TTL tombstone so further HELLOs are answered ERR revoked. Idempotent.
   */
  revokeSession(sessionId: string, reason: string): boolean {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    session.revoked = true;
    this.log({ event: "egress.session.revoked", sessionId, reason });
    for (const conn of [...session.readyPool]) {
      this.removeFromPool(session, conn);
      conn.sock.destroy();
    }
    for (const sock of [...session.activeStreams]) {
      sock.destroy();
    }
    session.activeStreams.clear();
    this.notifyWaiters(session);
    // R3: drop the entry so session/token retention cannot grow unbounded.
    // In-flight openStream callers hold their own reference and observe
    // session.revoked; new lookups miss the map and hit the tombstone.
    session.cfg.token = "";
    session.cfg.hubBootId = "";
    this.sessions.delete(sessionId);
    this.revokedTombstones.set(sessionId, Date.now());
    this.sweepTombstones();
    return true;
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

  /** Pre-auth (HELLO-phase) connection count (tests + health introspection). */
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
    const server = this.server;
    this.server = null;
    if (server !== null) {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    }
  }

  /**
   * Claim a READY connection of the session, send OPEN {host,port} and wait
   * for OK. A socket that dies before OK (stale NAT-killed READY) is retried
   * on the next READY connection up to MAX_STALE_RETRIES within the open
   * timeout. Resolves with the raw pipe socket (paused, control handler
   * detached, leftover bytes pushed back).
   */
  async openStream(sessionId: string, host: string, port: number): Promise<tls.TLSSocket> {
    const session = this.sessions.get(sessionId);
    if (session === undefined || session.revoked) {
      throw new Error("egress session not available");
    }
    const deadline = Date.now() + this.openTimeoutMs;
    let staleRetries = 0;
    for (;;) {
      const conn = session.readyPool.shift();
      if (conn !== undefined) {
        try {
          return await this.negotiateOpen(session, conn, host, port, deadline);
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
        throw new Error("no READY tunnel connection available");
      }
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, remaining);
        session.waiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
      if (session.revoked) {
        throw new Error("egress session not available");
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Connection handling
  // ---------------------------------------------------------------------------

  private onConnection(sock: tls.TLSSocket): void {
    this.sweepTombstones();
    if (this.preAuthConns >= this.maxPreAuthConnsGlobal) {
      this.log({ event: "egress.ingress.pre_auth_cap" });
      sock.destroy();
      return;
    }
    this.preAuthConns += 1;
    this.allConns.add(sock);
    sock.setKeepAlive(true, KEEPALIVE_MS);

    const conn: PooledConn = {
      sock,
      reader: new LineReader(),
      phase: "hello",
      onLine: null,
      ingressHandler: null,
    };
    let session: SessionState | null = null;
    let authed = false;

    const helloTimer = setTimeout(() => {
      if (!authed) {
        this.log({ event: "egress.ingress.hello_timeout" });
        sock.destroy();
      }
    }, this.helloTimeoutMs);

    const fail = (code: EgressHelloErrorCode): void => {
      clearTimeout(helloTimer);
      this.log({ event: "egress.ingress.hello_rejected", code });
      sock.end(`ERR ${code}\n`);
    };

    const onIngressData = (chunk: Buffer): void => {
      if (conn.phase === "stream") return; // raw pipe owned by the proxy
      const lines = conn.reader.push(chunk);
      if (lines === null) {
        sock.destroy();
        return;
      }
      for (const line of lines) {
        if (conn.phase === "hello") {
          const hello = parseEgressHello(line);
          if (hello === null) {
            fail("bad_hello");
            return;
          }
          const found = this.sessions.get(hello.sessionId);
          if (found === undefined) {
            // R3: the session entry is gone — either it never existed or it
            // was revoked (tombstone). Answer ERR revoked for a tombstoned
            // id so a revoked token is never accepted and the revocation
            // stays observable until the tombstone expires.
            if (this.revokedTombstones.has(hello.sessionId)) {
              fail("revoked");
            } else {
              fail("wrong_session");
            }
            return;
          }
          if (hello.exclaveId !== found.cfg.exclaveId) {
            fail("wrong_session");
            return;
          }
          if (!tokenOk(hello.token, found.cfg.token)) {
            fail("auth");
            return;
          }
          if (hello.grantExpiresAt !== found.cfg.grantExpiresAt) {
            // The presented grant does not match the registered one.
            fail("auth");
            return;
          }
          if (hello.grantExpiresAt <= Date.now()) {
            fail("grant_expired");
            return;
          }
          if (hello.hubBootId !== found.cfg.hubBootId) {
            fail("boot_id_mismatch");
            return;
          }
          if (found.revoked) {
            fail("revoked");
            return;
          }
          if (found.readyPool.length >= this.maxReadyPerSession) {
            fail("pool_full");
            return;
          }
          clearTimeout(helloTimer);
          authed = true;
          this.preAuthConns -= 1;
          session = found;
          conn.phase = "ready";
          sock.write("READY\n");
          found.readyPool.push(conn);
          this.notifyWaiters(found);
          this.log({
            event: "egress.conn.ready",
            sessionId: hello.sessionId,
            pool: found.readyPool.length,
          });
          continue;
        }
        // phase === "ready": route control lines to the OPEN negotiation.
        conn.onLine?.(line);
      }
    };
    conn.ingressHandler = onIngressData;
    sock.on("data", onIngressData);
    sock.on("end", () => {
      // With allowHalfOpen a peer FIN/RST surfaces as 'end', NOT 'close'
      // (the write side stays open until we close it). A control-phase
      // connection whose peer is gone is useless — destroy it so the close
      // handlers do the bookkeeping (pool removal, stale-OPEN detection,
      // pre-auth accounting). Active streams are left to the raw pipe,
      // which propagates the half-close itself.
      if (conn.phase !== "stream") sock.destroy();
    });
    sock.on("close", () => {
      clearTimeout(helloTimer);
      this.allConns.delete(sock);
      if (!authed) this.preAuthConns -= 1;
      if (session !== null) {
        this.removeFromPool(session, conn);
        session.activeStreams.delete(sock);
        this.notifyWaiters(session);
      }
    });
    sock.on("error", () => {});
  }

  private removeFromPool(session: SessionState, conn: PooledConn): void {
    const idx = session.readyPool.indexOf(conn);
    if (idx !== -1) session.readyPool.splice(idx, 1);
  }

  private notifyWaiters(session: SessionState): void {
    const waiters = session.waiters;
    session.waiters = [];
    for (const fn of waiters) fn();
  }

  private negotiateOpen(
    session: SessionState,
    conn: PooledConn,
    host: string,
    port: number,
    deadline: number,
  ): Promise<tls.TLSSocket> {
    return new Promise((resolve, reject) => {
      const { sock, reader } = conn;
      const remaining = Math.max(1, deadline - Date.now());
      let settled = false;
      const finish = (): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        conn.onLine = null;
      };
      const timer = setTimeout(() => {
        finish();
        sock.destroy();
        reject(new Error("OPEN negotiation timed out"));
      }, remaining);
      sock.once("close", () => {
        if (settled) return;
        finish();
        reject(new StaleConnError());
      });
      sock.once("end", () => {
        // Peer FIN/RST before OK — the READY socket went stale (NAT kill).
        if (settled) return;
        finish();
        reject(new StaleConnError());
      });
      sock.once("error", () => {
        if (settled) return;
        finish();
        reject(new StaleConnError());
      });
      conn.onLine = (line: string): void => {
        if (settled) return;
        if (line === "OK") {
          finish();
          if (session.activeStreams.size >= this.maxActiveStreamsPerSession) {
            sock.destroy();
            reject(new Error("active stream cap reached"));
            return;
          }
          conn.phase = "stream";
          // Hand the socket to the proxy's raw pipe: detach the control-plane
          // handler, push back any data-phase bytes that arrived with the OK
          // line, and pause until the proxy attaches its listeners.
          if (conn.ingressHandler !== null) {
            sock.removeListener("data", conn.ingressHandler);
            conn.ingressHandler = null;
          }
          session.activeStreams.add(sock);
          sock.pause();
          const rest = reader.pending;
          if (rest.length > 0) sock.unshift(rest);
          this.log({ event: "egress.stream.open", sessionId: session.cfg.sessionId, host, port });
          resolve(sock);
          return;
        }
        if (line.startsWith("ERR ")) {
          finish();
          const code = line.slice(4).trim();
          sock.destroy();
          reject(new Error(`exclave denied OPEN: ${code}`));
        }
      };
      sock.write(`OPEN ${JSON.stringify({ host, port })}\n`);
    });
  }
}
