/**
 * Ingress acceptor: owns the raw TCP listener and the phase-1 HTTP server of
 * the navigator egress ingress (split out of navigator/src/egress-ingress.ts,
 * ticket fd6e5).
 *
 * Responsibilities:
 * - onRawConnection: the global pre-TLS cap, the TLS handshake deadline, the
 *   TLS server wrap and the pre-auth cap + phase-1 header deadline. All
 *   socket/book tracking is delegated to the canonical IngressConnRegistry
 *   (navigator/src/egress/conn-registry.ts) — the derived preTlsCount /
 *   preAuthCount come from its iterable book set, no manual counters.
 * - onPhase1Upgrade: the header-only POST /egress/ready upgrade request —
 *   framing rejection, grant-header parsing and authentication (delegated to
 *   IngressSessionPool), the READY pool cap, the 101 answer and the parked
 *   socket's idle timer / close bookkeeping.
 * - terminalReject: the single terminal-reject path (standard error status +
 *   X-Muzzle-Error + Connection: close, then end+destroy exactly once),
 *   shared with the media handler.
 * - start/close: the exact listener bind and stop() teardown behavior.
 *
 * Local invariants (fail-closed, unchanged): pre-TLS and pre-auth connections
 * are capped globally with handshake/header deadlines; phase 1 is header-only
 * (body framing rejected).
 */
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import {
  EGRESS_HEADER_ERROR,
  EGRESS_READY_ERROR_STATUS,
  EGRESS_READY_PATH,
  EGRESS_UPGRADE_TOKEN,
  type EgressReadyErrorCode,
  MEDIA_ARTIFACTS_PATH_PREFIX,
  MEDIA_ERROR_STATUS,
  type MediaErrorCode,
} from "@muzzle/protocol/egress-policy";
import type { IngressConnRegistry } from "./conn-registry";
import {
  type ConnBook,
  type IngressSessionPool,
  type PooledConn,
  parseReadyHeaders,
  type RejectCode,
  type SessionState,
} from "./session-pool";

/** Max time a raw pre-TLS connection has to complete the TLS handshake. */
export const TLS_HANDSHAKE_TIMEOUT_MS = 5_000;
/** Max time a post-handshake pre-auth connection has to send phase-1 headers. */
export const PHASE1_HEADERS_TIMEOUT_MS = 5_000;
/** Max phase-1 HTTP header bytes (node:http maxHeaderSize). */
export const PHASE1_MAX_HEADER_BYTES = 8192;
/** Max raw connections worldwide still pre-TLS-handshake. */
export const MAX_PRE_TLS_CONNS_GLOBAL = 64;
/** Max connections worldwide post-handshake but pre-phase-1-auth. */
export const MAX_PRE_AUTH_CONNS_GLOBAL = 64;
/** TCP keepalive probe interval for ingress sockets (idle streams survive). */
export const KEEPALIVE_MS = 30_000;
/** Parked READY sockets idle beyond this are destroyed (exclave refills). */
export const READY_IDLE_MS = 10 * 60_000;
/** Destroy fallback after a terminal reject's end() (allowHalfOpen safety). */
const TERMINAL_DESTROY_FALLBACK_MS = 500;

/** Standard reason phrase for a status code (http.STATUS_CODES). */
export function reasonPhrase(status: number): string {
  return http.STATUS_CODES[status] ?? "Unknown Status";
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
export function hasRequestBody(headers: http.IncomingHttpHeaders): boolean {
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

function rejectStatus(code: RejectCode): number {
  if (code in EGRESS_READY_ERROR_STATUS) {
    return EGRESS_READY_ERROR_STATUS[code as EgressReadyErrorCode];
  }
  return MEDIA_ERROR_STATUS[code as MediaErrorCode];
}

/** The shared dependencies of the terminal-reject path (acceptor + media handler). */
export interface TerminalRejectContext {
  registry: IngressConnRegistry<SessionState>;
  log: (fields: Record<string, unknown>) => void;
}

/**
 * Single terminal reject: answer the standard error status with
 * X-Muzzle-Error + Connection: close, then end+destroy exactly once
 * (end callback destroy plus a bounded fallback — never a bare end with
 * allowHalfOpen, which would leave the write side open forever).
 */
export function terminalReject(
  ctx: TerminalRejectContext,
  sock: tls.TLSSocket,
  book: ConnBook,
  code: RejectCode,
  extraHeaders?: Record<string, string>,
): void {
  const status = rejectStatus(code);
  ctx.log({ event: "egress.ingress.rejected", code, status });
  if (book.phase1Timer !== null) {
    clearTimeout(book.phase1Timer);
    book.phase1Timer = null;
  }
  // Stays pre-auth until close: the derived preAuthCount keeps counting
  // this book until the socket close releases it (exactly once).
  ctx.registry.transition(book, "pre-auth");
  const extra = Object.entries(extraHeaders ?? {})
    .map(([name, value]) => `${name}: ${value}\r\n`)
    .join("");
  const body =
    `HTTP/1.1 ${status} ${reasonPhrase(status)}\r\n` +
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

export interface IngressAcceptorOptions {
  /** Bind address (0.0.0.0 in compose: the exclave reaches it L4-direct). */
  host: string;
  port: number;
  tlsKeyPath: string;
  tlsCertPath: string;
  tlsHandshakeTimeoutMs: number;
  phase1HeadersTimeoutMs: number;
  maxPreTlsConnsGlobal: number;
  maxPreAuthConnsGlobal: number;
  maxReadyPerSession: number;
  readyIdleMs: number;
  /** Canonical connection-book registry (socket tracking is delegated to it). */
  registry: IngressConnRegistry<SessionState>;
  /** Session auth + READY pooling (delegated to it). */
  pool: IngressSessionPool;
  /** Media route callback for GET /media/artifacts/:id (wired by the facade). */
  onMediaRequest: (req: http.IncomingMessage, res: http.ServerResponse) => Promise<void>;
  /** Structured log sink; event names + ids only, never tokens. */
  log: (fields: Record<string, unknown>) => void;
}

/**
 * The ingress acceptor: the raw TCP listener + the phase-1 HTTP server.
 * Socket tracking is delegated to the IngressConnRegistry, session
 * auth/pooling to the IngressSessionPool.
 */
export class IngressAcceptor {
  private rawServer: net.Server | null = null;
  private readonly phase1Server: http.Server;
  private readonly secureContext: tls.SecureContext;
  private boundPort = 0;
  private readonly registry: IngressConnRegistry<SessionState>;
  private readonly pool: IngressSessionPool;
  private readonly rejectCtx: TerminalRejectContext;
  private readonly tlsHandshakeTimeoutMs: number;
  private readonly phase1HeadersTimeoutMs: number;
  private readonly maxPreTlsConnsGlobal: number;
  private readonly maxPreAuthConnsGlobal: number;
  private readonly maxReadyPerSession: number;
  private readonly readyIdleMs: number;
  private readonly log: (fields: Record<string, unknown>) => void;

  constructor(private readonly opts: IngressAcceptorOptions) {
    this.registry = opts.registry;
    this.pool = opts.pool;
    this.rejectCtx = { registry: opts.registry, log: opts.log };
    this.tlsHandshakeTimeoutMs = opts.tlsHandshakeTimeoutMs;
    this.phase1HeadersTimeoutMs = opts.phase1HeadersTimeoutMs;
    this.maxPreTlsConnsGlobal = opts.maxPreTlsConnsGlobal;
    this.maxPreAuthConnsGlobal = opts.maxPreAuthConnsGlobal;
    this.maxReadyPerSession = opts.maxReadyPerSession;
    this.readyIdleMs = opts.readyIdleMs;
    this.log = opts.log;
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
        void this.opts.onMediaRequest(req, res).catch(() => {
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

  /**
   * The listener teardown of stop(): destroy every live socket first (the
   * facade does that via the registry), then close the raw server (awaited)
   * and the phase-1 server — exactly the monolith's close behavior.
   */
  async close(): Promise<void> {
    const server = this.rawServer;
    this.rawServer = null;
    if (server !== null) {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    }
    this.phase1Server.close();
  }

  // ---------------------------------------------------------------------------
  // Raw connection handling (pre-TLS cap + handshake timeout + TLS wrap)
  // ---------------------------------------------------------------------------

  private onRawConnection(rawSock: net.Socket): void {
    this.pool.sweepTombstones();
    if (this.registry.preTlsCount >= this.maxPreTlsConnsGlobal) {
      this.log({ event: "egress.ingress.pre_tls_cap" });
      rawSock.destroy();
      return;
    }
    const book = this.registry.trackRaw(rawSock);
    rawSock.setKeepAlive(true, KEEPALIVE_MS);

    let tlsSock: tls.TLSSocket | null = null;
    const handshakeTimer = setTimeout(() => {
      if (book.phase === "pre-tls") {
        this.log({ event: "egress.ingress.handshake_timeout" });
        rawSock.destroy();
      }
    }, this.tlsHandshakeTimeoutMs);

    const onRawClose = (): void => {
      clearTimeout(handshakeTimer);
      // The raw close ends the connection's counting life: release both
      // sockets (the wrapped TLS socket dies with its raw socket), which
      // finishes the book and drops the derived counts exactly once.
      this.registry.releaseSocket(rawSock);
      if (tlsSock !== null) this.registry.releaseSocket(tlsSock);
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
    this.registry.attachTls(book, tlsSock);
    tlsSock.on("secure", () => {
      clearTimeout(handshakeTimer);
      if (book.phase !== "pre-tls") return; // destroyed while handshaking
      if (this.registry.preAuthCount >= this.maxPreAuthConnsGlobal) {
        this.log({ event: "egress.ingress.pre_auth_cap" });
        // Over the cap: leave the pre-TLS count WITHOUT entering pre-auth.
        // Finish the book now (not at close) so the derived counts move
        // synchronously, exactly like the old manual decrement did.
        this.registry.finishBook(book);
        tlsSock.destroy();
        return;
      }
      this.registry.transition(book, "pre-auth");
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
      this.registry.releaseSocket(tlsSock as tls.TLSSocket);
    });
  }

  // ---------------------------------------------------------------------------
  // Phase 1: HTTP POST /egress/ready with Upgrade
  // ---------------------------------------------------------------------------

  private onPhase1Upgrade(req: http.IncomingMessage, sock: tls.TLSSocket, head: Buffer): void {
    // Bun 1.5.0 note: for an upgrade request that carries body framing
    // (Content-Length/Transfer-Encoding), the upgrade event's `socket` is an
    // UpgradeStream wrapper while `req.socket` remains the wrapped TLSSocket
    // that was registered in the registry. Look up by req.socket first, then
    // the event socket, so bad body-framed requests are rejected explicitly
    // instead of being destroyed without a response.
    const book = this.registry.lookup(req.socket as tls.TLSSocket) ?? this.registry.lookup(sock);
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
      terminalReject(this.rejectCtx, sock, book, "bad_request");
      return;
    }
    const headers = parseReadyHeaders(req.headers);
    if (headers === null) {
      terminalReject(this.rejectCtx, sock, book, "bad_request");
      return;
    }
    const authed = this.pool.authenticateGrant(headers);
    if (!authed.ok) {
      terminalReject(this.rejectCtx, sock, book, authed.code);
      return;
    }
    const found = authed.session;
    // A media-retention (closed recording) session authorizes artifact
    // downloads only — its READY pool is dead, so phase 1 answers 410.
    if (found.mediaOnly) {
      terminalReject(this.rejectCtx, sock, book, "revoked");
      return;
    }
    if (found.readyPool.length >= this.maxReadyPerSession) {
      terminalReject(this.rejectCtx, sock, book, "pool_full");
      return;
    }
    // Authenticated: answer 101 and park the socket in the READY pool.
    // The phase transition itself releases the pre-auth slot: the derived
    // preAuthCount no longer includes this book once it is "ready".
    this.registry.transition(book, "ready");
    book.authed = true;
    book.session = found;
    if (book.phase1Timer !== null) {
      clearTimeout(book.phase1Timer);
      book.phase1Timer = null;
    }
    sock.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
        `Connection: Upgrade\r\nUpgrade: ${EGRESS_UPGRADE_TOKEN}\r\n\r\n`,
    );
    const conn: PooledConn = {
      sock,
      idleTimer: setTimeout(() => {
        this.log({ event: "egress.conn.idle_expired", sessionId: headers.sessionId });
        this.pool.removeFromPool(found, conn);
        sock.destroy();
        this.pool.notifyWaiters(found);
      }, this.readyIdleMs),
    };
    conn.idleTimer.unref?.();
    found.readyPool.push(conn);
    this.pool.notifyWaiters(found);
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
        if (book.phase !== "stream") this.pool.removeFromPool(book.session, conn);
        book.session.activeStreams.delete(sock);
        this.pool.notifyWaiters(book.session);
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
}
