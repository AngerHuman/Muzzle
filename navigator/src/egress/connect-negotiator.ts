/**
 * Connect negotiator: phase 2 of the navigator egress ingress (split out of
 * navigator/src/egress-ingress.ts, ticket fd6e5).
 *
 * openStream claims a parked READY socket from the session pool, sends
 * HTTP CONNECT <authority> over it and waits for the exclave's response.
 * A socket that dies before the response (stale NAT-killed READY) is retried
 * on the next READY connection up to MAX_STALE_RETRIES within the open
 * timeout. Resolves with the raw pipe socket (paused, head bytes pushed
 * back). Rejects with EgressOpenError (code + loopback HTTP status) on
 * policy, expiry, cap, timeout and abort failures.
 *
 * Session lookups and the READY pool itself are delegated to the
 * IngressSessionPool; the connection-book phase transitions to the canonical
 * IngressConnRegistry.
 */
import { randomUUID } from "node:crypto";
import http from "node:http";
import type tls from "node:tls";
import {
  EGRESS_HEADER_ERROR,
  EGRESS_OPEN_STATUS_NO_READY,
  EGRESS_OPEN_STATUS_TIMEOUT,
  EGRESS_READY_ERROR_STATUS,
  EgressOpenError,
  formatConnectAuthority,
} from "@muzzle/protocol/egress-policy";
import type { IngressConnRegistry } from "./conn-registry";
import type { IngressSessionPool, SessionState } from "./session-pool";

/** Max time to claim a READY connection and negotiate CONNECT. */
export const OPEN_TIMEOUT_MS = 10_000;
/** Max active (CONNECT-negotiated) streams per session. */
export const MAX_ACTIVE_STREAMS_PER_SESSION = 64;
/** Stale READY socket retries within one openStream claim. */
export const MAX_STALE_RETRIES = 2;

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

export interface ConnectNegotiatorOptions {
  /** Session pool: session lookups + the READY pool being claimed from. */
  pool: IngressSessionPool;
  /** Canonical connection-book registry (phase transitions). */
  registry: IngressConnRegistry<SessionState>;
  openTimeoutMs: number;
  maxActiveStreamsPerSession: number;
  /** Structured log sink; event names + ids only, never tokens. */
  log: (fields: Record<string, unknown>) => void;
}

export class ConnectNegotiator {
  private readonly pool: IngressSessionPool;
  private readonly registry: IngressConnRegistry<SessionState>;
  private readonly openTimeoutMs: number;
  private readonly maxActiveStreamsPerSession: number;
  private readonly log: (fields: Record<string, unknown>) => void;

  constructor(opts: ConnectNegotiatorOptions) {
    this.pool = opts.pool;
    this.registry = opts.registry;
    this.openTimeoutMs = opts.openTimeoutMs;
    this.maxActiveStreamsPerSession = opts.maxActiveStreamsPerSession;
    this.log = opts.log;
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
    const session = this.pool.getSession(sessionId);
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
      if (session.revoked || this.pool.getSession(sessionId) === undefined) {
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

  private negotiateConnect(
    session: SessionState,
    sock: tls.TLSSocket,
    host: string,
    port: number,
    deadline: number,
    signal?: AbortSignal,
  ): Promise<tls.TLSSocket> {
    return new Promise((resolve, reject) => {
      const book = this.registry.lookup(sock);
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
            expired || session.revoked || this.pool.getSession(session.cfg.sessionId) !== session;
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
          if (book !== undefined) this.registry.transition(book, "stream");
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
