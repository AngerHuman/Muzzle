/**
 * Phase-2 CONNECT serving for the exclave egress pool: the node:http server
 * attached to each upgraded (101) TLSSocket that parses the navigator's
 * CONNECT <authority>, re-checks the port, resolves ALL A/AAAA answers,
 * denies any non-public answer, dials only the validated IPs under ONE
 * shared deadline, answers 200 Connection Established (or an error status
 * with X-Muzzle-Error) and pipes raw bytes with native TCP backpressure
 * and half-close.
 *
 * This module lives INSIDE clients/basic/src/egress on purpose: the tree is
 * deployed self-contained (the browser-e2e image copies only this directory,
 * see e2e/browser/Dockerfile), so nothing here may import from outside it —
 * enforced by scripts/check-boundaries.test.ts ("egress tree is
 * self-contained").
 *
 * Lifecycle decisions (stopped/grant-expired gates, the debounced refill
 * after a CONNECT claim) are delegated to the owning EgressManager through
 * Phase2LifecycleHandlers; this module owns the parser, the target-socket
 * set and the connect/reject/serve mechanics.
 */
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import {
  EGRESS_CONNECT_ERROR_STATUS,
  EGRESS_HEADER_ERROR,
  type EgressGrant,
  parseConnectAuthority,
} from "@muzzle/protocol/egress-policy";
import { checkHostPort, dialTarget, type PolicyDialerOptions, PolicyError } from "./policy-dialer";
import type { EgressPoolRegistry } from "./pool-registry";
import { messageOf } from "./utils";

/** Phase-2 request-head cap: a CONNECT line + Host header are tiny. */
export const PHASE2_MAX_HEADER_SIZE = 8192;

/** Standard reason phrase for a status code (http.STATUS_CODES). */
export function reasonPhrase(status: number): string {
  return http.STATUS_CODES[status] ?? "Unknown Status";
}

/**
 * Lifecycle decisions the phase-2 server delegates to the owning
 * EgressManager (which keeps the lifecycle/timer ownership).
 */
export interface Phase2LifecycleHandlers {
  /** Whether the manager has stopped. */
  isStopped(): boolean;
  /** Local fail-closed gate: no new streams at/after the grant expiry. */
  grantExpired(): boolean;
  /** Schedule a pool refill (the CONNECT claim uses the debounce delay). */
  scheduleRefill(delayMs?: number): void;
}

/** Everything the phase-2 CONNECT server needs, owned by the manager. */
export interface Phase2ConnectOptions {
  grant: EgressGrant;
  registry: EgressPoolRegistry;
  dialerOpts: PolicyDialerOptions;
  /** Structured log sink; event names + ids only, never tokens. */
  log: (fields: Record<string, unknown>) => void;
  /** Debounce before refilling a connection claimed by a CONNECT. */
  refillDebounceMs: number;
  handlers: Phase2LifecycleHandlers;
}

/**
 * The phase-2 CONNECT parser shared by every pooled connection, plus the
 * set of dialed target sockets (destroyed on stop()).
 */
export class Phase2ConnectServer {
  private readonly opts: Phase2ConnectOptions;
  /** Phase-2 CONNECT parser, shared by every pooled connection. */
  private readonly server: http.Server;
  private readonly targets = new Set<net.Socket>();

  constructor(opts: Phase2ConnectOptions) {
    this.opts = opts;
    // Phase-2 parser: attached to each upgraded TLSSocket via
    // emit('connection'). No header/request timeouts — a parked connection
    // waits indefinitely for the navigator's CONNECT (TCP keepalive handles
    // dead peers); the navigator bounds its own claim wait. The request head
    // is capped at 8 KiB (a CONNECT line + Host header are a few hundred
    // bytes at most) so an oversized head is rejected instead of parsed.
    this.server = http.createServer({ maxHeaderSize: PHASE2_MAX_HEADER_SIZE });
    this.server.headersTimeout = 0;
    this.server.requestTimeout = 0;
    this.server.on("connect", (req, socket, head) => {
      this.onConnect(req, socket as tls.TLSSocket, head);
    });
    // Phase 2 speaks CONNECT only: any other HTTP request on an upgraded
    // socket is refused with 405 + Connection: close and the socket is then
    // destroyed — it must neither hang nor be served as a tunnel.
    this.server.on("request", (req, res) => {
      this.opts.log({
        event: "egress.manager.phase2_non_connect",
        sessionId: this.opts.grant.sessionId,
        method: req.method ?? "?",
      });
      res.writeHead(405, {
        Allow: "CONNECT",
        "Content-Length": "0",
        Connection: "close",
      });
      res.end(() => {
        res.socket?.destroy();
      });
    });
    this.server.on("clientError", (err, socket) => {
      this.opts.log({
        event: "egress.manager.client_error",
        sessionId: this.opts.grant.sessionId,
        error: err.message,
      });
      // Malformed or oversized (over maxHeaderSize) phase-2 heads get a
      // proper status before the socket is destroyed: 431 for a header
      // overflow, 400 for any other parse error. A socket that is no longer
      // writable cannot be answered — just destroy it.
      if (!socket.writable) {
        socket.destroy();
        return;
      }
      const status = (err as NodeJS.ErrnoException).code === "HPE_HEADER_OVERFLOW" ? 431 : 400;
      socket.end(
        `HTTP/1.1 ${status} ${reasonPhrase(status)}\r\n` +
          "Connection: close\r\nContent-Length: 0\r\n\r\n",
        () => socket.destroy(),
      );
      const fallback = setTimeout(() => socket.destroy(), 500);
      fallback.unref?.();
    });
  }

  /** Attach the CONNECT parser to one upgraded (101) phase-1 socket. */
  attachSocket(sock: tls.TLSSocket): void {
    this.server.emit("connection", sock);
  }

  /**
   * stop() teardown: destroy every target socket and close the parser.
   * Each step is guarded — stop() runs from timer and event callbacks, and
   * a throwing destroy/close must not escape into those contexts as an
   * uncaught exception that kills the stdio process.
   */
  close(): void {
    for (const target of [...this.targets]) {
      try {
        target.destroy();
      } catch (error) {
        this.opts.log({
          event: "egress.manager.stop_socket_error",
          sessionId: this.opts.grant.sessionId,
          error: messageOf(error),
        });
      }
    }
    this.targets.clear();
    try {
      this.server.close();
    } catch (error) {
      this.opts.log({
        event: "egress.manager.stop_server_error",
        sessionId: this.opts.grant.sessionId,
        error: messageOf(error),
      });
    }
  }

  private onConnect(req: http.IncomingMessage, sock: tls.TLSSocket, head: Buffer): void {
    const { grant, registry, log, handlers } = this.opts;
    const entry = registry.findBySocket(sock);
    if (entry === undefined || handlers.isStopped()) {
      sock.destroy();
      return;
    }
    if (handlers.grantExpired()) {
      // Fail closed locally: no new streams at/after the grant expiry, even
      // in the window before the expiry timer's stop() lands. The wire code
      // stays policy_denied — the grant (the policy) no longer authorizes
      // new streams.
      log({
        event: "egress.manager.connect_expired",
        sessionId: grant.sessionId,
      });
      this.rejectConnect(sock, "policy_denied");
      return;
    }
    // Pause immediately: no byte may flow to the target before the policy
    // dial completes; head (coalesced after the CONNECT headers) is flushed
    // exactly once the pipe is attached.
    sock.pause();
    const parsed = parseConnectAuthority(req.url ?? "");
    if (parsed === null) {
      log({
        event: "egress.manager.bad_authority",
        sessionId: grant.sessionId,
      });
      this.rejectConnect(sock, "bad_authority");
      return;
    }
    // This connection is no longer available for the pool; refill now
    // (debounced), not when the stream ends. claimForStream is a no-op
    // unless the entry is currently available.
    registry.claimForStream(entry);
    handlers.scheduleRefill(this.opts.refillDebounceMs);
    // Fire-and-forget WITH a caught rejection — a throw past the first
    // await must not become an unhandled rejection that kills the stdio
    // process.
    void this.serveConnect(sock, head, parsed.host, parsed.port).catch((error) => {
      log({
        event: "egress.manager.serve_connect_error",
        sessionId: grant.sessionId,
        error: messageOf(error),
      });
      try {
        sock.destroy();
      } catch {
        // Best-effort: the socket is already broken.
      }
    });
  }

  /** Write a standard error status with X-Muzzle-Error, then end+destroy. */
  private rejectConnect(
    sock: tls.TLSSocket,
    code: "bad_authority" | "policy_denied" | "dial_failed",
  ): void {
    const status = EGRESS_CONNECT_ERROR_STATUS[code];
    sock.end(
      `HTTP/1.1 ${status} ${reasonPhrase(status)}\r\n` +
        `${EGRESS_HEADER_ERROR}: ${code}\r\n` +
        "Connection: close\r\nContent-Length: 0\r\n\r\n",
      () => sock.destroy(),
    );
    const fallback = setTimeout(() => sock.destroy(), 500);
    fallback.unref?.();
  }

  /** Serve one CONNECT: policy dial, 200/error status, then raw pipe. */
  private async serveConnect(
    sock: tls.TLSSocket,
    head: Buffer,
    host: string,
    port: number,
  ): Promise<void> {
    const { grant, dialerOpts, log, handlers } = this.opts;
    let target: net.Socket;
    try {
      // Check-only gate first so a denied port never reaches DNS.
      checkHostPort(dialerOpts, port);
      target = await dialTarget(dialerOpts, host, port);
    } catch (err) {
      const policyCode = err instanceof PolicyError ? err.code : "dial_failed";
      log({
        event: "egress.manager.connect_denied",
        sessionId: grant.sessionId,
        host,
        port,
        code: policyCode,
      });
      const wireCode =
        err instanceof PolicyError && (policyCode === "bad_port" || policyCode === "dns_denied")
          ? "policy_denied"
          : "dial_failed";
      this.rejectConnect(sock, wireCode);
      return;
    }
    this.targets.add(target);
    target.once("close", () => this.targets.delete(target));
    // A dial that completes after stop(), after the grant expiry, or after
    // the navigator closed the tunnel socket during a slow dial must not
    // leak the target socket.
    if (handlers.isStopped() || handlers.grantExpired() || sock.destroyed) {
      target.destroy();
      sock.destroy();
      return;
    }
    log({
      event: "egress.manager.connect",
      sessionId: grant.sessionId,
      host,
      port,
      remote: `${target.remoteAddress ?? "?"}:${target.remotePort ?? "?"}`,
    });
    sock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    // Coalesced bytes that arrived with the CONNECT headers go to the
    // target exactly once, before the pipe attaches.
    if (head.length > 0) target.write(head);

    // Raw pipe with explicit half-close propagation and backpressure.
    sock.on("data", (c: Buffer) => {
      if (!target.write(c)) sock.pause();
    });
    target.on("drain", () => sock.resume());
    target.on("data", (c: Buffer) => {
      if (!sock.write(c)) target.pause();
    });
    sock.on("drain", () => target.resume());
    sock.on("end", () => target.end());
    target.on("end", () => sock.end());
    sock.on("close", () => target.destroy());
    target.on("close", () => sock.destroy());
    sock.on("error", () => target.destroy());
    target.on("error", () => sock.destroy());
    sock.resume();
    target.resume();
  }
}
