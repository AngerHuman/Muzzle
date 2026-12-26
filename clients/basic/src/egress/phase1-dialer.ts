/**
 * Phase-1 dialer for the exclave egress READY pool: the pinned-TLS ingress
 * dial (SPKI pin against the grant's accepted-pin list) and the phase-1
 * `POST /egress/ready` upgrade that parks a connection in the pool.
 *
 * This module lives INSIDE clients/basic/src/egress on purpose: the tree is
 * deployed self-contained (the browser-e2e image copies only this directory,
 * see e2e/browser/Dockerfile), so nothing here may import from outside it —
 * enforced by scripts/check-boundaries.test.ts ("egress tree is
 * self-contained").
 *
 * Pool-lifecycle decisions (ready/failure accounting, fatal stop, attaching
 * the phase-2 parser) are delegated to the owning EgressManager through
 * Phase1LifecycleHandlers, so this module stays a pure dial/phase-1 owner
 * while the manager keeps the lifecycle/timer ownership.
 */
import { randomUUID, X509Certificate } from "node:crypto";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import {
  EGRESS_HEADER_ERROR,
  EGRESS_HEADER_EXCLAVE_ID,
  EGRESS_HEADER_GRANT_EXPIRES_AT,
  EGRESS_HEADER_HUB_BOOT_ID,
  EGRESS_HEADER_SESSION_ID,
  EGRESS_READY_PATH,
  EGRESS_UPGRADE_TOKEN,
  type EgressGrant,
  formatConnectAuthority,
} from "@muzzle/protocol/egress-policy";
import { spkiPinOfCertificate } from "@muzzle/protocol/x509";
import type { EgressPoolEntry, EgressPoolRegistry } from "./pool-registry";
import { messageOf } from "./utils";

/** Target dial timeout (bounds a blackholed address; one shared deadline). */
export const DIAL_TIMEOUT_MS = 10_000;
/** TCP keepalive probe interval for pool connections. */
export const KEEPALIVE_MS = 30_000;
/** Phase-1 request deadline (headers + 101 response). */
export const PHASE1_REQUEST_TIMEOUT_MS = 10_000;

/** Fatal dial error: the ingress presented the wrong SPKI pin. */
export class PinMismatchError extends Error {
  constructor() {
    super("ingress SPKI pin mismatch");
    this.name = "PinMismatchError";
  }
}

/**
 * Default ingress dial: TLS with the grant's SPKI pin as the identity.
 * Exported for tests. `timeoutMs` bounds the whole connect + TLS handshake:
 * a blackholed ingress must not hang the pool's pending count forever.
 */
export async function defaultDialIngress(
  grant: EgressGrant,
  timeoutMs: number = DIAL_TIMEOUT_MS,
): Promise<tls.TLSSocket> {
  // net.connect first: allowHalfOpen is a net option, not part of
  // tls.ConnectionOptions — then wrap the raw socket in TLS.
  const rawSock = net.connect({
    host: grant.ingressHost,
    port: grant.ingressPort,
    allowHalfOpen: true,
  });
  const sock = tls.connect({
    socket: rawSock,
    // Chain/hostname validation is deliberately off: the SPKI pin checked
    // immediately below is the server identity (same pattern as the
    // muzzle-tcp-v2 dialer's pinning mode).
    rejectUnauthorized: false,
    ...(net.isIP(grant.ingressHost) === 0 ? { servername: grant.ingressHost } : {}),
  });
  sock.setKeepAlive(true, KEEPALIVE_MS);
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error(`ingress dial timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    sock.once("secureConnect", () => {
      clearTimeout(timer);
      resolve();
    });
    sock.once("error", (err) => {
      clearTimeout(timer);
      sock.destroy();
      reject(err);
    });
  });
  const detailed = sock.getPeerCertificate(true);
  const certRaw = detailed?.raw;
  let pinOk = false;
  if (certRaw !== undefined && certRaw !== null && certRaw.length > 0) {
    try {
      // The grant carries an accepted-pin LIST (current+next during
      // rotation); the handshake is accepted when the presented certificate's
      // pin is any entry. Chain validation stays off — the pin list IS the
      // server identity.
      pinOk = grant.ingressSpkiPins.includes(spkiPinOfCertificate(new X509Certificate(certRaw)));
    } catch {
      pinOk = false;
    }
  }
  if (!pinOk) {
    sock.destroy();
    throw new PinMismatchError();
  }
  return sock;
}

/**
 * Pool-lifecycle decisions the phase-1 dialer delegates to the owning
 * EgressManager (which keeps the lifecycle/timer ownership).
 */
export interface Phase1LifecycleHandlers {
  /** Whether the manager has stopped (a late dial/101 must not resurrect). */
  isStopped(): boolean;
  /** pending -> available accounting, waitReady waiters, ready log. */
  noteReady(entry: EgressPoolEntry): void;
  /** Backoff accounting + refill scheduling for a lost/failed connection. */
  noteFailure(): void;
  /** Fatal verdict: stop the whole pool (pin mismatch, auth/revoked/...). */
  stop(reason: string): void;
  /** Attach the phase-2 CONNECT parser to an upgraded (101) socket. */
  attachPhase2(sock: tls.TLSSocket): void;
}

/** Everything one phase-1 connection open needs, owned by the manager. */
export interface Phase1DialerOptions {
  grant: EgressGrant;
  registry: EgressPoolRegistry;
  dialIngress: (grant: EgressGrant) => Promise<tls.TLSSocket>;
  /** Structured log sink; event names + ids only, never tokens. */
  log: (fields: Record<string, unknown>) => void;
  handlers: Phase1LifecycleHandlers;
}

/**
 * Open one pool connection: dial the ingress, run the phase-1
 * `POST /egress/ready` upgrade and park the socket in the pool on 101.
 *
 * Behavior contract (preserved from the original EgressManager.openConnection):
 * - dial failure drops the pending entry and schedules a backoff refill;
 *   a PinMismatchError is FATAL (stop "pin_mismatch", never retry);
 * - a dial that resolves after stop() is destroyed, never resurrected;
 * - 101 parks the connection (noteReady) and attaches the phase-2 parser to
 *   the SAME TLSSocket, pushing coalesced head bytes back first;
 * - an error status with X-Muzzle-Error destroys the socket; 429/pool_full
 *   is NONfatal (the close handler drops the entry + backoff refill), any
 *   other code is FATAL (stop `ready_<code>`);
 * - allowHalfOpen: a peer FIN/RST surfaces as 'end', not 'close' — every
 *   loss path listens to both, and a loss of a pending/available entry
 *   schedules exactly one backoff refill.
 */
export async function openPhase1Connection(
  entry: EgressPoolEntry,
  opts: Phase1DialerOptions,
): Promise<void> {
  const { grant, registry, log, handlers } = opts;
  let sock: tls.TLSSocket;
  try {
    sock = await opts.dialIngress(grant);
  } catch (err) {
    if (entry.phase === "pending") {
      registry.remove(entry);
    }
    if (err instanceof PinMismatchError) {
      // Wrong server identity — fatal, never retry.
      log({
        event: "egress.manager.pin_mismatch",
        sessionId: grant.sessionId,
      });
      handlers.stop("pin_mismatch");
      return;
    }
    log({
      event: "egress.manager.dial_failed",
      sessionId: grant.sessionId,
      error: err instanceof Error ? err.message : String(err),
    });
    handlers.noteFailure();
    return;
  }
  // A dial that completes after stop() must not resurrect a connection.
  if (handlers.isStopped()) {
    sock.destroy();
    if (entry.phase === "pending") {
      registry.remove(entry);
    }
    return;
  }
  registry.attachSocket(entry, sock);

  let lost = false;
  const onLoss = (): void => {
    if (lost) return;
    lost = true;
    const phase = entry.phase;
    // remove() reports whether the entry was still tracked: an entry
    // already dropped (dial failure, stop() teardown, the openConnection
    // catch) must not schedule a second backoff refill.
    const tracked = registry.remove(entry);
    if (tracked && (phase === "pending" || phase === "available")) {
      handlers.noteFailure();
    }
    // "stream": the replacement was already dialed at CONNECT claim time.
  };
  // allowHalfOpen: a peer FIN/RST surfaces as 'end', not 'close'.
  sock.once("close", onLoss);
  sock.once("end", onLoss);
  sock.once("error", onLoss);

  // Phase 1: POST /egress/ready with Upgrade over the pinned TLS socket.
  // Bun note: createConnection is honored only with NO agent option; the
  // unique fake host keeps the global agent key unique and the real
  // ingress authority rides in the explicit Host header.
  const authority = formatConnectAuthority(grant.ingressHost, grant.ingressPort);
  const req = http.request({
    method: "POST",
    path: EGRESS_READY_PATH,
    host: `ready-${randomUUID()}`,
    port: 1,
    headers: {
      Host: authority,
      Connection: "Upgrade",
      Upgrade: EGRESS_UPGRADE_TOKEN,
      Authorization: `Bearer ${grant.token}`,
      [EGRESS_HEADER_SESSION_ID]: grant.sessionId,
      [EGRESS_HEADER_EXCLAVE_ID]: grant.exclaveId,
      [EGRESS_HEADER_HUB_BOOT_ID]: grant.hubBootId,
      [EGRESS_HEADER_GRANT_EXPIRES_AT]: String(grant.grantExpiresAt),
    },
    createConnection: () => sock,
  });
  const phase1Timer = setTimeout(() => {
    req.destroy(new Error("phase-1 request timed out"));
  }, PHASE1_REQUEST_TIMEOUT_MS);
  phase1Timer.unref?.();

  req.on("upgrade", (_res, _socket, head) => {
    clearTimeout(phase1Timer);
    if (handlers.isStopped()) {
      sock.destroy();
      return;
    }
    // 101 Switching Protocols: park in the pool and attach the phase-2
    // CONNECT parser to the SAME TLSSocket. Coalesced bytes after the 101
    // headers (head) are pushed back before the parser attaches.
    if (head.length > 0) sock.unshift(head);
    handlers.noteReady(entry);
    // A listener that throws inside emit() would propagate out of this
    // event handler as an uncaught exception — guard it.
    try {
      handlers.attachPhase2(sock);
    } catch (error) {
      log({
        event: "egress.manager.phase2_emit_error",
        sessionId: grant.sessionId,
        error: messageOf(error),
      });
      sock.destroy();
      return;
    }
    log({
      event: "egress.conn.ready",
      sessionId: grant.sessionId,
      pool: registry.availableCount,
    });
  });
  req.on("response", (res) => {
    clearTimeout(phase1Timer);
    const status = res.statusCode ?? 0;
    const codeHeader = res.headers[EGRESS_HEADER_ERROR];
    const code = typeof codeHeader === "string" ? codeHeader : `http_${status}`;
    log({
      event: "egress.manager.ready_rejected",
      sessionId: grant.sessionId,
      code,
      status,
    });
    res.resume();
    sock.destroy();
    if (status === 429 || code === "pool_full") {
      // NONFATAL: the navigator's READY pool is full (cap mismatch or
      // stale navigator-side connections). The close handler (onLoss)
      // drops the registry entry and schedules a backoff refill.
      return;
    }
    // Auth/session/revoke/boot-id/grant errors are fatal: stop the pool
    // without infinite retries. The Hub mints a fresh grant on the next
    // browser.open.
    handlers.stop(`ready_${code}`);
  });
  req.on("error", (err) => {
    clearTimeout(phase1Timer);
    if (handlers.isStopped()) return;
    log({
      event: "egress.manager.phase1_failed",
      sessionId: grant.sessionId,
      error: err instanceof Error ? err.message : String(err),
    });
    sock.destroy();
    // onLoss (close) drops the registry entry + schedules the backoff refill.
  });
  req.end();
}
