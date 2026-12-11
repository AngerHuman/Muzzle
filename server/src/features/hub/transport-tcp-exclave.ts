import type { Database } from "bun:sqlite";
import { TLS_SIGALGS_WITH_MLDSA } from "@muzzle/protocol/x509";
import { type BunListener, createBunListener } from "@muzzle/tunnel/bun";
import { createHubServer, type HubServer } from "@muzzle/tunnel/hub";
import type { ServerConfig } from "../../core/config";
import type { Auth } from "../auth";
import type { ExclaveOpsHandler } from "./ports";
import { createHubPortsV2 } from "./ports-v2";
import type { Hub } from "./service";
import type { CloseReason } from "./types";

/**
 * Exclave transport (v2): a thin adapter over `@muzzle/tunnel`. The listener
 * is `createBunListener` (Bun.listen + mutual TLS), the protocol is
 * `createHubServer` (handshake, slot arbitration, op dispatch) and the
 * domain translation — fingerprint lookup, session rows, ops — lives in
 * `createHubPortsV2` (`./ports-v2`), which wraps the `Hub` domain object.
 *
 * What stays in this file are the responsibilities that predate the tunnel:
 *
 * - the pre-auth caps. `onAccept` runs on `open`, BEFORE the TLS handshake,
 *   so the caps also protect half-open handshakes (each of which already cost
 *   the server an ML-DSA signature flight, ~7-10 KB): a global open-socket
 *   cap, a per-IP cap, and the per-IP credential budget (`auth.rateLimit`).
 *   A refusal terminates the socket before any byte is parsed; the accepted
 *   socket's certificate is resolved (and its failures recorded) later, by
 *   the auth port's `resolvePeer`.
 * - the close-code table ({@link CLOSE_CODES}) and the write-accounting
 *   helper ({@link tryWrite}), kept for the tests that pin their behaviour.
 */

export const CLOSE_CODES: Record<CloseReason, { code: number; reason: string }> = {
  exclave_closed: { code: 1000, reason: "exclave_closed" },
  error: { code: 1011, reason: "session_failed" },
  heartbeat_timeout: { code: 4408, reason: "heartbeat_timeout" },
  revoked: { code: 4403, reason: "revoked" },
  // Reconcile-only reason: no socket is ever closed with it, but the record
  // must stay exhaustive over CloseReason.
  server_restart: { code: 1001, reason: "server_restart" },
  server_shutdown: { code: 1001, reason: "server_shutdown" },
  superseded: { code: 4410, reason: "superseded" },
};

/** The write side of a socket, so the accounting below is testable without a listener. */
export interface FrameSink {
  write(data: Buffer): number | boolean;
}

/**
 * Writes one frame and reports whether the WHOLE frame was accepted.
 *
 * Bun reports the number of bytes it took — a short count means the peer's window is
 * full, a negative count means the socket is gone — and it does not throw for either.
 */
export function tryWrite(socket: FrameSink, data: Buffer): boolean {
  try {
    const accepted = socket.write(data);
    if (typeof accepted === "number") return accepted === data.length;
    return accepted === true;
  } catch {
    return false;
  }
}

/** Protocol handshake deadline (hello → ready); the tunnel kernel's own default. */
const HANDSHAKE_TIMEOUT_MS = 10_000;
/** Kernel inbound-queue default (`tunnel.ts`); a frame-cap override must not shrink it. */
const DEFAULT_INBOUND_QUEUE_BYTES = 8 * 1024 * 1024;
/** Drain window offered to admitted tunnels on shutdown; the kernel's graceful-close timeout. */
const SHUTDOWN_DRAIN_DEADLINE_MS = 5_000;

export interface ExclaveTcpTransportDeps {
  auth: Auth;
  db: Database;
  /**
   * The hub domain object. `createHubPortsV2` wraps it — together with
   * `auth`, `db`, `config` and `ops` — into the tunnel's auth/ops/notify
   * ports. The v1 `ExclaveTransportEvents` surface is fully consumed by the
   * hub server now, so the adapter holds the domain object, not an events port.
   */
  hub: Hub;
  /** Server TLS certificate (PEM) and private key (PEM) for the listener. */
  serverCertPem: string;
  serverKeyPem: string;
  host: string;
  /** Port to bind; 0 = ephemeral (tests). */
  port: number;
  /** Raw inner frame cap; an oversized message answers `err: bad_request/too_large`. */
  maxOpFrameBytes: number;
  /**
   * The operator-tuned stale window, carried as the `retryAfterMs` of the 4409
   * session-conflict close so a rejected duplicate can pace its retry (the
   * v1 channel carried the same value in its bye reason).
   */
  sessionStaleMs: number;
  /** Global cap on open sockets (pre-auth DoS guard; ML-DSA server flight is ~7-10 KB). */
  maxConnections: number;
  /** Per-IP cap on open sockets; keep generous behind NAT. */
  maxPerIp: number;
  /** Server configuration: the heartbeat interval and the ports-v2 limits. */
  config: ServerConfig;
  /** The v1 op handler built in `app.ts`; ports-v2 reuses its `handle()` as-is. */
  ops: ExclaveOpsHandler;
}

export class ExclaveTcpTransport {
  /** Every socket past the pre-auth gate, admitted or not; `onClosed` releases it. */
  private openCount = 0;
  private readonly perIpCounts = new Map<string, number>();
  /** Cap rejections, monotonic and in-memory; read by tests via {@link capRefusals}. */
  private readonly refusedByCap = { maxConnections: 0, maxPerIp: 0 };
  /** Last warn timestamp per refusal class, for the 10 s throttle. */
  private readonly lastCapWarnAt = { maxConnections: 0, maxPerIp: 0 };
  private listener: BunListener | undefined;
  private hubServer: HubServer | undefined;

  constructor(private readonly deps: ExclaveTcpTransportDeps) {}

  /**
   * Builds the listener + the hub server (the ports from `createHubPortsV2`),
   * binds, and returns the bound port. One listener, one port: no feature
   * flag, no second transport.
   */
  async start(): Promise<number> {
    const ports = createHubPortsV2({
      auth: this.deps.auth,
      db: this.deps.db,
      hub: this.deps.hub,
      config: this.deps.config,
      ops: this.deps.ops,
    });

    const listener = createBunListener({
      hostname: this.deps.host,
      port: this.deps.port,
      tls: {
        cert: this.deps.serverCertPem,
        key: this.deps.serverKeyPem,
        requestCert: true,
        // Client certs are self-signed per exclave, so chain verification is
        // off; identity is enforced by the fingerprint lookup in the auth port.
        rejectUnauthorized: false,
        // Bun 1.4.5 omits ML-DSA from BoringSSL's verify list on every SSL_CTX,
        // so without this the CertificateRequest never advertises mldsa65 and
        // ML-DSA clients stay silent.
        sigalgs: TLS_SIGALGS_WITH_MLDSA,
      },
      // `onAccept` fires on `open`, before the TLS handshake: the caps below
      // also guard half-open handshakes. The certificate fingerprint is
      // resolved once the socket is published.
      onAccept: (peer) => this.onAccept(peer),
      onClosed: (peer) => this.onClosed(peer),
    });

    const hubServer = createHubServer({
      listener,
      auth: ports.authPort,
      ops: ports.opsPort,
      notify: ports.notifyPort,
      slotPolicy: ports.slotPolicy,
      handshakeTimeoutMs: HANDSHAKE_TIMEOUT_MS,
      heartbeatMs: this.deps.config.heartbeatIntervalMs,
      // A rejected duplicate retries after the operator-tuned stale window.
      rejectRetryAfterMs: this.deps.sessionStaleMs,
      // Mirror the kernel's queue formula (max(16, inflight * 4)) over the
      // configured inflight cap, so a slow port cannot grow the queue freely.
      maxQueuedOps: Math.max(16, this.deps.config.opsMaxConcurrent * 4),
      // The kernel's default inbound queue is 8 MiB; an operator-raised frame
      // cap must not overflow it before the ops handler can answer `too_large`.
      inboundQueueBytes: Math.max(DEFAULT_INBOUND_QUEUE_BYTES, this.deps.maxOpFrameBytes * 3),
    });

    this.listener = listener;
    this.hubServer = hubServer;
    try {
      await hubServer.listen();
    } catch (error) {
      this.listener = undefined;
      this.hubServer = undefined;
      throw error;
    }
    const bound = this.listener?.port;
    if (bound === undefined || bound === null) {
      throw new Error("exclave tcp listener resolved without a bound port");
    }
    return bound;
  }

  get port(): number | undefined {
    return this.listener?.port ?? undefined;
  }

  /** Snapshot of pre-auth cap rejections, by limit (`maxConnections` / `maxPerIp`). */
  get capRefusals(): { maxConnections: number; maxPerIp: number } {
    return { ...this.refusedByCap };
  }

  /**
   * Pre-auth gate, run on `open` before the TLS handshake — the same caps as
   * the v1 `onOpen`. Returning false terminates the socket without it ever
   * reaching the hub; unlike v1, the refused sockets never complete a
   * handshake, so the caps also stop a slowloris at the door.
   */
  private onAccept(peer: { remoteAddress: string }): boolean {
    const ip = peer.remoteAddress;

    if (this.openCount >= this.deps.maxConnections) {
      this.refuseByCap(
        "maxConnections",
        this.openCount,
        this.deps.maxConnections,
        "MUZZLE_EXCLAVE_MAX_CONNECTIONS",
      );
      return false;
    }
    const perIp = this.perIpCounts.get(ip) ?? 0;
    if (perIp >= this.deps.maxPerIp) {
      this.refuseByCap("maxPerIp", perIp, this.deps.maxPerIp, "MUZZLE_EXCLAVE_MAX_PER_IP");
      return false;
    }
    // Per-IP credential budget, same as the HTTP admin path: once an IP has
    // burned its failures, even a valid certificate is dropped at accept.
    if (this.deps.auth.rateLimit(ip) !== undefined) {
      return false;
    }

    this.openCount += 1;
    this.perIpCounts.set(ip, perIp + 1);
    return true;
  }

  /**
   * Releases the slot a passed `onAccept` took. The listener only reports
   * closes of sockets it counted, so a cap-rejected socket never reaches here.
   */
  private onClosed(peer: { remoteAddress: string }): void {
    this.openCount = Math.max(0, this.openCount - 1);
    const ip = peer.remoteAddress;
    const perIp = this.perIpCounts.get(ip) ?? 0;
    if (perIp <= 1) this.perIpCounts.delete(ip);
    else this.perIpCounts.set(ip, perIp - 1);
  }

  /**
   * Counts a cap refusal and logs it at most once per 10 s per class, so a
   * flooded log cannot mask anything else. The listener terminates the socket
   * when `onAccept` returns false (SO_LINGER=0: no bye, no lingering).
   */
  private refuseByCap(
    kind: "maxConnections" | "maxPerIp",
    current: number,
    limit: number,
    envName: string,
  ): void {
    this.refusedByCap[kind] += 1;
    const now = Date.now();
    if (now - this.lastCapWarnAt[kind] >= 10_000) {
      this.lastCapWarnAt[kind] = now;
      console.warn(
        `[muzzle-server] exclave tcp: connection refused, ${envName}=${limit} reached ` +
          `(${kind}: current=${current})`,
      );
    }
  }

  /**
   * Drains the admitted tunnels (best effort), closes the hub server — the
   * listener included — with `1001 server_shutdown`, and drops every counter.
   */
  async shutdown(): Promise<void> {
    const hubServer = this.hubServer;
    this.hubServer = undefined;
    this.listener = undefined;
    this.openCount = 0;
    this.perIpCounts.clear();
    if (hubServer === undefined) return;

    // Best effort: announce a DRAIN to every admitted tunnel so in-flight ops
    // can finish, then close. `hubServer.close` owns the listener shutdown
    // and waits for every tunnel to settle.
    for (const exclaveId of [...hubServer.tunnels.keys()]) {
      hubServer.drain(exclaveId, {
        deadlineMs: SHUTDOWN_DRAIN_DEADLINE_MS,
        reason: CLOSE_CODES.server_shutdown.reason,
      });
    }
    await hubServer.close(1001, CLOSE_CODES.server_shutdown.reason);
  }
}
