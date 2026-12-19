import type { Database } from "bun:sqlite";
import { TLS_SIGALGS_WITH_MLDSA } from "@muzzle/protocol/x509";
import { DEFAULT_INBOUND_QUEUE_BYTES } from "@muzzle/tunnel";
import { type BunListener, createBunListener } from "@muzzle/tunnel/bun";
import { createHubServer, DEFAULT_HANDSHAKE_TIMEOUT_MS, type HubServer } from "@muzzle/tunnel/hub";
import type { ServerConfig } from "../../core/config";
import type { ExclaveEventPort } from "../../core/ops";
import type { Auth } from "../auth";
import { CLOSE_CODES } from "./close";
import type { ExclaveOpsHandler } from "./ports";
import { createHubPortsV2 } from "./ports-v2";
import type { Hub } from "./service";

/**
 * Exclave transport (v2): a thin adapter over `@muzzle/tunnel`. The listener
 * is `createBunListener` (Bun.listen + mutual TLS), the protocol is
 * `createHubServer` (handshake, slot arbitration, op dispatch) and the
 * domain translation — fingerprint lookup, session rows, ops — lives in
 * `createHubPortsV2` (`./ports-v2`), which wraps the `Hub` domain object.
 *
 * What stays in this file are the responsibilities that predate the tunnel:
 * the pre-auth caps. `onAccept` runs on `open`, BEFORE the TLS handshake,
 * so the caps also protect half-open handshakes (each of which already cost
 * the server an ML-DSA signature flight, ~7-10 KB): a global open-socket
 * cap, a per-IP cap, and the per-IP credential budget (`auth.rateLimit`).
 * A refusal terminates the socket before any byte is parsed; the accepted
 * socket's certificate is resolved (and its failures recorded) later, by
 * the auth port's `resolvePeer`. The close-code table lives in `./close`.
 */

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
  /**
   * Op methods allowed as the first frame of a connection, before any HELLO
   * (the installer's one-shot token mint). Dispatched through the ops port's
   * `onEphemeralOp` without a session slot; absent means every pre-HELLO op
   * is a phase violation, exactly as before.
   */
  ephemeralOps?: readonly string[];
  /**
   * Computes `Ready.sudoEnabled` from persisted state + the attested posture
   * (Step 0.3 wiring). Absent in Phase 0: every exclave answers `false`.
   */
  resolveSudoEnabled?: (exclaveId: string, posture: Record<string, unknown>) => boolean;
  /** Notified inline when an exclave acknowledges a hub `Event` (Step 0.3 wiring). */
  onEventAck?: (exclaveId: string, eventId: number) => void;
}

export class ExclaveTcpTransport implements ExclaveEventPort {
  /** Every socket past the pre-auth gate, admitted or not; `onClosed` releases it. */
  private openCount = 0;
  private readonly perIpCounts = new Map<string, number>();
  /** Cap rejections, monotonic and in-memory; read by tests via {@link capRefusals}. */
  private readonly refusedByCap = { maxConnections: 0, maxPerIp: 0 };
  /** Last warn timestamp per refusal class, for the 10 s throttle. */
  private readonly lastCapWarnAt = { maxConnections: 0, maxPerIp: 0 };
  private listener: BunListener | undefined;
  private hubServer: HubServer | undefined;
  /** Set by `shutdown()` before the counters drop: the drain window refuses new sockets. */
  private shuttingDown = false;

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
      // Step 0.3 wiring: both hooks are optional; absent ones keep the
      // Phase-0 defaults (`sudoEnabled: false`, no ack subscriber).
      resolveSudoEnabled: this.deps.resolveSudoEnabled,
      onEventAck: this.deps.onEventAck,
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
      // Both limits come from the kernel as single sources: the handshake
      // deadline is the kernel's own default, and no `maxQueuedOps` is
      // passed — its default formula `max(16, inflight * 4)` over the
      // welcome `maxInflight` is exactly what the adapter used to restate.
      handshakeTimeoutMs: DEFAULT_HANDSHAKE_TIMEOUT_MS,
      heartbeatMs: this.deps.config.heartbeatIntervalMs,
      // The operator-tuned silence window is also the kernel's dead window:
      // a tunnel that stops answering pings is reaped on
      // MUZZLE_SESSION_TIMEOUT_MS, not on the kernel's 45 s default.
      deadWindowMs: this.deps.config.sessionTimeoutMs,
      // A rejected duplicate retries after the operator-tuned stale window.
      rejectRetryAfterMs: this.deps.sessionStaleMs,
      // The installer's one-shot ops ride the pre-HELLO ephemeral path.
      ephemeralOps: this.deps.ephemeralOps,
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
   * `ExclaveEventPort`: pushes an `Event` on the admitted tunnel (the kernel
   * allows it in `ready` and `draining`, allocates the per-tunnel `eventId`).
   * `null` when the exclave has no admitted tunnel in an eligible phase or the
   * write failed — callers treat it as "the peer could not be nudged".
   */
  sendEvent(exclaveId: string, kind: string, payload: unknown): number | null {
    return this.hubServer?.sendEvent(exclaveId, { kind, payload }) ?? null;
  }

  /**
   * Pre-auth gate, run on `open` before the TLS handshake — the same caps as
   * the v1 `onOpen`. Returning false terminates the socket without it ever
   * reaching the hub; unlike v1, the refused sockets never complete a
   * handshake, so the caps also stop a slowloris at the door.
   */
  private onAccept(peer: { remoteAddress: string }): boolean {
    // The drain window keeps the listener up; a socket accepted in between
    // would ride the zeroed counters, so the door is already closed.
    if (this.shuttingDown) return false;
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
   * Drains the admitted tunnels (best effort), waits for the drain to settle,
   * closes the hub server — the listener included — with `1001
   * server_shutdown`, and drops every counter.
   */
  async shutdown(): Promise<void> {
    // First, before anything else: the 5 s drain window below keeps the
    // listener up, and `onAccept` must refuse new sockets for all of it.
    this.shuttingDown = true;
    const hubServer = this.hubServer;
    this.hubServer = undefined;
    this.listener = undefined;
    this.openCount = 0;
    this.perIpCounts.clear();
    if (hubServer === undefined) return;

    // Best effort: announce a DRAIN to every admitted tunnel so in-flight ops
    // can finish. `hubServer.close` owns the listener shutdown and writes the
    // BYE to every tunnel BEFORE it stops the listener — so the DRAIN must
    // leave first, and the close must wait for the drain window.
    const tunnels = [...hubServer.tunnels.values()];
    for (const exclaveId of [...hubServer.tunnels.keys()]) {
      hubServer.drain(exclaveId, {
        deadlineMs: SHUTDOWN_DRAIN_DEADLINE_MS,
        reason: CLOSE_CODES.server_shutdown.reason,
      });
    }
    // Every admitted tunnel settles on its own (the peer acked the DRAIN and
    // its in-flight ops finished, or the kernel's drain deadline fired); the
    // timer is the safety net for a hung peer, and it is cleared either way
    // so the shutdown never holds the event loop past the window.
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<void>((resolve) => {
      timer = setTimeout(resolve, SHUTDOWN_DRAIN_DEADLINE_MS);
    });
    try {
      await Promise.race([Promise.allSettled(tunnels.map((tunnel) => tunnel.closed)), deadline]);
    } finally {
      clearTimeout(timer);
    }
    await hubServer.close(1001, CLOSE_CODES.server_shutdown.reason);
  }
}
