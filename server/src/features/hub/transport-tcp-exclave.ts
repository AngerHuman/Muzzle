import type { Database } from "bun:sqlite";
import { TLS_SIGALGS_WITH_MLDSA } from "@muzzle/protocol/x509";
import { DEFAULT_INBOUND_QUEUE_BYTES } from "@muzzle/tunnel";
import { type AcceptedPeer, type BunListener, createBunListener } from "@muzzle/tunnel/bun";
import { createHubServer, DEFAULT_HANDSHAKE_TIMEOUT_MS, type HubServer } from "@muzzle/tunnel/hub";
import type { ServerConfig } from "../../core/config";
import type { ExclaveEventPort } from "../../core/ops";
import type { Auth } from "../auth";
import { CLOSE_CODES } from "./close";
import type { ExclaveOpsHandler } from "./ports";
import type { Hub } from "./service";
import { createTunnelHubPorts } from "./tunnel-ports";

/**
 * Exclave transport (v2): a thin adapter over `@muzzle/tunnel`. The listener
 * is `createBunListener` (Bun.listen + mutual TLS), the protocol is
 * `createHubServer` (handshake, slot arbitration, op dispatch) and the
 * domain translation — fingerprint lookup, session rows, ops — lives in
 * `createTunnelHubPorts` (`./tunnel-ports`), which wraps the `Hub` domain object.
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
   * The hub domain object. `createTunnelHubPorts` wraps it — together with
   * `auth`, `db`, `config` and `ops` — into the tunnel's auth/ops/notify
   * ports.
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
   * session-conflict close so a rejected duplicate can pace its retry.
   */
  sessionStaleMs: number;
  /** Global cap on open sockets (pre-auth DoS guard; ML-DSA server flight is ~7-10 KB). */
  maxConnections: number;
  /** Per-IP cap on open sockets; keep generous behind NAT. */
  maxPerIp: number;
  /** Server configuration: the heartbeat interval and the tunnel-ports limits. */
  config: ServerConfig;
  /** The ops handler built in `app.ts`; the tunnel ports reuse its `handle()` as-is. */
  ops: ExclaveOpsHandler;
  /**
   * Op methods allowed as the first frame pre-HELLO (the installer's one-shot
   * mint), dispatched via `onEphemeralOp` without a session slot; absent
   * means every pre-HELLO op is a phase violation, as before.
   */
  ephemeralOps?: readonly string[];
  /**
   * Computes `Ready.sudoEnabled` from persisted state + the attested posture.
   * Production wires the sudo-domain resolver in app.ts; absent, every
   * exclave answers `false`.
   */
  resolveSudoEnabled?: (exclaveId: string, posture: Record<string, unknown>) => boolean;
  /** Notified inline when an exclave acknowledges a hub `Event` (Step 0.3 wiring). */
  onEventAck?: (exclaveId: string, eventId: number) => void;
}

export class ExclaveTcpTransport implements ExclaveEventPort {
  /**
   * Canonical set of admitted peers — one entry per socket that passed the
   * pre-auth gate, holding the exact peer reference the listener passed to
   * `onAccept` (the same reference comes back in `onClosed`). The open
   * counts are DERIVED from this set (global = size, per-IP = a scan
   * bounded by the caps); there are no parallel manual counters to drift.
   */
  private readonly acceptedPeers = new Set<AcceptedPeer>();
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
   * Builds the listener + the hub server (the ports from `createTunnelHubPorts`),
   * binds, and returns the bound port. One listener, one port: no feature
   * flag, no second transport.
   */
  async start(): Promise<number> {
    const ports = createTunnelHubPorts({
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
      // MUZZLE_SESSION_TIMEOUT_MS, not on the kernel's 90 s fallback. The
      // config floors the timeout at heartbeat + 1, which keeps the kernel's
      // deadWindowMs > heartbeatMs invariant satisfied; after the WELCOME
      // write the hub re-arms the kernel with the negotiated heartbeat.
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
   * Pre-auth gate, run on `open` before the TLS handshake. Returning false
   * terminates the socket without it ever reaching the hub; refused sockets
   * never complete a handshake, so the caps also stop a slowloris at the door.
   */
  private onAccept(peer: AcceptedPeer): boolean {
    // The drain window keeps the listener up; a socket accepted in between
    // would ride the zeroed counters, so the door is already closed.
    if (this.shuttingDown) return false;
    const ip = peer.remoteAddress;

    // Derived global count: the canonical set's size.
    const openCount = this.acceptedPeers.size;
    if (openCount >= this.deps.maxConnections) {
      this.refuseByCap(
        "maxConnections",
        openCount,
        this.deps.maxConnections,
        "MUZZLE_EXCLAVE_MAX_CONNECTIONS",
      );
      return false;
    }
    // Derived per-IP count: scan the set (bounded by maxConnections), with
    // an early exit once the cap is reached.
    let perIp = 0;
    for (const accepted of this.acceptedPeers) {
      if (accepted.remoteAddress === ip && ++perIp >= this.deps.maxPerIp) break;
    }
    if (perIp >= this.deps.maxPerIp) {
      this.refuseByCap("maxPerIp", perIp, this.deps.maxPerIp, "MUZZLE_EXCLAVE_MAX_PER_IP");
      return false;
    }
    // Per-IP credential budget in the DEDICATED mTLS domain (0.10.5 RC-1):
    // HTTP admin/login failures from the same IP must never drop a valid
    // exclave certificate, and mTLS failures never burn the HTTP budgets.
    if (this.deps.auth.rateLimit(ip, "exclave_mtls_auth") !== undefined) {
      return false;
    }

    // Admitted: the listener's peer reference joins the canonical set;
    // `onClosed` receives the same reference back and deletes it.
    this.acceptedPeers.add(peer);
    return true;
  }

  /**
   * Releases the slot a passed `onAccept` took. The listener only reports
   * closes of sockets it admitted, so a cap-rejected socket never reaches
   * here; the delete is idempotent against a duplicate report.
   */
  private onClosed(peer: AcceptedPeer): void {
    this.acceptedPeers.delete(peer);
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
   * server_shutdown`, and clears the accepted-peer set (every derived count
   * drops with it).
   */
  async shutdown(): Promise<void> {
    // First, before anything else: the 5 s drain window below keeps the
    // listener up, and `onAccept` must refuse new sockets for all of it.
    this.shuttingDown = true;
    const hubServer = this.hubServer;
    this.hubServer = undefined;
    this.listener = undefined;
    this.acceptedPeers.clear();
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
