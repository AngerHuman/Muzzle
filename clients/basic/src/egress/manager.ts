/**
 * Exclave egress manager: maintains the per-session READY pool of outbound
 * TLS connections to the navigator ingress and serves OPEN requests through
 * the policy dialer.
 *
 * One outbound TLS connection per browser TCP stream, initiated by this
 * (exclave) host — NAT-friendly: nothing inbound is ever required. Each
 * connection authenticates with the Hub grant (per-session token compared
 * timing-safe inside TLS, grant expiry, Hub boot id) AND pins the ingress
 * certificate's SPKI against the grant's accepted-pin list (current+next
 * during rotation; chain validation is deliberately off — the pin list IS
 * the server identity, same pattern as the muzzle-tcp-v2 dialer).
 *
 * Pool bookkeeping (a connection is counted in exactly one bucket from dial
 * start to close, so refill can never overshoot):
 * - "pending":   dial in flight or HELLO sent, READY not yet received
 * - "available": READY received, waiting for OPEN
 * - "stream":    claimed by an OPEN (busy piping; not part of the pool)
 * A connection claimed by an OPEN stops being available immediately — its
 * replacement is dialed after a small debounce, not when the stream ends.
 *
 * Failure semantics:
 * - network loss (dial failure, dropped connection) → exponential backoff
 *   refill (500ms → cap 5s, with jitter) — bounded reconnect storm;
 * - ERR pool_full → NONfatal: the excess socket is closed and the refill
 *   backs off (the navigator's READY cap is transient state, not an auth
 *   failure);
 * - any other HELLO ERR answer (auth, wrong_session, grant_expired,
 *   boot_id_mismatch, revoked, bad_hello) or an ingress SPKI pin
 *   mismatch → FATAL: the pool stops without infinite retries. The Hub
 *   issues a fresh grant on the next browser.open.
 *
 * Liveness note (Bun/Node with allowHalfOpen): a peer FIN/RST surfaces as
 * 'end', not 'close' — every loss path listens to both.
 */
import { X509Certificate } from "node:crypto";
import net from "node:net";
import tls from "node:tls";
import { EGRESS_PROTOCOL_VERSION, type EgressGrant } from "@muzzle/protocol/egress-policy";
import { spkiPinOfCertificate } from "@muzzle/protocol/x509";
import {
  CoerceNumber,
  IsBlankAsAbsent,
  IsIn,
  IsInt,
  IsString,
  Max,
  Min,
  Trim,
  Validator,
} from "@muzzle/validator";
import { dialTarget, type PolicyDialerOptions, PolicyError } from "./policy-dialer";
import { LineReader, parseEgressOpen } from "./protocol";

export const DEFAULT_POOL_SIZE = 4;
export const MIN_POOL_SIZE = 1;
/**
 * Hard cap on the configured pool size. Aligned with the navigator's
 * MAX_READY_PER_SESSION (8): a larger client pool would hit ERR pool_full on
 * every excess HELLO. pool_full itself is treated as nonfatal (backoff
 * retry) so a transient navigator-side full pool cannot kill live egress.
 */
export const MAX_POOL_SIZE = 8;
/** Target dial timeout (bounds a blackholed address). */
export const DIAL_TIMEOUT_MS = 10_000;
/** Default deadline for the first READY after browser.open (fail-closed). */
export const READY_TIMEOUT_MS = 30_000;
/** Debounce before refilling a connection claimed by an OPEN. */
export const REFILL_DEBOUNCE_MS = 50;
/** Reconnect backoff: 500ms doubling to a 5s cap, plus jitter. */
export const RECONNECT_BASE_MS = 500;
export const RECONNECT_CAP_MS = 5_000;
/** TCP keepalive probe interval for pool connections. */
export const KEEPALIVE_MS = 30_000;

/** Fatal dial error: the ingress presented the wrong SPKI pin. */
class PinMismatchError extends Error {
  constructor() {
    super("ingress SPKI pin mismatch");
    this.name = "PinMismatchError";
  }
}

export interface EgressManagerOptions {
  grant: EgressGrant;
  /** Target number of AVAILABLE (READY) connections. Default 4. */
  poolSize?: number;
  /** Target dial timeout ms. Default 10s. */
  dialTimeoutMs?: number;
  /** Test-only: skip the public-IP rule. Default false. */
  allowPrivateTargets?: boolean;
  /** Injected resolver returning ALL A/AAAA answers (tests). */
  resolveAll?: (host: string) => Promise<string[]>;
  /** Structured log sink; event names + ids only, never tokens. */
  log?: (fields: Record<string, unknown>) => void;
  /** Test seam: override the ingress dial (default: pinned TLS connect). */
  dialIngress?: (grant: EgressGrant) => Promise<tls.TLSSocket>;
}

type Counted = "pending" | "available" | "stream" | "none";

interface ConnState {
  counted: Counted;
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
    // R3: real connect+handshake timeout (DIAL_TIMEOUT_MS was previously
    // declared but never applied — a blackholed ingress hung pendingCount).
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
      // R4: the grant carries an accepted-pin LIST (current+next during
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

export class EgressManager {
  private readonly grant: EgressGrant;
  private readonly poolSize: number;
  private readonly dialTimeoutMs: number;
  private readonly dialerOpts: PolicyDialerOptions;
  private readonly log: (fields: Record<string, unknown>) => void;
  private readonly dialIngress: (grant: EgressGrant) => Promise<tls.TLSSocket>;
  private stopped = false;
  private availableCount = 0;
  private pendingCount = 0;
  private consecutiveFailures = 0;
  private everReady = false;
  private readonly conns = new Set<tls.TLSSocket>();
  private readonly targets = new Set<net.Socket>();
  private readonly readyWaiters = new Set<(ready: boolean) => void>();
  private refillTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(opts: EgressManagerOptions) {
    this.grant = opts.grant;
    this.poolSize = opts.poolSize ?? DEFAULT_POOL_SIZE;
    this.dialTimeoutMs = opts.dialTimeoutMs ?? DIAL_TIMEOUT_MS;
    this.dialerOpts = {
      allowlist: opts.grant.allowlist,
      allowedPorts: opts.grant.allowedPorts,
      ...(opts.allowPrivateTargets !== undefined
        ? { allowPrivateTargets: opts.allowPrivateTargets }
        : {}),
      dialTimeoutMs: this.dialTimeoutMs,
      ...(opts.resolveAll !== undefined ? { resolveAll: opts.resolveAll } : {}),
    };
    this.log = opts.log ?? (() => {});
    this.dialIngress =
      opts.dialIngress ?? ((grant: EgressGrant) => defaultDialIngress(grant, this.dialTimeoutMs));
  }

  /** Begin filling the pool. Idempotent. */
  start(): void {
    this.maybeRefill();
  }

  /** Current number of READY (available) connections. */
  get readyCount(): number {
    return this.availableCount;
  }

  /** Whether any connection ever reached READY. */
  get isReady(): boolean {
    return this.everReady;
  }

  get isStopped(): boolean {
    return this.stopped;
  }

  /**
   * Fail-closed open gate: resolves true once the first connection reaches
   * READY, false on timeout or stop. browserOpen waits on this before
   * returning {sessionId} to the agent.
   */
  waitReady(timeoutMs: number): Promise<boolean> {
    if (this.stopped) return Promise.resolve(false);
    if (this.everReady) return Promise.resolve(true);
    return new Promise<boolean>((resolve) => {
      let settled = false;
      const finish = (ready: boolean): void => {
        if (settled) return;
        settled = true;
        this.readyWaiters.delete(finish);
        clearTimeout(timer);
        resolve(ready);
      };
      const timer = setTimeout(() => finish(false), timeoutMs);
      timer.unref?.();
      this.readyWaiters.add(finish);
    });
  }

  /**
   * Stop the pool: destroy every connection and target socket, cancel
   * refills, answer waitReady waiters false. Idempotent. Called on
   * browser.close, session terminal/closed, exit and self-update.
   */
  stop(reason = "stopped"): void {
    if (this.stopped) return;
    this.stopped = true;
    if (this.refillTimer !== null) {
      clearTimeout(this.refillTimer);
      this.refillTimer = null;
    }
    for (const sock of [...this.conns]) sock.destroy();
    for (const target of [...this.targets]) target.destroy();
    this.conns.clear();
    this.targets.clear();
    this.availableCount = 0;
    this.pendingCount = 0;
    for (const waiter of [...this.readyWaiters]) waiter(false);
    this.readyWaiters.clear();
    this.log({
      event: "egress.manager.stopped",
      sessionId: this.grant.sessionId,
      reason,
    });
  }

  // -------------------------------------------------------------------------
  // Pool maintenance
  // -------------------------------------------------------------------------

  private maybeRefill(): void {
    if (this.stopped) return;
    while (this.availableCount + this.pendingCount < this.poolSize) {
      this.pendingCount += 1;
      void this.openConnection({ counted: "pending" });
    }
  }

  private backoffMs(): number {
    const base = Math.min(RECONNECT_BASE_MS * 2 ** this.consecutiveFailures, RECONNECT_CAP_MS);
    // Jitter avoids a reconnect storm synchronized across exclave hosts.
    return base + Math.floor(Math.random() * 250);
  }

  private scheduleRefill(delayMs?: number): void {
    if (this.stopped || this.refillTimer !== null) return;
    this.refillTimer = setTimeout(() => {
      this.refillTimer = null;
      this.maybeRefill();
    }, delayMs ?? this.backoffMs());
    this.refillTimer.unref?.();
  }

  private noteReady(state: ConnState): void {
    if (this.stopped) return;
    if (state.counted === "pending") {
      this.pendingCount = Math.max(0, this.pendingCount - 1);
      this.availableCount += 1;
      state.counted = "available";
    }
    this.consecutiveFailures = 0;
    if (!this.everReady) {
      this.everReady = true;
      this.log({
        event: "egress.manager.ready",
        sessionId: this.grant.sessionId,
        poolSize: this.poolSize,
      });
    }
    for (const waiter of [...this.readyWaiters]) waiter(true);
    this.readyWaiters.clear();
  }

  private noteFailure(): void {
    if (this.stopped) return;
    this.consecutiveFailures += 1;
    this.scheduleRefill();
  }

  private async openConnection(state: ConnState): Promise<void> {
    let sock: tls.TLSSocket;
    try {
      sock = await this.dialIngress(this.grant);
    } catch (err) {
      if (state.counted === "pending") {
        this.pendingCount = Math.max(0, this.pendingCount - 1);
        state.counted = "none";
      }
      if (err instanceof PinMismatchError) {
        // Wrong server identity — fatal, never retry.
        this.log({
          event: "egress.manager.pin_mismatch",
          sessionId: this.grant.sessionId,
        });
        this.stop("pin_mismatch");
        return;
      }
      this.log({
        event: "egress.manager.dial_failed",
        sessionId: this.grant.sessionId,
        error: err instanceof Error ? err.message : String(err),
      });
      this.noteFailure();
      return;
    }
    // A dial that completes after stop() must not resurrect a connection.
    if (this.stopped) {
      sock.destroy();
      if (state.counted === "pending") {
        this.pendingCount = Math.max(0, this.pendingCount - 1);
        state.counted = "none";
      }
      return;
    }
    this.conns.add(sock);

    const reader = new LineReader();
    let phase: "hello" | "ready" | "stream" = "hello";
    let lost = false;
    const onLoss = (): void => {
      if (lost) return;
      lost = true;
      this.conns.delete(sock);
      if (state.counted === "pending") {
        this.pendingCount = Math.max(0, this.pendingCount - 1);
        state.counted = "none";
        this.noteFailure();
      } else if (state.counted === "available") {
        this.availableCount = Math.max(0, this.availableCount - 1);
        state.counted = "none";
        this.noteFailure();
      }
      // "stream": the replacement was already dialed at OPEN claim time.
    };
    // allowHalfOpen: a peer FIN/RST surfaces as 'end', not 'close'.
    sock.once("close", onLoss);
    sock.once("end", onLoss);
    sock.once("error", onLoss);

    const hello = {
      v: EGRESS_PROTOCOL_VERSION,
      sessionId: this.grant.sessionId,
      exclaveId: this.grant.exclaveId,
      token: this.grant.token,
      grantExpiresAt: this.grant.grantExpiresAt,
      hubBootId: this.grant.hubBootId,
    };
    sock.write(`${JSON.stringify(hello)}\n`);

    sock.on("data", (chunk: Buffer) => {
      if (this.stopped || phase === "stream") return; // raw pipe owned by serveStream
      const lines = reader.push(chunk);
      if (lines === null) {
        sock.destroy();
        return;
      }
      for (const line of lines) {
        if (phase === "hello") {
          if (line === "READY") {
            phase = "ready";
            this.noteReady(state);
            continue;
          }
          if (line.startsWith("ERR ")) {
            const code = line.slice(4).trim();
            this.log({
              event: "egress.manager.hello_rejected",
              sessionId: this.grant.sessionId,
              code,
            });
            if (code === "pool_full") {
              // R3: NONFATAL. The navigator's READY pool is full (cap
              // mismatch or stale navigator-side connections). Drop this
              // socket — the close handler does the pending-count
              // bookkeeping and schedules a backoff refill — instead of
              // stopping live session egress.
              sock.destroy();
              return;
            }
            // Auth/session/revoke/boot-id/grant errors are fatal: stop the
            // pool without infinite retries. The Hub mints a fresh grant on
            // the next browser.open.
            sock.destroy();
            this.stop(`hello_${code}`);
            return;
          }
          continue;
        }
        // phase === "ready": OPEN from the navigator.
        if (line.startsWith("OPEN ")) {
          const open = parseEgressOpen(line.slice(5));
          if (open === null) {
            sock.end("ERR bad_open\n");
            return;
          }
          phase = "stream";
          // This connection is no longer available for the pool; refill now
          // (debounced), not when the stream ends.
          if (state.counted === "available") {
            this.availableCount = Math.max(0, this.availableCount - 1);
            state.counted = "stream";
          }
          this.scheduleRefill(REFILL_DEBOUNCE_MS);
          void this.serveStream(sock, reader, open.host, open.port);
          return;
        }
      }
    });
  }

  /** Serve one OPEN: policy dial, OK/ERR, then raw pipe with half-close. */
  private async serveStream(
    sock: tls.TLSSocket,
    reader: LineReader,
    host: string,
    port: number,
  ): Promise<void> {
    let target: net.Socket;
    try {
      target = await dialTarget(this.dialerOpts, host, port);
    } catch (err) {
      const code = err instanceof PolicyError ? err.code : "dial_failed";
      this.log({
        event: "egress.manager.open_denied",
        sessionId: this.grant.sessionId,
        host,
        port,
        code,
      });
      sock.end(`ERR ${code}\n`);
      return;
    }
    this.targets.add(target);
    target.once("close", () => this.targets.delete(target));
    // A dial that completes after stop() must not resurrect a stream.
    if (this.stopped) {
      target.destroy();
      sock.destroy();
      return;
    }
    this.log({
      event: "egress.manager.open",
      sessionId: this.grant.sessionId,
      host,
      port,
      remote: `${target.remoteAddress ?? "?"}:${target.remotePort ?? "?"}`,
    });
    sock.write("OK\n");
    // Data-phase bytes that arrived with the OPEN line are still in reader.
    const rest = reader.pending;
    if (rest.length > 0) target.write(rest);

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

// ---------------------------------------------------------------------------
// Env options (AGENTS.md: env parsing goes through @muzzle/validator DTOs)
// ---------------------------------------------------------------------------

class PoolSizeEnvDto extends Validator {
  @Max(MAX_POOL_SIZE)
  @Min(MIN_POOL_SIZE)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: number;
}

class ReadyTimeoutEnvDto extends Validator {
  @Max(600_000)
  @Min(1_000)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: number;
}

class AllowPrivateEnvDto extends Validator {
  @IsIn(["0", "1"])
  @IsString()
  @IsBlankAsAbsent()
  @Trim()
  value?: string;
}

export interface EgressEnvOptions {
  poolSize: number;
  readyTimeoutMs: number;
  /** Test-only knob; false unless explicitly set to "1". */
  allowPrivateTargets: boolean;
}

/**
 * Egress knobs from the process env. MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS is
 * a TEST-ONLY escape hatch (the e2e harness sets it because its target
 * resolves to a private compose address); production never sets it and the
 * default denies every non-public answer.
 */
export function egressOptionsFromEnv(env: NodeJS.ProcessEnv = process.env): EgressEnvOptions {
  const pool = PoolSizeEnvDto.validate({ value: env.MUZZLE_EGRESS_POOL_SIZE });
  const ready = ReadyTimeoutEnvDto.validate({ value: env.MUZZLE_EGRESS_READY_TIMEOUT_MS });
  const priv = AllowPrivateEnvDto.validate({ value: env.MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS });
  return {
    poolSize: pool.ok && pool.value.value !== undefined ? pool.value.value : DEFAULT_POOL_SIZE,
    readyTimeoutMs:
      ready.ok && ready.value.value !== undefined ? ready.value.value : READY_TIMEOUT_MS,
    allowPrivateTargets: priv.ok && priv.value.value === "1",
  };
}
