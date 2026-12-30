/**
 * Exclave egress manager: maintains the per-session READY pool of outbound
 * TLS connections to the navigator ingress and serves CONNECT requests
 * through the policy dialer. This module is the PUBLIC FACADE (EgressManager
 * + re-exports); the implementation is split into cohesive self-contained
 * modules inside clients/basic/src/egress/ (zero ../ imports, enforced by
 * scripts/check-boundaries.test.ts):
 *
 * - ./env.ts            — MUZZLE_EGRESS_* env knobs (Validator DTOs) and the
 *                         pool-size/ready-timeout constants
 * - ./phase1-dialer.ts  — the pinned-TLS ingress dial (SPKI pin) and the
 *                         phase-1 POST /egress/ready upgrade (openPhase1Connection)
 * - ./phase2-connect.ts — the phase-2 CONNECT parser/server (Phase2ConnectServer)
 * - ./artifact-fetch.ts — the direct media artifact download (whole + Range)
 * - ./pool-registry.ts  — the canonical iterable connection-state registry
 * - ./policy-dialer.ts  — the target port/public-IP policy dialer
 * - ./utils.ts          — small shared helpers
 *
 * Transport: standard HTTP/1.1 over TLS (node:http parsing/serialization
 * on both sides — no handwritten framing). One outbound TLS connection per
 * browser TCP stream, initiated by this (exclave) host — NAT-friendly:
 * nothing inbound is ever required. Each connection authenticates with the
 * Hub grant (per-session token compared timing-safe inside TLS, grant
 * expiry, Hub boot id) AND pins the ingress certificate's SPKI against the
 * grant's accepted-pin list (current+next during rotation; chain validation
 * is deliberately off — the pin list IS the server identity, same pattern as
 * the muzzle-tcp-v2 dialer).
 *
 * Two phases per connection:
 * - Phase 1: POST /egress/ready with Connection: Upgrade +
 *   Upgrade: muzzle-egress-connect and the grant headers, sent over the
 *   pinned TLS socket via node:http's client (createConnection — see the Bun
 *   note in navigator/src/egress-ingress.ts: the agent option must be
 *   OMITTED or Bun ignores the hook). 101 Switching Protocols parks the
 *   connection in the pool; an error status with X-Muzzle-Error rejects it.
 * - Phase 2: a standard node:http server attached to the SAME TLSSocket
 *   parses the navigator's CONNECT <authority>; the policy dialer
 *   re-checks the port, resolves ALL A/AAAA answers, denies any
 *   non-public answer, dials only the validated IPs under ONE shared
 *   deadline, answers 200 Connection Established (or an error status with
 *   X-Muzzle-Error) and pipes raw bytes with native TCP backpressure and
 *   half-close. Coalesced bytes after the 101/CONNECT/200 headers ride in
 *   node:http's head buffers and are preserved exactly.
 *
 * Pool bookkeeping (a connection is counted in exactly one bucket from dial
 * start to close, so refill can never overshoot):
 * - "pending":   dial in flight or phase-1 request sent, 101 not yet received
 * - "available": 101 received, waiting for CONNECT
 * - "stream":    claimed by a CONNECT (busy piping; not part of the pool)
 * A connection claimed by a CONNECT stops being available immediately — its
 * replacement is dialed after a small debounce, not when the stream ends.
 *
 * The canonical connection state lives in EgressPoolRegistry
 * (./pool-registry.ts): ONE iterable entry per connection from dial start to
 * close, and the pool counters are DERIVED by iterating those entries. The
 * old hand-mutated availableCount/pendingCount plus a socket Set and a
 * non-iterable WeakMap could drift from the real connection set and could
 * not enumerate pending dials at all.
 *
 * Failure semantics:
 * - network loss (dial failure, dropped connection) → exponential backoff
 *   refill (500ms → cap 5s, with jitter) — bounded reconnect storm;
 * - 429 pool_full → NONfatal: the excess socket is closed and the refill
 *   backs off (the navigator's READY cap is transient state, not an auth
 *   failure);
 * - any other phase-1 error status (auth, boot_id_mismatch, revoked,
 *   grant_expired, bad_request) or an ingress SPKI pin mismatch → FATAL:
 *   the pool stops without infinite retries. The Hub issues a fresh grant
 *   on the next browser.open;
 * - grant expiry (grantExpiresAt) → FATAL locally, without waiting for the
 *   navigator: no new dial or stream is started at/after the expiry and an
 *   armed timer stops the pool when the expiry arrives (same teardown path
 *   as stop()). The navigator also rejects late phase-1 READies, but the
 *   exclave fails closed on its own copy of the grant.
 *
 * Liveness note (Bun/Node with allowHalfOpen): a peer FIN/RST surfaces as
 * 'end', not 'close' — every loss path listens to both.
 */
import type tls from "node:tls";
import type { EgressGrant, MediaArtifactDescriptor } from "@muzzle/protocol/egress-policy";
import {
  type ArtifactRangeSpec,
  FetchArtifactError,
  type FetchArtifactRangeResult,
  fetchArtifactBytes,
  fetchArtifactRangeBytes,
} from "./artifact-fetch";
import { DEFAULT_POOL_SIZE } from "./env";
import {
  DIAL_TIMEOUT_MS,
  defaultDialIngress,
  openPhase1Connection,
  type Phase1DialerOptions,
  PinMismatchError,
} from "./phase1-dialer";
import { Phase2ConnectServer } from "./phase2-connect";
import type { PolicyDialerOptions } from "./policy-dialer";
import { type EgressPoolEntry, EgressPoolRegistry } from "./pool-registry";
import { messageOf } from "./utils";

/** Debounce before refilling a connection claimed by a CONNECT. */
export const REFILL_DEBOUNCE_MS = 50;
/** Reconnect backoff: 500ms doubling to a 5s cap, plus jitter. */
export const RECONNECT_BASE_MS = 500;
export const RECONNECT_CAP_MS = 5_000;
/**
 * setTimeout clamps delays above 2^31-1 ms (~24.8 days); the grant-expiry
 * timer never schedules past this and re-checks the remaining TTL instead.
 */
const MAX_TIMER_MS = 2_147_483_647;

export interface EgressManagerOptions {
  grant: EgressGrant;
  /** Target number of AVAILABLE (READY) connections. Default 4. */
  poolSize?: number;
  /** Target dial timeout ms. Default 10s. */
  dialTimeoutMs?: number;
  /** Test-only: skip the public-IP rule. Default false. */
  allowPrivateTargets?: boolean;
  /**
   * Test-only: skip the EGRESS_ALLOWED_PORTS subset check in the policy
   * dialer. Default false. Passed through to PolicyDialerOptions.
   */
  allowNonEgressPorts?: boolean;
  /** Injected resolver returning ALL A/AAAA answers (tests). */
  resolveAll?: (host: string) => Promise<string[]>;
  /** Structured log sink; event names + ids only, never tokens. */
  log?: (fields: Record<string, unknown>) => void;
  /** Test seam: override the ingress dial (default: pinned TLS connect). */
  dialIngress?: (grant: EgressGrant) => Promise<tls.TLSSocket>;
  /** Called once when the manager stops (TcpApi evicts the manager). */
  onStop?: (reason: string) => void;
}

/**
 * The public egress manager facade. Owns the pool lifecycle and timers
 * (start/stop/waitReady, refill + backoff scheduling, grant-expiry timer,
 * ready/failure accounting) and delegates the dial/phase-1, phase-2 CONNECT
 * and artifact-fetch mechanics to the sibling modules above.
 */
export class EgressManager {
  private readonly grant: EgressGrant;
  private readonly poolSize: number;
  private readonly dialTimeoutMs: number;
  private readonly dialerOpts: PolicyDialerOptions;
  private readonly log: (fields: Record<string, unknown>) => void;
  private readonly dialIngress: (grant: EgressGrant) => Promise<tls.TLSSocket>;
  private readonly onStop: ((reason: string) => void) | undefined;
  private stopped = false;
  private consecutiveFailures = 0;
  private everReady = false;
  /** Canonical iterable pool state; every pool counter is derived from it. */
  private readonly registry = new EgressPoolRegistry();
  private readonly readyWaiters = new Set<(ready: boolean) => void>();
  private refillTimer: ReturnType<typeof setTimeout> | null = null;
  /** Grant-expiry timer (see armExpiryTimer); cleared in stop(). */
  private expiryTimer: ReturnType<typeof setTimeout> | null = null;
  /** Phase-2 CONNECT server (parser + target sockets), shared by every pooled connection. */
  private readonly phase2: Phase2ConnectServer;
  /** Phase-1 dial options (grant/registry/dial/log + lifecycle handlers). */
  private readonly phase1Opts: Phase1DialerOptions;

  constructor(opts: EgressManagerOptions) {
    this.grant = opts.grant;
    this.poolSize = opts.poolSize ?? DEFAULT_POOL_SIZE;
    this.dialTimeoutMs = opts.dialTimeoutMs ?? DIAL_TIMEOUT_MS;
    this.dialerOpts = {
      allowedPorts: opts.grant.allowedPorts,
      ...(opts.allowPrivateTargets !== undefined
        ? { allowPrivateTargets: opts.allowPrivateTargets }
        : {}),
      ...(opts.allowNonEgressPorts !== undefined
        ? { allowNonEgressPorts: opts.allowNonEgressPorts }
        : {}),
      dialTimeoutMs: this.dialTimeoutMs,
      ...(opts.resolveAll !== undefined ? { resolveAll: opts.resolveAll } : {}),
    };
    this.log = opts.log ?? (() => {});
    this.dialIngress =
      opts.dialIngress ?? ((grant: EgressGrant) => defaultDialIngress(grant, this.dialTimeoutMs));
    this.onStop = opts.onStop;
    this.phase2 = new Phase2ConnectServer({
      grant: this.grant,
      registry: this.registry,
      dialerOpts: this.dialerOpts,
      log: this.log,
      refillDebounceMs: REFILL_DEBOUNCE_MS,
      handlers: {
        isStopped: () => this.stopped,
        grantExpired: () => this.grantExpired(),
        scheduleRefill: (delayMs) => this.scheduleRefill(delayMs),
      },
    });
    this.phase1Opts = {
      grant: this.grant,
      registry: this.registry,
      dialIngress: this.dialIngress,
      log: this.log,
      handlers: {
        isStopped: () => this.stopped,
        noteReady: (entry) => this.noteReady(entry),
        noteFailure: () => this.noteFailure(),
        stop: (reason) => this.stop(reason),
        attachPhase2: (sock) => this.phase2.attachSocket(sock),
      },
    };
    // Fail-closed grant expiry: arm the local expiry timer. This never stops
    // the manager synchronously inside the constructor — onStop evicts the
    // manager from TcpApi's registry, which registers it only after
    // construction returns (see armExpiryTimer).
    this.armExpiryTimer();
  }

  /** Begin filling the pool. Idempotent. */
  start(): void {
    this.maybeRefill();
  }

  /** Current number of READY (available) connections. */
  get readyCount(): number {
    return this.registry.availableCount;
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
   * READY (101), false on timeout, abort or stop. browserOpen waits on this
   * before returning {sessionId} to the agent. `signal` (T21) lets the
   * caller's cancellation cut the wait short.
   */
  waitReady(timeoutMs: number, signal?: AbortSignal): Promise<boolean> {
    if (this.stopped) return Promise.resolve(false);
    if (this.everReady) return Promise.resolve(true);
    if (signal?.aborted === true) return Promise.resolve(false);
    return new Promise<boolean>((resolve) => {
      let settled = false;
      const finish = (ready: boolean): void => {
        if (settled) return;
        settled = true;
        this.readyWaiters.delete(finish);
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        resolve(ready);
      };
      const onAbort = (): void => finish(false);
      const timer = setTimeout(() => finish(false), timeoutMs);
      timer.unref?.();
      this.readyWaiters.add(finish);
      signal?.addEventListener("abort", onAbort, { once: true });
      // Close the window between the early check and the listener.
      if (signal?.aborted === true) finish(false);
    });
  }

  /**
   * Download one media artifact (a screenshot or a recordVideo .webm) from the
   * navigator ingress over a fresh per-stream TLS connection with the session
   * grant — the same dial/SPKI pin/ready semantics as the pool. Validates
   * status, Content-Length, MIME and sha256 against the descriptor and
   * enforces maxBytes (default: the per-MIME cap — 2 MiB images, 20 MiB
   * video/webm). Returns the raw bytes; failures are structured
   * FetchArtifactErrors that never leak the token or the bytes. A fatal
   * session verdict on the wire (auth / revoked / grant_expired /
   * boot_id_mismatch) stops the pool, exactly like a phase-1 rejection.
   * `opts.signal` (T21) aborts the dial and the in-flight fetch (a
   * structured "aborted" FetchArtifactError — never a fatal verdict, so the
   * pool stays up).
   */
  async fetchArtifact(
    artifact: MediaArtifactDescriptor,
    opts: { maxBytes?: number; timeoutMs?: number; signal?: AbortSignal } = {},
  ): Promise<Buffer> {
    if (this.stopped) {
      throw new FetchArtifactError("stopped", 0, "egress manager is stopped");
    }
    try {
      return await fetchArtifactBytes(this.grant, artifact, {
        ...opts,
        dialIngress: this.dialIngress,
      });
    } catch (err) {
      this.noteFetchFailure(err);
      throw err;
    }
  }

  /**
   * Download ONE single range of a media artifact (Phase 1, RFC 9110) over a
   * fresh per-stream TLS connection with the session grant — the same
   * dial/SPKI pin semantics as fetchArtifact. Expects a 206 whose
   * Content-Range/Content-Length match the resolved range (a 200 answer is
   * sha256-verified whole and sliced locally). A partial range cannot verify
   * the whole-artifact sha256; bounds are validated locally before dialing.
   * Fatal session verdicts stop the pool, exactly like fetchArtifact.
   */
  async fetchArtifactRange(
    artifact: MediaArtifactDescriptor,
    range: ArtifactRangeSpec,
    opts: { maxBytes?: number; timeoutMs?: number; signal?: AbortSignal } = {},
  ): Promise<FetchArtifactRangeResult> {
    if (this.stopped) {
      throw new FetchArtifactError("stopped", 0, "egress manager is stopped");
    }
    try {
      return await fetchArtifactRangeBytes(this.grant, artifact, range, {
        ...opts,
        dialIngress: this.dialIngress,
      });
    } catch (err) {
      this.noteFetchFailure(err);
      throw err;
    }
  }

  /** Shared fatal-verdict handling for artifact fetches (whole or range). */
  private noteFetchFailure(err: unknown): void {
    if (err instanceof PinMismatchError) {
      // Wrong server identity — fatal, never retry (matches openConnection).
      this.stop("pin_mismatch");
      return;
    }
    if (
      err instanceof FetchArtifactError &&
      (err.code === "auth" ||
        err.code === "revoked" ||
        err.code === "grant_expired" ||
        err.code === "boot_id_mismatch")
    ) {
      // The session verdict is fatal for the whole tunnel — same semantics
      // as a phase-1 rejection.
      this.stop(`media_${err.code}`);
    }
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
    if (this.expiryTimer !== null) {
      clearTimeout(this.expiryTimer);
      this.expiryTimer = null;
    }
    // Every teardown step is guarded: stop() runs from timer and event
    // callbacks (grant expiry, phase-1 responses, browser.close), and a
    // throwing destroy/close/callback must not escape into those contexts
    // as an uncaught exception that kills the stdio process.
    this.registry.clearAndDestroyAll((error) => {
      this.log({
        event: "egress.manager.stop_socket_error",
        sessionId: this.grant.sessionId,
        error: messageOf(error),
      });
    });
    this.phase2.close();
    for (const waiter of [...this.readyWaiters]) {
      try {
        waiter(false);
      } catch {
        // A waiter callback that throws must not abort the teardown.
      }
    }
    this.readyWaiters.clear();
    this.log({
      event: "egress.manager.stopped",
      sessionId: this.grant.sessionId,
      reason,
    });
    try {
      this.onStop?.(reason);
    } catch (error) {
      this.log({
        event: "egress.manager.stop_callback_error",
        sessionId: this.grant.sessionId,
        error: messageOf(error),
      });
    }
  }

  // -------------------------------------------------------------------------
  // Pool maintenance
  // -------------------------------------------------------------------------

  private maybeRefill(): void {
    if (this.stopped) return;
    if (this.grantExpired()) {
      // Fail closed locally: never start a new dial at/after the grant
      // expiry, even in the window before the expiry timer's stop() lands.
      this.stop("grant_expired");
      return;
    }
    while (this.registry.availableCount + this.registry.pendingCount < this.poolSize) {
      const entry = this.registry.addPending();
      // Fire-and-forget WITH a caught rejection: openPhase1Connection awaits
      // the dial and then runs http.request setup synchronously in a microtask;
      // a throw there (Bun's node:http compat is the least battle-tested
      // surface) would otherwise reject into the void and kill the process.
      void openPhase1Connection(entry, this.phase1Opts).catch((error) => {
        this.log({
          event: "egress.manager.open_connection_error",
          sessionId: this.grant.sessionId,
          error: messageOf(error),
        });
        if (entry.phase === "pending") {
          this.registry.remove(entry);
          // A throw after the dial resolved leaves an attached socket that
          // is no longer counted; destroy it here so it cannot escape the
          // stop() teardown (the old conns set used to sweep it up).
          try {
            entry.socket?.destroy();
          } catch {
            // Best-effort: the socket is already broken.
          }
        }
        this.noteFailure();
      });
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

  /** Local fail-closed gate: no new dials or streams at/after the grant expiry. */
  private grantExpired(): boolean {
    return Date.now() >= this.grant.grantExpiresAt;
  }

  /**
   * Arm the grant-expiry timer: when grantExpiresAt arrives the manager
   * stops through the same teardown path as stop(). setTimeout clamps
   * delays above 2^31-1 ms, so the timer never schedules more than
   * MAX_TIMER_MS ahead and re-checks the remaining TTL each time it fires.
   * An already-expired grant gets a 0 ms delay so the stop still runs
   * asynchronously — never synchronously inside the constructor, because
   * onStop evicts the manager from TcpApi's registry, which registers it
   * only after construction returns.
   */
  private armExpiryTimer(): void {
    if (this.stopped) return;
    const remainingMs = this.grant.grantExpiresAt - Date.now();
    const delayMs = Math.min(Math.max(remainingMs, 0), MAX_TIMER_MS);
    this.expiryTimer = setTimeout(() => {
      this.expiryTimer = null;
      if (this.grantExpired()) {
        this.stop("grant_expired");
        return;
      }
      // Long-TTL grant: the clamped timer fired early — re-arm for the
      // remaining TTL.
      this.armExpiryTimer();
    }, delayMs);
    this.expiryTimer.unref?.();
  }

  private noteReady(entry: EgressPoolEntry): void {
    if (this.stopped) return;
    // pending -> available (a no-op unless the entry is still pending).
    this.registry.markAvailable(entry);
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
}

// ---------------------------------------------------------------------------
// Public re-exports: manager.ts stays the single facade entry point, so
// e2e/browser/exclave-agent.ts, e2e/browser.e2e.ts, clients/basic/src/index.ts
// and clients/basic/src/api/tcp.ts import from here unchanged.
// ---------------------------------------------------------------------------

export {
  ARTIFACT_FETCH_TIMEOUT_MS,
  type ArtifactRangeSpec,
  FetchArtifactError,
  type FetchArtifactOptions,
  type FetchArtifactRangeResult,
  fetchArtifactBytes,
  fetchArtifactRangeBytes,
} from "./artifact-fetch";
export {
  DEFAULT_POOL_SIZE,
  type EgressEnvOptions,
  egressOptionsFromEnv,
  MAX_POOL_SIZE,
  MIN_POOL_SIZE,
  READY_TIMEOUT_MS,
} from "./env";
export {
  DIAL_TIMEOUT_MS,
  defaultDialIngress,
  KEEPALIVE_MS,
  openPhase1Connection,
  PHASE1_REQUEST_TIMEOUT_MS,
  type Phase1DialerOptions,
  type Phase1LifecycleHandlers,
  PinMismatchError,
} from "./phase1-dialer";
export {
  PHASE2_MAX_HEADER_SIZE,
  type Phase2ConnectOptions,
  Phase2ConnectServer,
  type Phase2LifecycleHandlers,
  reasonPhrase,
} from "./phase2-connect";
