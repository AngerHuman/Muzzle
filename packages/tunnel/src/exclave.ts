/**
 * Exclave session layer of `@muzzle/tunnel` (entrypoint `@muzzle/tunnel/exclave`).
 *
 * An `ExclaveSession` is the long-lived exclave-side host of the kernel: it
 * owns dial, TLS pin, connectGen, reconnect/backoff and auto-renew, creates a
 * fresh single-use `Tunnel` per connection attempt and drives the exclave half
 * of the protocol — it initiates the handshake and dispatches inbound
 * messages to typed handlers. The tunnel itself stays symmetric and
 * role-blind; everything protocol-shaped lives here.
 *
 * It knows nothing about Bun: dialling goes through `ExclaveDialer`.
 */

import { DrainAck, EventAck, MESSAGE_TYPE } from "@muzzle/wire";
import { closePhaseViolation, runQuietly as quietly } from "./phase";
import { createTunnel } from "./tunnel";
import type {
  Attest,
  ByteSocket,
  CertNext,
  Drain,
  Enroll,
  EnrollResult,
  ErrorMessage,
  Event,
  Hello,
  Op,
  OpCancel,
  OpResult,
  ProtocolPhase,
  Ready,
  Renew,
  SocketHooks,
  Tunnel,
  TunnelCloseCode,
  TunnelCloseInfo,
  TunnelTimingOptions,
  Welcome,
  WriterOptions,
} from "./types";
import { DEFAULT_HANDSHAKE_TIMEOUT_MS, deriveDeadWindowMs, isTerminalCloseCode } from "./types";

/** One dialed transport connection plus the host-side way to attach kernel hooks. */
export interface ConnectedSocket {
  socket: ByteSocket;
  /** Attach kernel hooks; the adapter must buffer any inbound bytes until this is called. */
  attach(hooks: SocketHooks): void;
}

/**
 * Opens one transport connection. The adapter buffers inbound bytes until
 * `attach` is called: the session only attaches once it has built the tunnel,
 * so anything the peer sends during the dial must not be lost.
 */
export interface ExclaveDialer {
  dial(signal: AbortSignal): Promise<ConnectedSocket>;
}

/** Session-level reconnect policy; the tunnel never reconnects on its own. */
export interface ReconnectPolicy {
  /** Delay in ms before the next attempt, or null when reconnect is forbidden (e.g. 4401/4403). */
  nextDelayMs(attempt: number, lastClose: TunnelCloseInfo): number | null;
}

/**
 * Session state, distinct from the transport state of a single tunnel: between
 * two attempts the tunnel is gone while the session keeps living.
 */
export type ExclaveSessionState = "idle" | "connecting" | "connected" | "backoff" | "stopped";

export interface ExclaveSessionHandlers {
  /**
   * Fires on every session transition. `gen` in the callbacks below is
   * `ExclaveSession.connectGen` at the time of the event, so the host can drop
   * events that belong to a superseded attempt.
   */
  onStateChange?(state: ExclaveSessionState): void;
  /** Admission succeeded: welcome and attest were exchanged and the hub sent ready. */
  onConnected?(tunnel: Tunnel, ready: Ready, gen: number): void;
  onDisconnected?(info: TunnelCloseInfo, gen: number): void;
  /** The hub's welcome; the session answers with attest right after this returns. */
  onWelcome?(welcome: Welcome, gen: number): void;
  onReady?(ready: Ready, gen: number): void;
  onResult?(result: OpResult): void;
  onOpError?(error: ErrorMessage): void;
  /** Resolve (or return) → the session sends `eventAck` for this event. */
  onEvent?(event: Event): void | Promise<void>;
  onDrain?(drain: Drain): void;
  onEnrollResult?(result: EnrollResult): void;
}

/** The dialer throws this when the peer's certificate fails the TLS pin check. */
export class ExclavePinError extends Error {}

export interface ExclaveSessionOptions extends TunnelTimingOptions {
  /** Host-owned handshake deadline: the kernel has no protocol-phase knowledge. */
  handshakeTimeoutMs?: number;
  dialer: ExclaveDialer;
  /** Handshake initiator: the session sends this hello as soon as the tunnel opens. */
  buildHello: () => Hello | Promise<Hello>;
  buildAttest: (welcome: Welcome) => Attest | Promise<Attest>;
  /** Enrollment path: when set, the session sends ENROLL instead of the hello. */
  enroll?: () => Enroll | Promise<Enroll>;
  reconnect?: ReconnectPolicy;
  autoRenew?: {
    shouldRenew: (ready: Ready) => boolean;
    buildRenew: () => Renew | Promise<Renew>;
    /** Saves the next certificate; a throw closes the tunnel with 1011. */
    onCertNext: (certNext: CertNext) => Promise<void>;
    /**
     * Delay before the renewal fires. Default: half of the remaining lifetime
     * of `ready.expiresAt` (0 when it has already passed); an unparseable
     * `expiresAt` falls back to 60 000. Explicit values are clamped to
     * [0, 2^31-1] — the 32-bit setTimeout cap, not a policy limit: a 30-day
     * certificate renews in ~15 days, not in a minute.
     */
    renewDelayMs?: number | ((ready: Ready) => number);
  };
  writer?: WriterOptions;
  handlers: ExclaveSessionHandlers;
}

/**
 * Messages the session may send on a live tunnel: the handshake openers, ops,
 * the T21 OP_CANCEL and the small acks. Inbound-only shapes (welcome, ready,
 * events, cert rotations) are deliberately absent. Together with the session state this
 * union is the whole gate for `send()`: the phase is checked at the type
 * level, never at runtime.
 */
export type ExclaveOutboundMessage =
  | Hello
  | Attest
  | Enroll
  | Op
  | OpCancel
  | EventAck
  | DrainAck
  | Renew;

/**
 * One logical session: at most one live tunnel, but many over time.
 *
 * Per attempt the session dials, creates a tunnel, starts it and reads it with
 * `for await (const message of tunnel.listen())`, then dispatches each message
 * to the matching handler. Ordering, the inline per-phase checks and the
 * handshake sequence are this layer's responsibility — the kernel only moves
 * bytes.
 *
 * NOTE: the name intentionally matches the façade
 * `clients/basic/src/exclave/session.ts` — on adoption the host will
 * re-export this type from there.
 */
export interface ExclaveSession {
  readonly state: ExclaveSessionState;
  /** Increases on every connection attempt; identifies the current tunnel. */
  readonly connectGen: number;
  readonly currentTunnel: Tunnel | null;
  /** Protocol phase of the current attempt; a host concern, never the kernel's. */
  readonly phase: ProtocolPhase;
  start(): void;
  stop(code?: TunnelCloseCode, reason?: string): Promise<void>;
  /** Sends one encoded message on the current tunnel; false when there is no live tunnel. */
  send(message: ExclaveOutboundMessage, encoded?: Uint8Array): boolean;
}

/** Upper bound for any renewal delay: the 32-bit setTimeout cap, not a policy choice. */
const MAX_TIMER_DELAY_MS = 2_147_483_647;
/** Renewal delay used when `expiresAt` cannot be parsed. */
const INVALID_EXPIRY_FALLBACK_MS = 60_000;

/**
 * Exported for hosts: exponential backoff, terminal on the shared cert/auth
 * codes (SSOT-10 TERMINAL_CLOSE_CODES — the same set the exclave client's
 * close table marks terminal).
 */
export const DEFAULT_RECONNECT_POLICY: ReconnectPolicy = {
  nextDelayMs(attempt, lastClose) {
    if (isTerminalCloseCode(lastClose.code)) {
      return null;
    }
    return Math.min(250 * 2 ** attempt, 30_000);
  },
};

/** Resolves the renewal delay: explicit value or half the remaining lifetime, clamped. */
function resolveRenewDelay(
  renewDelayMs: number | ((ready: Ready) => number) | undefined,
  ready: Ready,
): number {
  let delay: number;
  if (renewDelayMs !== undefined) {
    delay = typeof renewDelayMs === "function" ? renewDelayMs(ready) : renewDelayMs;
  } else {
    const remainingMs = Date.parse(ready.expiresAt) - Date.now();
    delay = Number.isFinite(remainingMs) ? remainingMs / 2 : INVALID_EXPIRY_FALLBACK_MS;
  }
  // An explicit function may still return NaN/Infinity; never hand that to
  // setTimeout, which treats it as an immediate timer.
  if (!Number.isFinite(delay)) delay = INVALID_EXPIRY_FALLBACK_MS;
  return Math.min(Math.max(delay, 0), MAX_TIMER_DELAY_MS);
}
export function createExclaveSession(options: ExclaveSessionOptions): ExclaveSession {
  const { handlers } = options;
  const handshakeTimeoutMs = options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;

  let state: ExclaveSessionState = "idle";
  let phase: ProtocolPhase = "handshaking";
  let connectGen = 0;
  let currentTunnel: Tunnel | null = null;
  let stopped = false;
  /** Consecutive failed attempts (0-based); reset by every ready. */
  let attempt = 0;
  let abortController: AbortController | null = null;
  let backoffTimer: ReturnType<typeof setTimeout> | undefined;
  let handshakeTimer: ReturnType<typeof setTimeout> | undefined;
  let renewTimer: ReturnType<typeof setTimeout> | undefined;
  let stopPromise: Promise<void> | null = null;

  function setState(next: ExclaveSessionState): void {
    if (state === next) return;
    state = next;
    quietly(() => handlers.onStateChange?.(next));
  }

  function finishStopped(): void {
    stopped = true;
    setState("stopped");
  }

  function clearHandshakeTimer(): void {
    if (handshakeTimer !== undefined) {
      clearTimeout(handshakeTimer);
      handshakeTimer = undefined;
    }
  }

  // ---------------------------------------------------------------------------
  // Attempts
  // ---------------------------------------------------------------------------

  function start(): void {
    if (state !== "idle") return;
    stopped = false;
    void beginAttempt();
  }

  async function beginAttempt(): Promise<void> {
    if (stopped) return;
    const gen = ++connectGen;
    setState("connecting");
    phase = "handshaking";
    const controller = new AbortController();
    abortController = controller;
    /**
     * True when the deadline fired before a tunnel existed. The dial cannot
     * be cancelled for real if the adapter ignores the abort, so a late
     * `dial` result is terminated instead of joined to a dead attempt.
     */
    let abandoned = false;
    let attemptTunnel: Tunnel | null = null;
    // One host-owned deadline for the whole attempt: dial + handshake. A
    // dialer that never settles must not leave the session connecting forever.
    handshakeTimer = setTimeout(() => {
      if (gen !== connectGen || phase !== "handshaking") return;
      handshakeTimer = undefined;
      abandoned = true;
      controller.abort();
      if (attemptTunnel !== null) {
        attemptTunnel.close(4408, "handshake timeout");
        return;
      }
      const info: TunnelCloseInfo = {
        code: 4408,
        reason: "handshake timeout",
        initiatedBy: "local",
      };
      quietly(() => handlers.onDisconnected?.(info, gen));
      scheduleReconnect(info);
    }, handshakeTimeoutMs);
    let connected: ConnectedSocket;
    try {
      connected = await options.dialer.dial(controller.signal);
    } catch (err) {
      if (stopped || controller.signal.aborted) return;
      if (gen === connectGen) clearHandshakeTimer();
      const pinMismatch = err instanceof ExclavePinError;
      const info: TunnelCloseInfo = {
        code: pinMismatch ? 4402 : 1006,
        reason: err instanceof Error ? err.message : String(err),
        initiatedBy: pinMismatch ? "local" : "transport",
      };
      quietly(() => handlers.onDisconnected?.(info, gen));
      // Terminality is the policy's decision, not the session's: e.g. a pin
      // mismatch may heal after the pin rotates, and the host may want a retry
      // anyway. DEFAULT_RECONNECT_POLICY already returns null on the cert/auth
      // codes, and a missing policy stops the session through this path too.
      scheduleReconnect(info);
      return;
    }
    if (stopped || abandoned || gen !== connectGen) {
      connected.socket.terminate();
      return;
    }
    let tunnel: Tunnel;
    try {
      const { tunnel: created, hooks } = createTunnel({
        socket: connected.socket,
        closeTimeoutMs: options.closeTimeoutMs,
        deadWindowMs: options.deadWindowMs,
        heartbeatMs: options.heartbeatMs,
        inboundQueueBytes: options.inboundQueueBytes,
        writer: options.writer,
      });
      tunnel = created;
      attemptTunnel = created;
      currentTunnel = created;
      // Attach before start(): the adapter buffers inbound bytes until then,
      // so nothing that arrived during the dial is lost.
      connected.attach(hooks);
      created.start();
    } catch (err) {
      connected.socket.terminate();
      currentTunnel = null;
      if (stopped || controller.signal.aborted) return;
      if (gen === connectGen) clearHandshakeTimer();
      const info: TunnelCloseInfo = {
        code: 1006,
        reason: err instanceof Error ? err.message : String(err),
        initiatedBy: "transport",
      };
      quietly(() => handlers.onDisconnected?.(info, gen));
      scheduleReconnect(info);
      return;
    }
    await runAttempt(tunnel, gen);
  }

  /** One attempt: send the handshake opener, then dispatch until the tunnel dies. */
  async function runAttempt(tunnel: Tunnel, gen: number): Promise<void> {
    let enrollCompleted = false;
    /**
     * Which handshake reply the session waits for. A second WELCOME or a READY
     * before the welcome is a sequencing violation, not a phase one.
     */
    let handshakeStep: "await_welcome" | "await_ready" = "await_welcome";

    let cleanedUp = false;
    /** Runs exactly once, on the single terminal close of this tunnel. */
    function cleanup(info: TunnelCloseInfo): void {
      if (cleanedUp) return;
      cleanedUp = true;
      if (gen !== connectGen) return;
      currentTunnel = null;
      clearHandshakeTimer();
      if (renewTimer !== undefined) {
        clearTimeout(renewTimer);
        renewTimer = undefined;
      }
      quietly(() => handlers.onDisconnected?.(info, gen));
      if (stopped || enrollCompleted) {
        finishStopped();
        return;
      }
      // Terminality belongs to the policy, not the session: e.g. the host may
      // reconnect after the pin rotates. scheduleReconnect stops the session
      // when no policy is configured or the policy returns null.
      scheduleReconnect(info);
    }

    try {
      try {
        const first =
          options.enroll !== undefined ? await options.enroll() : await options.buildHello();
        tunnel.send(first);
      } catch {
        // A builder is host code: its failure must close this attempt, not
        // leave a rejection nobody observes.
        tunnel.close(1011, "handshake build failed", { hard: true });
      }

      readLoop: for await (const msg of tunnel.listen()) {
        if (gen !== connectGen) break; // a newer attempt owns the session now
        switch (msg.type) {
          case MESSAGE_TYPE.WELCOME: {
            // Handshaking only: a welcome after admission is a phase violation.
            if (phase !== "handshaking") {
              closePhaseViolation(tunnel, msg.type, phase);
              break readLoop;
            }
            // A message queued before the close may arrive after it; the
            // handshake cannot advance on a dead tunnel.
            if (tunnel.state !== "open") break;
            if (options.enroll !== undefined) {
              // An enrollment connection expects enrollResult, never welcome.
              tunnel.close(1002, "welcome_unexpected");
              break readLoop;
            }
            if (handshakeStep !== "await_welcome") {
              tunnel.close(1002, "welcome_unexpected");
              break readLoop;
            }
            quietly(() => handlers.onWelcome?.(msg, gen));
            // The kernel ran on the initial fallback timing until now; the
            // negotiated heartbeat re-arms the keepalive/dead-window timers.
            // This cannot throw: `msg` is schema-validated at decode
            // (heartbeatMs is a positive int) and the session options were
            // validated when the tunnel was created, while
            // `deriveDeadWindowMs` floors the window above the heartbeat.
            tunnel.reconfigureTiming({
              heartbeatMs: msg.heartbeatMs,
              deadWindowMs: deriveDeadWindowMs(msg.heartbeatMs, options.deadWindowMs),
            });
            let attest: Attest;
            try {
              attest = await options.buildAttest(msg);
            } catch {
              tunnel.close(1011, "handshake build failed", { hard: true });
              break readLoop;
            }
            if (gen === connectGen && tunnel.state === "open") tunnel.send(attest);
            handshakeStep = "await_ready";
            break;
          }
          case MESSAGE_TYPE.READY: {
            // Handshaking only: a second ready is a phase violation.
            if (phase !== "handshaking") {
              closePhaseViolation(tunnel, msg.type, phase);
              break readLoop;
            }
            if (tunnel.state !== "open") break;
            if (handshakeStep !== "await_ready") {
              tunnel.close(1002, "ready_unexpected");
              break readLoop;
            }
            clearHandshakeTimer();
            phase = "ready";
            setState("connected");
            attempt = 0;
            quietly(() => handlers.onReady?.(msg, gen));
            quietly(() => handlers.onConnected?.(tunnel, msg, gen));
            scheduleRenew(msg, tunnel, gen);
            break;
          }
          case MESSAGE_TYPE.ERROR: {
            // While handshaking this is the auth refusal; the hub closes with
            // a BYE right after, so there is nothing else to do.
            quietly(() => handlers.onOpError?.(msg));
            break;
          }
          case MESSAGE_TYPE.ENROLL_RESULT: {
            // Handshaking only: the enrollment answer closes the attempt.
            if (phase !== "handshaking") {
              closePhaseViolation(tunnel, msg.type, phase);
              break readLoop;
            }
            if (options.enroll === undefined) {
              // No enrollment was requested on this session.
              tunnel.close(1002, "enroll_result_unexpected");
              break readLoop;
            }
            quietly(() => handlers.onEnrollResult?.(msg));
            enrollCompleted = true;
            tunnel.close(1000, "enrolled");
            break;
          }
          case MESSAGE_TYPE.RESULT: {
            // Ready/draining only: a result before admission is a phase violation.
            if (phase === "handshaking") {
              closePhaseViolation(tunnel, msg.type, phase);
              break readLoop;
            }
            quietly(() => handlers.onResult?.(msg));
            break;
          }
          case MESSAGE_TYPE.EVENT: {
            // Ready/draining only: events need an admitted tunnel.
            if (phase === "handshaking") {
              closePhaseViolation(tunnel, msg.type, phase);
              break readLoop;
            }
            try {
              await handlers.onEvent?.(msg);
            } catch {
              tunnel.close(1011, "port failure", { hard: true });
              break readLoop;
            }
            if (gen === connectGen && tunnel.state === "open") {
              tunnel.send(EventAck.build({ eventId: msg.eventId }));
            }
            break;
          }
          case MESSAGE_TYPE.DRAIN: {
            // Ready/draining only: the drain starts after admission.
            if (phase === "handshaking") {
              closePhaseViolation(tunnel, msg.type, phase);
              break readLoop;
            }
            if (tunnel.state !== "open") break;
            phase = "draining";
            quietly(() => handlers.onDrain?.(msg));
            tunnel.send(DrainAck.build({ inFlight: 0 }));
            break;
          }
          case MESSAGE_TYPE.CERT_NEXT: {
            // Ready/draining only: a cert rotation needs an admitted tunnel.
            if (phase === "handshaking") {
              closePhaseViolation(tunnel, msg.type, phase);
              break readLoop;
            }
            try {
              await options.autoRenew?.onCertNext(msg);
            } catch {
              tunnel.close(1011, "port failure", { hard: true });
              break readLoop;
            }
            break;
          }
          default:
            // Nothing else belongs on the exclave side of the wire (HELLO and
            // friends travel the other way); this is the bug guard.
            closePhaseViolation(tunnel, msg.type, phase);
            break readLoop;
        }
      }
    } finally {
      // Cleanup waits for the loop to drain: a final ERROR/RESULT queued
      // before the close must reach its handler before onDisconnected.
      if (gen === connectGen) {
        clearHandshakeTimer();
        if (renewTimer !== undefined) {
          clearTimeout(renewTimer);
          renewTimer = undefined;
        }
        cleanup(await tunnel.closed);
      }
    }
  }

  /** Policy decision shared by the dial failure and the tunnel close paths. */
  function scheduleReconnect(info: TunnelCloseInfo): void {
    // The host may call stop() from onDisconnected; a scheduled attempt after
    // that would resurrect a stopped session into backoff.
    if (stopped) {
      finishStopped();
      return;
    }
    const reconnect = options.reconnect;
    if (reconnect === undefined) {
      finishStopped();
      return;
    }
    let delay: number | null;
    try {
      delay = reconnect.nextDelayMs(attempt, info);
    } catch {
      // A broken policy is not a reason to hang: treat it as "no reconnect".
      finishStopped();
      return;
    }
    attempt++;
    if (delay === null) {
      finishStopped();
      return;
    }
    setState("backoff");
    backoffTimer = setTimeout(
      () => {
        backoffTimer = undefined;
        if (!stopped) void beginAttempt();
      },
      Math.max(0, delay),
    );
  }

  // ---------------------------------------------------------------------------
  // Auto-renew
  // ---------------------------------------------------------------------------

  /** One renewal per attempt: the timer fires once, a failed renew is ignored. */
  function scheduleRenew(ready: Ready, tunnel: Tunnel, gen: number): void {
    const autoRenew = options.autoRenew;
    if (autoRenew === undefined) return;
    let delay: number;
    try {
      if (!autoRenew.shouldRenew(ready)) return;
      delay = resolveRenewDelay(autoRenew.renewDelayMs, ready);
    } catch {
      // Renewal is best-effort host policy; a broken config is not fatal.
      return;
    }
    renewTimer = setTimeout(async () => {
      if (stopped || gen !== connectGen || state !== "connected" || phase !== "ready") return;
      try {
        const renew = await autoRenew.buildRenew();
        if (gen === connectGen && phase === "ready") tunnel.send(renew);
      } catch {
        // A failed renewal is ignored: the next connection retries it.
      }
    }, delay);
  }

  // ---------------------------------------------------------------------------
  // Public surface
  // ---------------------------------------------------------------------------

  function stop(code: TunnelCloseCode = 1000, reason = "stopped"): Promise<void> {
    if (stopPromise === null) {
      stopPromise = (async () => {
        stopped = true;
        if (backoffTimer !== undefined) clearTimeout(backoffTimer);
        clearHandshakeTimer();
        if (renewTimer !== undefined) clearTimeout(renewTimer);
        backoffTimer = undefined;
        renewTimer = undefined;
        abortController?.abort();
        // A dial in flight without a tunnel needs nothing else: abort and stop.
        const tunnel = currentTunnel;
        tunnel?.close(code, reason);
        // Before the await: the state must not stay "connected" while stopping.
        setState("stopped");
        await tunnel?.closed;
      })();
    }
    return stopPromise;
  }

  function send(message: ExclaveOutboundMessage, encoded?: Uint8Array): boolean {
    // The phase gate is type-level (`ExclaveOutboundMessage`) plus the
    // session state: "connected" implies phase ready/draining, so no runtime
    // phase check is needed here.
    if (state !== "connected" || currentTunnel === null) return false;
    return currentTunnel.send(message, encoded);
  }

  return {
    get state(): ExclaveSessionState {
      return state;
    },
    get connectGen(): number {
      return connectGen;
    },
    get currentTunnel(): Tunnel | null {
      return currentTunnel;
    },
    get phase(): ProtocolPhase {
      return phase;
    },
    start,
    stop,
    send,
  };
}
