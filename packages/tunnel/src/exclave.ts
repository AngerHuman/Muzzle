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

import { MESSAGE_TYPE } from "@muzzle/wire";
import type { ProtocolPhase } from "./phases";
import { isInboundAllowed, isOutboundAllowed } from "./phases";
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
  OpResult,
  Ready,
  Renew,
  SocketHooks,
  Tunnel,
  TunnelCloseCode,
  TunnelCloseInfo,
  TunnelTimingOptions,
  Welcome,
  WireMessage,
  WriterOptions,
} from "./types";

/** Opens one transport connection. The host attaches the returned hooks and starts the tunnel. */
export interface ExclaveDialer {
  dial(hooks: SocketHooks, signal: AbortSignal): Promise<{ socket: ByteSocket }>;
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
     * of `ready.expiresAt`, clamped to [0, 60 000] ms; an unparseable
     * `expiresAt` falls back to 60 000. Explicit values are clamped to the
     * same range.
     */
    renewDelayMs?: number | ((ready: Ready) => number);
  };
  writer?: WriterOptions;
  handlers: ExclaveSessionHandlers;
}

/**
 * One logical session: at most one live tunnel, but many over time.
 *
 * Per attempt the session dials, creates a tunnel, starts it and reads it with
 * `for await (const message of tunnel.listen())`, then dispatches each message
 * to the matching handler. Ordering, phase whitelist and the handshake
 * sequence are this layer's responsibility — the kernel only moves bytes.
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
  send(message: WireMessage): boolean;
}

const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;
/** Cap on the default renewal delay; also the fallback for a broken `expiresAt`. */
const MAX_RENEW_DELAY_MS = 60_000;

/** Exported for hosts: exponential backoff, terminal on the cert/auth codes. */
export const DEFAULT_RECONNECT_POLICY: ReconnectPolicy = {
  nextDelayMs(attempt, lastClose) {
    if (lastClose.code === 4401 || lastClose.code === 4402 || lastClose.code === 4403) {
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
  if (typeof renewDelayMs === "function") {
    delay = renewDelayMs(ready);
  } else if (renewDelayMs !== undefined) {
    delay = renewDelayMs;
  } else {
    const remainingMs = Date.parse(ready.expiresAt) - Date.now();
    delay = Number.isFinite(remainingMs) ? remainingMs / 2 : MAX_RENEW_DELAY_MS;
  }
  return Math.min(Math.max(delay, 0), MAX_RENEW_DELAY_MS);
}

interface HookRelay {
  readonly hooks: SocketHooks;
  attach(target: SocketHooks): void;
}

/**
 * A `SocketHooks` proxy that buffers everything until the tunnel's real hooks
 * are attached: the dialer may deliver data (or even a close) before
 * `beginAttempt` has built the tunnel. Replay order: buffered data in arrival
 * order, then the error (if any), then the close (if any).
 */
function createHookRelay(): HookRelay {
  let target: SocketHooks | null = null;
  const buffered: Uint8Array[] = [];
  let bufferedError: Error | null = null;
  let bufferedClose: { hadError: boolean } | null = null;

  function replay(): void {
    const next = target;
    if (next === null) return;
    for (const chunk of buffered) next.onData(chunk);
    buffered.length = 0;
    if (bufferedError !== null) {
      const err = bufferedError;
      bufferedError = null;
      next.onError(err);
    }
    if (bufferedClose !== null) {
      const { hadError } = bufferedClose;
      bufferedClose = null;
      next.onClose(hadError);
    }
  }

  return {
    hooks: {
      onData(chunk) {
        if (target === null) buffered.push(chunk);
        else target.onData(chunk);
      },
      onDrain() {
        target?.onDrain();
      },
      onClose(hadError) {
        if (target === null) bufferedClose = { hadError };
        else target.onClose(hadError);
      },
      onError(err) {
        if (target === null) bufferedError = err;
        else target.onError(err);
      },
    },
    attach(next) {
      target = next;
      replay();
    },
  };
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

  /** A host callback must never break the session state machine. */
  function quietly(fn: (() => void) | undefined): void {
    try {
      fn?.();
    } catch {
      // Observational only; the session state is already settled.
    }
  }

  function setState(next: ExclaveSessionState): void {
    if (state === next) return;
    state = next;
    quietly(() => handlers.onStateChange?.(next));
  }

  function finishStopped(): void {
    stopped = true;
    setState("stopped");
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
    const relay = createHookRelay();
    let socket: ByteSocket;
    try {
      socket = (await options.dialer.dial(relay.hooks, controller.signal)).socket;
    } catch (err) {
      if (stopped || controller.signal.aborted) return;
      const pinMismatch = err instanceof ExclavePinError;
      const info: TunnelCloseInfo = {
        code: pinMismatch ? 4402 : 1006,
        reason: err instanceof Error ? err.message : String(err),
        initiatedBy: pinMismatch ? "local" : "transport",
      };
      quietly(() => handlers.onDisconnected?.(info, gen));
      // A pin mismatch or an auth verdict will not change across attempts.
      if (info.code === 4401 || info.code === 4402 || info.code === 4403) {
        finishStopped();
        return;
      }
      scheduleReconnect(info);
      return;
    }
    if (stopped) {
      socket.terminate();
      return;
    }
    const { tunnel, hooks } = createTunnel({
      socket,
      closeTimeoutMs: options.closeTimeoutMs,
      deadWindowMs: options.deadWindowMs,
      writer: options.writer,
    });
    currentTunnel = tunnel;
    tunnel.start();
    // Attach only after start(): the relay buffers everything that arrived
    // during the dial and replays it in order.
    relay.attach(hooks);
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

    handshakeTimer = setTimeout(() => {
      if (gen === connectGen && phase === "handshaking") {
        tunnel.close(4408, "handshake timeout");
      }
    }, handshakeTimeoutMs);

    let cleanedUp = false;
    /** Runs exactly once, on the single terminal close of this tunnel. */
    function cleanup(info: TunnelCloseInfo): void {
      if (cleanedUp) return;
      cleanedUp = true;
      if (gen !== connectGen) return;
      currentTunnel = null;
      if (handshakeTimer !== undefined) {
        clearTimeout(handshakeTimer);
        handshakeTimer = undefined;
      }
      if (renewTimer !== undefined) {
        clearTimeout(renewTimer);
        renewTimer = undefined;
      }
      quietly(() => handlers.onDisconnected?.(info, gen));
      if (stopped || enrollCompleted) {
        finishStopped();
        return;
      }
      if (info.code === 4401 || info.code === 4402 || info.code === 4403) {
        // The cert/auth verdicts are terminal: no attempt changes them.
        finishStopped();
        return;
      }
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

      for await (const msg of tunnel.listen()) {
        if (gen !== connectGen) break; // a newer attempt owns the session now
        if (!isInboundAllowed("exclave", phase, msg.type)) {
          tunnel.close(1002, `phase_violation:${MESSAGE_TYPE[msg.type]}@${phase}`);
          break;
        }
        switch (msg.type) {
          case MESSAGE_TYPE.WELCOME: {
            // A message queued before the close may arrive after it; the
            // handshake cannot advance on a dead tunnel.
            if (tunnel.state !== "open") break;
            if (options.enroll !== undefined) {
              // An enrollment connection expects enrollResult, never welcome.
              tunnel.close(1002, "welcome_unexpected");
              break;
            }
            if (handshakeStep !== "await_welcome") {
              tunnel.close(1002, "welcome_unexpected");
              break;
            }
            quietly(() => handlers.onWelcome?.(msg, gen));
            let attest: Attest;
            try {
              attest = await options.buildAttest(msg);
            } catch {
              tunnel.close(1011, "handshake build failed", { hard: true });
              break;
            }
            if (gen === connectGen && tunnel.state === "open") tunnel.send(attest);
            handshakeStep = "await_ready";
            break;
          }
          case MESSAGE_TYPE.READY: {
            if (tunnel.state !== "open") break;
            if (handshakeStep !== "await_ready") {
              tunnel.close(1002, "ready_unexpected");
              break;
            }
            if (handshakeTimer !== undefined) {
              clearTimeout(handshakeTimer);
              handshakeTimer = undefined;
            }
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
            if (options.enroll === undefined) {
              // No enrollment was requested on this session.
              tunnel.close(1002, "enroll_result_unexpected");
              break;
            }
            quietly(() => handlers.onEnrollResult?.(msg));
            enrollCompleted = true;
            tunnel.close(1000, "enrolled");
            break;
          }
          case MESSAGE_TYPE.RESULT: {
            quietly(() => handlers.onResult?.(msg));
            break;
          }
          case MESSAGE_TYPE.EVENT: {
            try {
              await handlers.onEvent?.(msg);
            } catch {
              tunnel.close(1011, "port failure", { hard: true });
              break;
            }
            if (gen === connectGen && tunnel.state === "open") {
              tunnel.send({ type: MESSAGE_TYPE.EVENT_ACK, eventId: msg.eventId });
            }
            break;
          }
          case MESSAGE_TYPE.DRAIN: {
            if (tunnel.state !== "open") break;
            phase = "draining";
            quietly(() => handlers.onDrain?.(msg));
            tunnel.send({ type: MESSAGE_TYPE.DRAIN_ACK, inFlight: 0 });
            break;
          }
          case MESSAGE_TYPE.CERT_NEXT: {
            try {
              await options.autoRenew?.onCertNext(msg);
            } catch {
              tunnel.close(1011, "port failure", { hard: true });
            }
            break;
          }
          default:
            // The phase table keeps every other type out; this is a bug guard.
            tunnel.close(1002, `phase_violation:${MESSAGE_TYPE[msg.type]}@${phase}`);
            break;
        }
      }
    } finally {
      // Cleanup waits for the loop to drain: a final ERROR/RESULT queued
      // before the close must reach its handler before onDisconnected.
      if (gen === connectGen) {
        if (handshakeTimer !== undefined) {
          clearTimeout(handshakeTimer);
          handshakeTimer = undefined;
        }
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
        if (handshakeTimer !== undefined) clearTimeout(handshakeTimer);
        if (renewTimer !== undefined) clearTimeout(renewTimer);
        backoffTimer = undefined;
        handshakeTimer = undefined;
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

  function send(message: WireMessage): boolean {
    if (state !== "connected" || currentTunnel === null) return false;
    if (phase !== "ready" && phase !== "draining") return false;
    if (!isOutboundAllowed("exclave", phase, message.type)) return false;
    return currentTunnel.send(message);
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
