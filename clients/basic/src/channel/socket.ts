import { encodeFrame, FRAME_BYE, FrameTooLarge, type ParsedFrame } from "@muzzle/protocol/frame";
import {
  classifyClose,
  isUntrustedServerError,
  TERMINAL_MESSAGE,
  UNTRUSTED_SERVER_CODE,
  UNTRUSTED_SERVER_MESSAGE,
} from "./close";
import { clearPingTimer, startPingTimer } from "./heartbeat";
import { serverCertMatches } from "./identity";
import { parseLimits } from "./limits";
import { handleDuplicateClose, scheduleReconnect } from "./reconnect";
import { setState } from "./state";
import type { SessionRuntime, SessionState } from "./types";
import { clearWriter, drainSocket, endSocket, sendFrame, writeWire } from "./wire";

/** Default for the `welcomeTimeoutMs` watchdog (see `ExclaveSessionOptions`). */
export const DEFAULT_WELCOME_TIMEOUT_MS = 15_000;

/**
 * Watchdog for the current connect attempt: from dialing until the first
 * server bytes. Some failure modes are silent both ways — a hanging
 * `Bun.connect` or a TCP-established socket whose TLS handshake never
 * completes produce no error and no close — and would strand the session in
 * `connecting` forever. On expiry the attempt is detached (`connectGen`),
 * its socket is killed and the session retries with a clear log line.
 */
export function startWelcomeTimer(state: SessionState, runtime: SessionRuntime, gen: number): void {
  clearWelcomeTimer(state);
  if (state.stopped) return;

  state.welcomeTimer = setTimeout(() => {
    state.welcomeTimer = undefined;
    // A zombie check first: a newer attempt (or close) already owns the state.
    if (state.stopped || gen !== state.connectGen) return;

    state.connectGen += 1; // detach the stalled attempt's socket callbacks
    clearWelcomeTimer(state);
    const socket = state.socket;
    state.socket = undefined;
    state.writer?.reset();
    state.writer = undefined;
    state.endPending = false;
    state.lastError = undefined;
    state.pinMismatch = false;

    if (socket) {
      try {
        socket.terminate();
      } catch {
        // Already gone.
      }
    }

    runtime.log(
      `exclave channel stalled: no server response from ${runtime.host}:${runtime.tcpPort} ` +
        `within ${runtime.welcomeTimeoutMs}ms — the TLS handshake did not complete ` +
        `(wrong address, silent drop, or a server-side failure); retrying`,
    );
    scheduleReconnect(state, runtime, 1006);
  }, runtime.welcomeTimeoutMs);
}

export function clearWelcomeTimer(state: SessionState): void {
  if (state.welcomeTimer === undefined) return;
  clearTimeout(state.welcomeTimer);
  state.welcomeTimer = undefined;
}

/**
 * Fans one parsed message out to the subscribers. A throwing subscriber must
 * not take the session down: the api owns its own errors, and ops fail by
 * timeout instead of by exception here.
 */
function deliverMessage(state: SessionState, payload: Record<string, unknown>): void {
  for (const callback of state.messageCallbacks) {
    try {
      callback(payload);
    } catch {
      // Subscribers (the api) own their errors; ops fail by timeout.
    }
  }
}

/**
 * The socket side of one session: dialing, the per-connection pin check, frame
 * parsing, welcome handling and the close-code policy. Every callback carries
 * the connect generation it belongs to, so a zombie socket from a superseded
 * attempt can never touch the live state.
 */

export async function connect(state: SessionState, runtime: SessionRuntime): Promise<void> {
  if (state.stopped) return;
  state.byeCode = undefined;
  state.byeReason = "";
  state.pinMismatch = false;
  state.receivedAny = false;
  setState(state, "connecting");

  // Supersede any previous attempt: its late socket callbacks become no-ops.
  state.connectGen += 1;
  const gen = state.connectGen;
  startWelcomeTimer(state, runtime, gen);

  let socket: Bun.Socket<undefined>;
  try {
    socket = await Bun.connect({
      hostname: runtime.host,
      port: runtime.tcpPort,
      tls: {
        cert: runtime.clientCert,
        key: runtime.clientKey,
        // Kept for handshake compatibility: BoringSSL only completes the
        // handshake against a known anchor when the embedded cert is offered.
        // All pinned certs go into the bundle joined with a newline plus a
        // trailing newline — fused PEM blocks parse as a single anchor.
        ca: runtime.caBundle,
        serverName: runtime.host,
        // Bun 1.4.5 does not offer mldsa65 unless asked — see tlsSigalgsForCerts.
        ...(runtime.sigalgs !== undefined ? { sigalgs: runtime.sigalgs } : {}),
        // Identity is the embedded server certificate, verified by the
        // fingerprint pin in `open` below — deliberately NOT by X.509 chain
        // and hostname validation. On Linux, Bun's `rejectUnauthorized`
        // also enforces a SAN/hostname match, which would tie every binary
        // to whatever DNS name the server certificate happens to carry:
        // dialing the server by a name missing from the SAN (an IP, a
        // MagicDNS alias, a renamed host) aborts the handshake with zero
        // bytes and no error — silently. The pin is stricter than
        // CA+hostname verification (an exact-match certificate, not a
        // chain), so nothing is lost by turning the hostname check off.
        rejectUnauthorized: false,
      },
      socket: {
        open: (socket) => {
          if (state.stopped || gen !== state.connectGen) return;
          // Bun 1.4.x does not reliably enforce `ca` pinning on the client,
          // so the pinned server certificate is verified by fingerprint here.
          // terminate() (SO_LINGER=0) kills the socket immediately: end() would
          // only send FIN and let a rogue server slip a forged bye frame in.
          if (!serverCertMatches(socket, runtime.serverCertFingerprints, runtime.serverSpkiPins)) {
            state.pinMismatch = true;
            state.lastError = "TLS certificate pin mismatch (certificate verify failed)";
            try {
              socket.terminate();
            } catch {
              // Already gone.
            }
            return;
          }
          // The writer must exist before the first frame can arrive.
          state.writer = new BoundedSocketWriter(socket);
        },
        data: (_socket, chunk) => {
          if (state.stopped || gen !== state.connectGen) return;
          // Defense-in-depth: terminate() in `open` does not currently let data
          // through, but a frame from a peer that failed the pin check must never
          // be parsed — a forged bye could otherwise drive the close policy.
          if (state.pinMismatch) return;
          onData(state, runtime, chunk);
        },
        drain: () => {
          // Not gated on `stopped`: a backlog queued before `stop()` — the
          // closing bye included — still has to reach the kernel.
          if (gen !== state.connectGen) return;
          drainSocket(state);
        },
        close: () => {
          if (gen !== state.connectGen) return; // zombie socket from a superseded attempt
          clearWelcomeTimer(state);
          onSocketClose(state, runtime);
        },
        error: (_socket, error) => {
          if (state.stopped || gen !== state.connectGen) return;
          // The close event follows and drives the retry policy; remember the
          // error text so a TLS pin failure can be classified as 4402.
          state.lastError = error.message;
        },
      },
    });
  } catch (error) {
    if (state.stopped || gen !== state.connectGen) return;
    clearWelcomeTimer(state);
    if (isUntrustedServerError(error)) {
      setState(state, "terminal", UNTRUSTED_SERVER_CODE);
      runtime.log(UNTRUSTED_SERVER_MESSAGE);
      return;
    }
    runtime.log(
      `exclave channel could not connect: ${error instanceof Error ? error.message : String(error)}`,
    );
    scheduleReconnect(state, runtime, 0);
    return;
  }

  // The watchdog fired while `connect` was in flight: this socket belongs to
  // a superseded attempt — kill it and let the newer attempt own the session.
  if (state.stopped || gen !== state.connectGen) {
    try {
      socket.terminate();
    } catch {
      // Already gone.
    }
    return;
  }

  state.socket = socket;
  // A transport that resolved without firing `open` still gets a writer.
  state.writer ??= new BoundedSocketWriter(socket);
}

export function onData(state: SessionState, runtime: SessionRuntime, chunk: Buffer): void {
  if (state.stopped) return;

  // Any bytes mean the handshake completed and the server spoke; the watchdog
  // has done its job.
  if (!state.receivedAny) {
    state.receivedAny = true;
    clearWelcomeTimer(state);
  }

  let frames: ParsedFrame[];
  try {
    frames = state.parser.push(chunk);
  } catch (error) {
    if (error instanceof FrameTooLarge) {
      closeSocket(state, 1009, "frame_too_large");
      return;
    }
    throw error;
  }

  for (const frame of frames) {
    if (frame.type === FRAME_BYE) {
      let bye: { code?: unknown; reason?: unknown } = {};
      try {
        bye = JSON.parse(frame.payloadText) as { code?: unknown; reason?: unknown };
      } catch {
        // Malformed bye: fall through to a plain socket close.
      }
      state.byeCode = typeof bye.code === "number" ? bye.code : 1002;
      state.byeReason = typeof bye.reason === "string" ? bye.reason : "bye";
      endSocket(state);
      return;
    }

    const payload = parseObject(frame.payloadText);
    if (!payload) {
      closeSocket(state, 1002, "protocol_error");
      return;
    }
    dispatchMessage(state, runtime, payload);
  }
}

/**
 * Routes one parsed message: `welcome` reprograms the session, `ping` is
 * answered (the hub heartbeat must not be one-way), everything else reaches
 * the subscribers.
 */
export function dispatchMessage(
  state: SessionState,
  runtime: SessionRuntime,
  payload: Record<string, unknown>,
): void {
  if (payload.type === "welcome" && !handleWelcome(state, runtime, payload)) return;

  // Answer server-initiated pings (hub heartbeat) so the channel is not
  // one-way; our own app-level ping timer stays as the liveness fallback.
  if (payload.type === "ping") {
    sendFrame(state, {
      type: "pong",
      ts: typeof payload.ts === "number" ? payload.ts : null,
    });
    return;
  }

  deliverMessage(state, payload);
}

export function isValidWelcome(payload: Record<string, unknown>): boolean {
  return (
    typeof payload.sessionId === "string" &&
    payload.sessionId !== "" &&
    typeof payload.heartbeatIntervalMs === "number" &&
    Number.isFinite(payload.heartbeatIntervalMs) &&
    payload.heartbeatIntervalMs > 0
  );
}

export function readProtocolVersion(payload: Record<string, unknown>): number | null {
  return typeof payload.protocolVersion === "number" &&
    Number.isInteger(payload.protocolVersion) &&
    payload.protocolVersion > 0
    ? payload.protocolVersion
    : null;
}

export function readCapabilities(payload: Record<string, unknown>): string[] {
  return Array.isArray(payload.capabilities)
    ? payload.capabilities.filter((item): item is string => typeof item === "string")
    : [];
}

export function handleWelcome(
  state: SessionState,
  runtime: SessionRuntime,
  payload: Record<string, unknown>,
): boolean {
  if (!isValidWelcome(payload)) {
    // No zombie `connecting`: close so the close handler reconnects.
    closeSocket(state, 1002, "bad_welcome");
    return false;
  }

  state.sessionId = payload.sessionId as string;
  state.staleFromCloseMs = undefined;
  state.limits = parseLimits(payload.limits);
  state.protocolVersion = readProtocolVersion(payload);
  state.capabilities = readCapabilities(payload);
  state.duplicateCount = 0;
  setState(state, "ready");
  startPingTimer(state, payload.heartbeatIntervalMs as number);
  // Attest the embedded server-pin set on every (re)connect: the rotation
  // gate uses it to tell an upgraded binary from one that merely stays online.
  sendFrame(state, { type: "pins", pinsHash: runtime.pinsHash });
  runtime.log(`exclave session ready (sessionId ${state.sessionId})`);
  return true;
}

/** The socket is gone: release the attempt and let the close policy decide. */
export function onSocketClose(state: SessionState, runtime: SessionRuntime): void {
  clearPingTimer(state);
  clearWelcomeTimer(state);
  const socket = state.socket;
  state.socket = undefined;
  // The socket is gone: drop whatever the writer still had queued and any FIN
  // that was waiting for it.
  clearWriter(state);
  if (state.stopped || !socket) return;

  const hadBye = state.byeCode !== undefined;
  const code = state.byeCode ?? 1006;
  const reason = state.byeReason;
  const silent = !hadBye && !state.receivedAny;
  state.byeCode = undefined;
  state.byeReason = "";
  const lastError = state.lastError;
  state.lastError = undefined;
  const pinMismatch = state.pinMismatch;
  state.pinMismatch = false;

  // A pinned-server-cert mismatch is terminal 4402 regardless of whether a
  // (possibly forged) bye frame arrived before the terminate took effect.
  const verdict = classifyClose(code, hadBye ? undefined : lastError, pinMismatch);
  if (verdict.action === "terminal") {
    setState(state, "terminal", verdict.terminalCode);
    runtime.log(verdict.message ?? TERMINAL_MESSAGE);
    return;
  }

  if (verdict.action === "duplicate") {
    handleDuplicateClose(state, runtime, code, reason);
    return;
  }

  // A close before any server bytes is the classic silent TLS failure: the
  // handshake was aborted and the server never spoke (or could not — an
  // interceptor dropped it). Say so instead of a bare `1006`.
  if (silent && !pinMismatch) {
    runtime.log(
      `exclave channel: ${runtime.host}:${runtime.tcpPort} closed the connection ` +
        `before sending any data — usually a failed TLS handshake; check the dial ` +
        `address and the server logs (server identity is the pinned certificate, ` +
        `not the hostname)`,
    );
  }

  scheduleReconnect(state, runtime, code);
}

/** Announces a close to the peer, then lets the close event drive the policy. */
export function closeSocket(state: SessionState, code: number, reason: string): void {
  if (!state.socket) return;
  state.byeCode = code;
  state.byeReason = reason;
  writeWire(state, encodeFrame(FRAME_BYE, { code, reason }));
  endSocket(state);
}

/** Parses one frame body; anything that is not a JSON object is a protocol error. */
function parseObject(text: string): Record<string, unknown> | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return undefined;
  return parsed as Record<string, unknown>;
}

/* ------------------------------------------------------------------------- */
/* Outbound writer — client-side, the server keeps its own v1 write path.     */
/* ------------------------------------------------------------------------- */

/** Default cap on queued outbound bytes (~2 MiB). */
export const MAX_OUTBOUND_BYTES = 2 * 1024 * 1024;

/**
 * Bounded outbound writer for one Bun socket on the client side of the
 * exclave channel. A frame is either handed to the kernel whole, or its
 * unwritten tail is kept and flushed from the socket's `drain` handler; when
 * the bounded queue overflows, the socket is terminated immediately. A partial
 * write is never silently dropped and never spliced with the next frame — that
 * would desynchronise the peer's frame parser for the rest of the connection.
 *
 * `socket.write()` in Bun returns the number of bytes the kernel accepted
 * (0..len), not a boolean; a short count means the peer's send window is full.
 */

/**
 * The slice of `Bun.Socket` this writer needs. Kept structural so the writer
 * is unit-testable with a fake socket and works with any `Bun.Socket<T>`.
 */
export interface BoundedSocket {
  write(
    data: string | NodeJS.TypedArray<ArrayBufferLike> | DataView<ArrayBufferLike> | ArrayBufferLike,
    byteOffset?: number,
    byteLength?: number,
  ): number;
  terminate(): void;
}

export class BoundedSocketWriter {
  private queue: Uint8Array[] = [];
  private queuedBytes = 0;
  private dead = false;

  constructor(
    private readonly socket: BoundedSocket,
    private readonly maxOutboundBytes: number = MAX_OUTBOUND_BYTES,
  ) {}

  /** True while earlier writes still have unwritten bytes queued. */
  get busy(): boolean {
    return this.queue.length > 0;
  }

  /** Queued bytes not yet accepted by the kernel. */
  get pendingBytes(): number {
    return this.queuedBytes;
  }

  /**
   * True after the queue overflowed and the socket was terminated; every
   * later write is a no-op returning false.
   */
  get terminated(): boolean {
    return this.dead;
  }

  /** Writes text; false only when the socket is gone or the cap was hit. */
  writeText(text: string): boolean {
    return this.write(Buffer.from(text, "utf8"));
  }

  /**
   * Hands bytes to the socket and queues the unwritten tail. Once any byte of
   * an earlier frame is queued, later writes are appended — `drain()` is the
   * only writer until the queue empties, so frames never interleave.
   *
   * Returns false when the socket refused the write or the bounded queue
   * overflowed (in which case the socket is terminated: a slow consumer gets
   * a clean reconnect, not a corrupt stream).
   */
  write(bytes: Uint8Array): boolean {
    if (this.dead) return false;
    if (bytes.length === 0) return true;
    if (this.queue.length > 0) {
      if (this.queuedBytes + bytes.length > this.maxOutboundBytes) {
        this.overflow();
        return false;
      }
      this.queue.push(bytes);
      this.queuedBytes += bytes.length;
      return true;
    }
    let written: number;
    try {
      written = this.socket.write(bytes);
    } catch {
      this.dead = true;
      return false;
    }
    if (written < 0) {
      this.dead = true;
      return false;
    }
    if (written < bytes.length) {
      if (bytes.length - written > this.maxOutboundBytes) {
        this.overflow();
        return false;
      }
      this.queue.push(bytes.subarray(written));
      this.queuedBytes += bytes.length - written;
    }
    return true;
  }

  /**
   * Flushes the backlog; must be called from the socket's `drain` handler.
   * Stops at the first still-partial write — the next `drain` continues.
   */
  drain(): void {
    if (this.dead) return;
    while (this.queue.length > 0) {
      const head = this.queue[0];
      if (head === undefined || head.length === 0) {
        this.queue.shift();
        continue;
      }
      let written: number;
      try {
        written = this.socket.write(head);
      } catch {
        this.reset();
        this.dead = true;
        return;
      }
      if (written < 0) {
        this.reset();
        this.dead = true;
        return;
      }
      if (written < head.length) {
        this.queue[0] = head.subarray(written);
        this.queuedBytes -= written;
        if (this.queuedBytes > this.maxOutboundBytes) {
          this.overflow();
          return;
        }
        return;
      }
      this.queuedBytes -= head.length;
      this.queue.shift();
    }
  }

  /** Drops the backlog (the peer is gone; the close handler owns cleanup). */
  reset(): void {
    this.queue = [];
    this.queuedBytes = 0;
  }

  /** Cap exceeded: the frame stream can no longer be trusted — kill it. */
  private overflow(): void {
    this.reset();
    this.dead = true;
    try {
      this.socket.terminate();
    } catch {
      // Already gone.
    }
  }
}
