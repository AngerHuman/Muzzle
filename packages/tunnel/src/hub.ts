/**
 * Hub listener layer of `@muzzle/tunnel` (entrypoint `@muzzle/tunnel/hub`).
 *
 * Hub-side exclave TCP channel only; the admin WS transport lives in the host
 * (`server/features/hub/transport-ws-admin.ts`).
 *
 * A `HubServer` owns listening (via `HubListener`), certificate/identity
 * authentication (via `HubAuthPort`), the registry `Map<ExclaveId, Tunnel>`
 * with slot arbitration (at most one admitted tunnel per exclave) and hub
 * notifications (via `HubNotifyPort`). It drives the hub half of the protocol
 * — it answers the handshake and dispatches inbound messages to its ports —
 * while every `Tunnel` it holds stays symmetric and role-blind.
 *
 * It knows nothing about Bun, SQLite or the admin bus: everything external is
 * a port.
 */

import {
  Bye,
  Drain,
  Event,
  encodeCappedErrorFrame,
  encodeWireMessage,
  isWireCloseCode,
  MAX_OP_ID,
  MESSAGE_TYPE,
  type OpCancel,
} from "@muzzle/wire";
import { closePhaseViolation, runQuietly as notifyQuietly } from "./phase";
import { createTunnel } from "./tunnel";
import type {
  Attest,
  ByteSocket,
  CertNext,
  DrainAck,
  Enroll,
  EnrollResult,
  EventAck,
  Hello,
  Op,
  ProtocolPhase,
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
import { DEFAULT_HANDSHAKE_TIMEOUT_MS, deriveDeadWindowMs } from "./types";

export type ExclaveId = string;

/** Identity established by the listener (e.g. from an mTLS client certificate). */
export interface PeerIdentity {
  fingerprint: string;
  remoteAddress?: string;
}

/** One accepted connection: the socket plus the host-side way to attach kernel hooks. */
export interface AcceptedSocket {
  socket: ByteSocket;
  peer: PeerIdentity;
  attach(hooks: SocketHooks): void;
}

/** Transport listener port (Bun.listen adapter lands in Step 5). */
export interface HubListener {
  listen(
    onAccepted: (accepted: AcceptedSocket) => void | Promise<void>,
  ): Promise<{ close(): Promise<void> }>;
}

/**
 * Auth/admission port: identity resolution plus handshake decisions.
 *
 * `resolvePeer` may answer `{ ok: true, exclaveId: null }` when the peer's
 * certificate is not known yet: such a connection may only carry ENROLL, and
 * only when `onEnroll` is provided (otherwise the connection is terminated).
 */
export interface HubAuthPort {
  resolvePeer(
    peer: PeerIdentity,
  ): Promise<
    { ok: true; exclaveId: ExclaveId | null } | { ok: false; code: TunnelCloseCode; reason: string }
  >;
  /**
   * The `tunnel` the hello arrived on: hosts key per-connection state (the
   * session id the WELCOME will carry) by it, so the same object reaches the
   * notify port's `onAdmitted`/`onConflict`.
   */
  onHello(
    exclaveId: ExclaveId,
    hello: Hello,
    tunnel: Tunnel,
  ): Promise<
    | { ok: true; welcome: Welcome }
    | {
        ok: false;
        code: TunnelCloseCode;
        errorCode: string;
        reason: string;
        retryAfterMs?: number;
        /** Overrides the inferred `retryAfterMs !== undefined` on the error. */
        retryable?: boolean;
      }
  >;
  /**
   * The `tunnel` the attest arrived on: hosts stage per-connection domain
   * state (cert promotion, posture, liveness stamps) by it, so the same
   * object reaches the notify port's `onAdmitted`/`onAdmissionFailed`.
   */
  onAttest(
    exclaveId: ExclaveId,
    attest: Attest,
    tunnel: Tunnel,
  ): Promise<
    | { ok: true; ready: Ready }
    | {
        ok: false;
        code: TunnelCloseCode;
        reason: string;
        retryAfterMs?: number;
        /** Overrides the inferred `retryAfterMs !== undefined` on the error. */
        retryable?: boolean;
      }
  >;
  onEnroll?(
    peer: PeerIdentity,
    enroll: Enroll,
  ): Promise<{ ok: true; result: EnrollResult } | { ok: false; errorCode: string; reason: string }>;
  onRenew?(
    exclaveId: ExclaveId,
    renew: Renew,
  ): Promise<{ ok: true; certNext: CertNext } | { ok: false; errorCode: string; reason: string }>;
}

/** Domain port for admitted tunnels: operations, event acks, drain acks. */
export interface HubOpsPort {
  onOp(exclaveId: ExclaveId, tunnel: Tunnel, op: Op): void | Promise<void>;
  onEventAck?(exclaveId: ExclaveId, ack: EventAck): void;
  onDrainAck?(exclaveId: ExclaveId, ack: DrainAck): void;
  /**
   * One whitelisted op pre-HELLO: the certificate was resolved by
   * `resolvePeer` up front; no session id, slot or row. One answer frame,
   * then a clean close.
   */
  onEphemeralOp?(exclaveId: ExclaveId, tunnel: Tunnel, op: Op): void | Promise<void>;
  /**
   * T21: one OP_CANCEL for an in-flight op. The port cancels the invocation
   * (one structured answer, mute, abort); unknown or already-settled opIds
   * are ignored. Optional: hosts without cancellation support leave it
   * unwired, and capability-gated peers never send the frame to them.
   */
  onOpCancel?(exclaveId: ExclaveId, cancel: OpCancel): void;
}

/**
 * Hub notification port (NOT the admin WS): admission, slot eviction and close
 * notifications only. The admin WS transport lives in the host
 * (`server/features/hub/transport-ws-admin.ts`).
 */
export interface HubNotifyPort {
  /**
   * `peer` is the accepted connection's identity (the listener's view of the
   * socket), so a host can stamp the session row and the conflict events with
   * the real remote address instead of a side table.
   */
  onAdmitted?(exclaveId: ExclaveId, tunnel: Tunnel, ready: Ready, peer: PeerIdentity): void;
  onEvicted?(exclaveId: ExclaveId, oldTunnel: Tunnel, newTunnel: Tunnel): void;
  /**
   * The challenger lost the slot to a live tunnel (`reject-new`); `peer` is
   * the challenger's identity.
   */
  onConflict?(
    exclaveId: ExclaveId,
    existingTunnel: Tunnel,
    challenger: Tunnel,
    peer: PeerIdentity,
  ): void;
  onClosed?(exclaveId: ExclaveId, tunnel: Tunnel, info: TunnelCloseInfo): void;
  /**
   * The tunnel resolved an identity and began the handshake but never reached
   * admission: the READY write failed, the slot policy rejected it, the
   * handshake timed out, a phase violation closed it, or it took the
   * ephemeral pre-HELLO op path. Hosts stage per-tunnel domain state (cert
   * promotion, posture, liveness stamps) during the handshake and must
   * discard it here — nothing was committed to the domain.
   *
   * Fires exactly once per non-admitted tunnel that resolved an exclave id,
   * from the same cleanup path that fires `onClosed` for admitted ones.
   */
  onAdmissionFailed?(exclaveId: ExclaveId, tunnel: Tunnel, peer: PeerIdentity): void;
}

export interface HubServerOptions extends TunnelTimingOptions {
  /** Host-owned handshake deadline: the kernel has no protocol-phase knowledge. */
  handshakeTimeoutMs?: number;
  /**
   * Bound on `auth.resolvePeer` (T3): a stalled identity resolution must
   * not hold an accepted socket open forever. Default: the handshake
   * timeout. The socket is rejected (BYE + FIN) when the bound fires.
   */
  resolvePeerTimeoutMs?: number;
  listener: HubListener;
  auth: HubAuthPort;
  ops: HubOpsPort;
  notify?: HubNotifyPort;
  /**
   * What to do when a new tunnel competes with a live one for the same
   * exclave. A function lets the host decide per connection (for example,
   * supersede a stale slot but reject a fresh one).
   */
  slotPolicy?:
    | "evict-old"
    | "reject-new"
    | ((exclaveId: ExclaveId, existing: Tunnel) => "evict-old" | "reject-new");
  /** `retryAfterMs` carried by the 4409 session-conflict close. Default 1000. */
  rejectRetryAfterMs?: number;
  /**
   * Cap on accepted-but-not-started ops per connection: an OP arriving with
   * the queue full gets a retryable `overloaded` error instead of queueing,
   * so a slow port cannot grow the queue without limit (OOM).
   * Default `max(16, maxInflight * 4)`, where `maxInflight` is the welcome value.
   */
  maxQueuedOps?: number;
  /**
   * Op methods allowed as the FIRST frame, before any HELLO: dispatched via
   * `onEphemeralOp` without admission (no slot/row/4409), one answer, clean
   * close. Peer auth still happens in `auth.resolvePeer`. Default `[]` —
   * every pre-HELLO op is a phase violation, as before.
   */
  ephemeralOps?: readonly string[];
  writer?: WriterOptions;
}

/** One hub-side host: N concurrent tunnels, at most one admitted per exclave. */
export interface HubServer {
  readonly tunnels: ReadonlyMap<ExclaveId, Tunnel>;
  getTunnel(exclaveId: ExclaveId): Tunnel | undefined;
  /**
   * Sends DRAIN on the admitted tunnel and moves it to `draining`. Returns
   * false when the exclave has no admitted tunnel, the tunnel is not `ready`
   * (already draining or closing), or the write failed.
   */
  drain(exclaveId: ExclaveId, drain: Omit<Drain, "type">): boolean;
  /**
   * Sends an `EVENT` on the admitted tunnel (allowed in `ready` and
   * `draining`). Allocates a per-tunnel monotonic `eventId` (1..MAX_OP_ID,
   * wrapping to 1); a fresh tunnel after reconnect/eviction starts at 1.
   * Returns the sent `eventId`, or `null` when no admitted tunnel is in an
   * eligible phase or the write failed.
   */
  sendEvent(exclaveId: ExclaveId, event: { kind: string; payload: unknown }): number | null;
  listen(): Promise<void>;
  close(code?: TunnelCloseCode, reason?: string): Promise<void>;
}

// Re-exported so hosts keep importing the deadline from this entrypoint
// (`@muzzle/tunnel/hub`); the single source is `./types`.
export { DEFAULT_HANDSHAKE_TIMEOUT_MS };

const DEFAULT_REJECT_RETRY_AFTER_MS = 1000;

/**
 * Sends a BYE with the rejection code, then FIN. A code that cannot travel on
 * the wire (1006), an unencodable reason, or a partial write falls back to
 * terminate — a rejected peer must not be left waiting on a live socket.
 */
function rejectSocket(socket: ByteSocket, code: TunnelCloseCode, reason: string): void {
  if (isWireCloseCode(code)) {
    try {
      const frame = encodeWireMessage(Bye.build({ code, reason }));
      const written = socket.write(frame);
      if (written === true || written === frame.length) {
        socket.end();
        return;
      }
    } catch {
      // Fall through: an over-long reason or an already-dead socket.
    }
  }
  socket.terminate();
}

/** Unwrapped decision shapes of the auth port, for the per-message handlers. */
type EnrollDecision = Awaited<ReturnType<NonNullable<HubAuthPort["onEnroll"]>>>;
type HelloDecision = Awaited<ReturnType<HubAuthPort["onHello"]>>;
type AttestDecision = Awaited<ReturnType<HubAuthPort["onAttest"]>>;
type RenewDecision = Awaited<ReturnType<NonNullable<HubAuthPort["onRenew"]>>>;

/**
 * Pre-encodes one outbound frame and writes those exact bytes. Returns false
 * when the frame cannot be encoded (over its wire cap) or the write failed —
 * and never lets an unencodable message reach the kernel, whose `failEncode`
 * would hard-close an otherwise healthy tunnel (1011) over one oversized
 * answer. What a false means is the caller's decision.
 */
function sendFrame(tunnel: Tunnel, message: WireMessage): boolean {
  let encoded: Uint8Array;
  try {
    encoded = encodeWireMessage(message);
  } catch {
    return false;
  }
  return tunnel.send(message, encoded);
}

/**
 * Sends an error frame inside its 16 KiB wire cap: an oversized `message` or
 * `details` is clipped to the largest shape that still encodes, so the peer
 * learns the machine code instead of the tunnel dying on the encode.
 */
function sendErrorFrame(
  tunnel: Tunnel,
  fields: {
    opId: number | null;
    code: string;
    message: string;
    retryable: boolean;
    details?: unknown;
  },
): boolean {
  const frame = encodeCappedErrorFrame(fields);
  if (frame === null) return false;
  return tunnel.send(frame.message, frame.encoded);
}

export function createHubServer(options: HubServerOptions): HubServer {
  const { listener, auth, ops, notify } = options;
  const slotPolicy = options.slotPolicy ?? "evict-old";
  const rejectRetryAfterMs = options.rejectRetryAfterMs ?? DEFAULT_REJECT_RETRY_AFTER_MS;
  const handshakeTimeoutMs = options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
  // T3: one bound per pre-admission phase — resolvePeer gets its own
  // deadline (it runs before any tunnel exists, so the handshake timer
  // cannot cover it), and the handshake timer takes over from there.
  const resolvePeerTimeoutMs = options.resolvePeerTimeoutMs ?? handshakeTimeoutMs;
  const ephemeralOps = options.ephemeralOps ?? [];

  let binding: { close(): Promise<void> } | null = null;
  let listenPromise: Promise<void> | null = null;
  let closed = false;
  let closePromise: Promise<void> | null = null;

  /** The registry: at most one admitted tunnel per exclave. */
  const admitted = new Map<ExclaveId, Tunnel>();
  /** Every live connection, handshaking or admitted. */
  const connections = new Set<Tunnel>();
  /**
   * Per-connection protocol phase. The read loop owns it; `drain()` flips it
   * from outside the loop, which is why it lives here instead of inside it.
   */
  const phases = new Map<Tunnel, { phase: ProtocolPhase }>();
  /**
   * Per-tunnel monotonic `eventId` for `sendEvent`. A WeakMap so the counter
   * dies with the tunnel: a fresh connection after reconnect/eviction starts
   * its ids at 1, and superseded tunnels need no explicit cleanup.
   */
  const eventSeqByTunnel = new WeakMap<Tunnel, number>();
  /** Safety net for a peer that never answers DRAIN. */
  const drainTimers = new Map<Tunnel, ReturnType<typeof setTimeout>>();

  // ---------------------------------------------------------------------------
  // Lifecycle
  // ---------------------------------------------------------------------------

  function listen(): Promise<void> {
    if (listenPromise !== null) return listenPromise;
    if (closed) return Promise.reject(new Error("hub server is closed"));
    listenPromise = (async () => {
      const bound = await listener.listen(handleAccepted);
      if (closed) {
        // The shutdown raced the listen: do not leak a live binding.
        await bound.close();
        return;
      }
      binding = bound;
    })();
    return listenPromise;
  }

  function close(code: TunnelCloseCode = 1001, reason = "server shutdown"): Promise<void> {
    if (closePromise === null) {
      closePromise = (async () => {
        closed = true;
        // Close the live tunnels first: each one writes its BYE before the
        // listener stops, so a graceful shutdown reaches the peers instead of
        // a bare FIN/terminate. New accepts are already rejected by `closed`.
        const tunnels = [...connections];
        for (const tunnel of tunnels) {
          try {
            tunnel.close(code, reason);
          } catch {
            // A tunnel that throws on close must not stall the shutdown.
          }
        }
        await Promise.allSettled(tunnels.map((tunnel) => tunnel.closed));

        const bound = binding;
        binding = null;
        if (bound !== null) {
          try {
            await bound.close();
          } catch {
            // A listener that fails to close must not stall the shutdown.
          }
        }
        admitted.clear();
      })();
    }
    return closePromise;
  }

  // ---------------------------------------------------------------------------
  // Acceptance
  // ---------------------------------------------------------------------------

  async function handleAccepted(accepted: AcceptedSocket): Promise<void> {
    const { socket, peer } = accepted;
    if (closed) {
      // A late accept after the shutdown: nothing to admit.
      socket.terminate();
      return;
    }
    let resolved:
      | { ok: true; exclaveId: ExclaveId | null }
      | { ok: false; code: TunnelCloseCode; reason: string };
    // T3: resolvePeer is bounded — a port that never settles must not hold
    // the accepted socket open forever. The late resolution of a timed-out
    // call is harmless: its promise handlers are already detached.
    let resolveTimer: ReturnType<typeof setTimeout> | undefined;
    try {
      resolved = await new Promise<typeof resolved>((resolve, reject) => {
        resolveTimer = setTimeout(
          () => reject(new Error("identity resolution timeout")),
          resolvePeerTimeoutMs,
        );
        resolveTimer.unref?.();
        auth.resolvePeer(peer).then(resolve, reject);
      });
    } catch (error) {
      rejectSocket(
        socket,
        1011,
        error instanceof Error && error.message === "identity resolution timeout"
          ? "identity resolution timeout"
          : "identity resolution failed",
      );
      return;
    } finally {
      if (resolveTimer !== undefined) clearTimeout(resolveTimer);
    }
    if (!resolved.ok) {
      rejectSocket(socket, resolved.code, resolved.reason);
      return;
    }
    if (closed) {
      // The shutdown raced identity resolution: do not create a tunnel that
      // the close snapshot has already missed.
      socket.terminate();
      return;
    }
    const exclaveId = resolved.exclaveId;
    if (exclaveId === null && auth.onEnroll === undefined) {
      // Unknown certificate without an enrollment path: zero-state close.
      rejectSocket(socket, 4401, "enrollment not supported");
      return;
    }
    let handle: ReturnType<typeof createTunnel>;
    try {
      handle = createTunnel({
        socket,
        closeTimeoutMs: options.closeTimeoutMs,
        deadWindowMs: options.deadWindowMs,
        heartbeatMs: options.heartbeatMs,
        inboundQueueBytes: options.inboundQueueBytes,
        writer: options.writer,
      });
      accepted.attach(handle.hooks);
    } catch {
      socket.terminate();
      return;
    }
    connections.add(handle.tunnel);
    // T3: a serve() defect must not surface as an unhandled rejection —
    // close the tunnel hard; cleanup fires the notify ports exactly once.
    void serve(handle.tunnel, peer, exclaveId).catch(() => {
      try {
        handle.tunnel.close(1011, "serve failure", { hard: true });
      } catch {
        // The tunnel is already gone.
      }
    });
  }

  // ---------------------------------------------------------------------------
  // One connection: handshake, phase enforcement, dispatch
  // ---------------------------------------------------------------------------

  async function serve(
    tunnel: Tunnel,
    peer: PeerIdentity,
    exclaveId: ExclaveId | null,
  ): Promise<void> {
    const phaseState: { phase: ProtocolPhase } = { phase: "handshaking" };
    phases.set(tunnel, phaseState);
    const enrollOnly = exclaveId === null;

    let welcomeSent = false;
    /** Replaced by `welcome.limits.maxInflight` when the welcome is sent. */
    let maxInflight = 1;
    let admittedFlag = false;
    let finished = false;
    let inflight = 0;
    /**
     * Ops accepted in `ready` but not started yet because the inflight window
     * is full. They are dispatched by `kickDispatcher`, independently of the
     * read loop, so acks and renewals behind them are not blocked.
     */
    const opQueue: Op[] = [];
    /**
     * T17: opIds accepted (queued or in flight) but not yet settled. A
     * duplicate in-flight opId is rejected at receive — two handlers
     * answering the same opId would miscorrelate on the peer. The domain
     * ports keep the authoritative per-invocation registry; this set is
     * the kernel's first-line filter.
     */
    const acceptedOpIds = new Set<number>();
    /**
     * Review follow-up (T21): opIds cancelled after acceptance but before
     * the handler ran — shifted off the queue with the `onOp` microtask
     * still pending. The dispatcher checks this set so a cancelled op never
     * reaches a handler; entries clear when the op settles. (Ops still
     * sitting in `opQueue` are spliced out directly at the cancel.)
     */
    const cancelledOpIds = new Set<number>();
    let dispatching = false;
    /** Set once the peer answers DRAIN; the close then waits for every accepted op. */
    let drainAcked = false;

    const handshakeTimer = setTimeout(() => {
      if (phaseState.phase === "handshaking") {
        // Graceful: the peer should see the 4408 rather than a bare FIN.
        tunnel.close(4408, "handshake timeout");
      }
    }, handshakeTimeoutMs);

    /**
     * Slot admission: at most one admitted tunnel per exclave, with the
     * configured slot policy. Returns false when the new tunnel must lose the
     * slot (reject-new) or the READY write failed; the caller then ends the
     * read loop.
     *
     * The READY write is the commit point: the slot, the phase flip and the
     * `onAdmitted` notification happen only after it succeeds. A failed write
     * means the peer never saw READY, so the tunnel must not hold the slot
     * and the domain must not commit staged handshake state — `cleanup`
     * fires `onAdmissionFailed` for that.
     */
    function admit(id: ExclaveId, ready: Ready): boolean {
      // The tunnel may have died while the attest decision was pending: a dead
      // tunnel must not take the slot (an eternal zombie session row), and an
      // `onAdmitted` without a following `onClosed` would tell the same lie.
      if (finished || tunnel.state !== "open") return false;
      const old = admitted.get(id);
      if (old !== undefined) {
        let decision: "evict-old" | "reject-new";
        try {
          decision = typeof slotPolicy === "function" ? slotPolicy(id, old) : slotPolicy;
        } catch {
          tunnel.close(1011, "slot policy failed", { hard: true });
          return false;
        }
        if (decision === "reject-new") {
          tunnel.close(4409, "session_conflict", { retryAfterMs: rejectRetryAfterMs });
          notifyQuietly(() => notify?.onConflict?.(id, old, tunnel, peer));
          return false;
        }
        // Evict-old: the READY write is the commit point. Only displace the
        // live tunnel once the newcomer's READY is on the wire — a dead
        // socket must not kill a healthy session.
        if (!sendFrame(tunnel, ready)) {
          tunnel.close(1011, "ready write failed", { hard: true });
          return false;
        }
        admitted.set(id, tunnel);
        old.close(4410, "superseded");
        notifyQuietly(() => notify?.onEvicted?.(id, old, tunnel));
      } else {
        if (!sendFrame(tunnel, ready)) {
          tunnel.close(1011, "ready write failed", { hard: true });
          return false;
        }
        admitted.set(id, tunnel);
      }
      admittedFlag = true;
      clearTimeout(handshakeTimer);
      phaseState.phase = "ready";
      notifyQuietly(() => notify?.onAdmitted?.(id, tunnel, ready, peer));
      return true;
    }

    /**
     * Starts queued ops while the inflight window has room; each completion
     * re-kicks the dispatcher. This runs outside the read loop, so a slow op
     * never blocks acks, renewals or a drain ack.
     */
    function kickDispatcher(id: ExclaveId): void {
      if (dispatching) return;
      dispatching = true;
      try {
        while (!finished && inflight < maxInflight && opQueue.length > 0) {
          const op = opQueue.shift();
          if (op === undefined) break;
          inflight++;
          void Promise.resolve()
            .then(() => {
              // Review follow-up (T21): a cancel that landed after the shift
              // but before this microtask ran must still keep the op away
              // from the handler — the port has no invocation to claim yet,
              // so the kernel answers the cancel itself.
              if (cancelledOpIds.has(op.opId)) {
                sendErrorFrame(tunnel, {
                  opId: op.opId,
                  code: "cancelled",
                  message: "Operation cancelled.",
                  retryable: false,
                });
                return;
              }
              return ops.onOp(id, tunnel, op);
            })
            .catch(() => {
              tunnel.close(1011, "port failure", { hard: true });
            })
            .finally(() => {
              inflight--;
              acceptedOpIds.delete(op.opId);
              cancelledOpIds.delete(op.opId);
              closeIfDrained();
              kickDispatcher(id);
            });
        }
      } finally {
        dispatching = false;
      }
    }

    /**
     * Closes the tunnel once the peer answered DRAIN and every op accepted
     * before the drain has settled, so no RESULT is lost. The drain deadline
     * timer stays armed as the safety net for a hung op; `cleanup` defuses it.
     */
    function closeIfDrained(): void {
      if (!drainAcked || inflight > 0 || opQueue.length > 0) return;
      tunnel.close(1000, "drained");
    }

    /** Runs exactly once, when the tunnel reaches its terminal close. */
    function cleanup(info: TunnelCloseInfo): void {
      if (finished) return;
      finished = true;
      connections.delete(tunnel);
      phases.delete(tunnel);
      clearTimeout(handshakeTimer);
      opQueue.length = 0;
      const drainTimer = drainTimers.get(tunnel);
      if (drainTimer !== undefined) {
        clearTimeout(drainTimer);
        drainTimers.delete(tunnel);
      }
      if (exclaveId !== null) {
        if (admittedFlag) {
          if (admitted.get(exclaveId) === tunnel) admitted.delete(exclaveId);
          notifyQuietly(() => notify?.onClosed?.(exclaveId, tunnel, info));
        } else {
          // The tunnel resolved an identity but never reached admission
          // (handshake timeout, phase violation, rejected attest, failed
          // READY write, ephemeral op path): the domain discards any staged
          // handshake state here instead of committing it.
          notifyQuietly(() => notify?.onAdmissionFailed?.(exclaveId, tunnel, peer));
        }
      }
    }

    void tunnel.closed.then(cleanup);

    tunnel.start();

    readLoop: for await (const msg of tunnel.listen()) {
      if (enrollOnly && msg.type !== MESSAGE_TYPE.ENROLL) {
        tunnel.close(1002, "enroll_only");
        break;
      }
      if (msg.type === MESSAGE_TYPE.ENROLL) {
        // ENROLL is the pre-hello alternative branch: handshaking only.
        if (phaseState.phase !== "handshaking") {
          closePhaseViolation(tunnel, msg.type, phaseState.phase);
          break;
        }
        // The enroll-only connection (the check above rejected everything
        // else) resolves its enrollment and closes; it is never admitted.
        const onEnroll = auth.onEnroll;
        if (!enrollOnly || onEnroll === undefined) {
          tunnel.close(1002, "enroll_unexpected");
          break;
        }
        let result: EnrollDecision;
        try {
          result = await onEnroll(peer, msg);
        } catch {
          tunnel.close(1011, "port failure", { hard: true });
          break;
        }
        if (result.ok) {
          if (!sendFrame(tunnel, result.result)) {
            tunnel.close(1011, "enroll result write failed", { hard: true });
            break;
          }
          tunnel.close(1000, "enrolled");
        } else {
          // Best-effort error frame (clipped to its wire cap); the BYE
          // carries the refusal code either way.
          sendErrorFrame(tunnel, {
            opId: null,
            code: result.errorCode,
            message: result.reason,
            retryable: false,
          });
          tunnel.close(4401, result.reason);
        }
        break;
      }
      if (exclaveId === null) {
        // Unreachable: an enroll-only connection only ever sees ENROLL, which
        // was handled above. The narrowing keeps the switch null-free.
        tunnel.close(1002, "enroll_only");
        break;
      }

      switch (msg.type) {
        case MESSAGE_TYPE.HELLO: {
          // Handshaking only: a hello after admission is a phase violation.
          if (phaseState.phase !== "handshaking") {
            closePhaseViolation(tunnel, msg.type, phaseState.phase);
            break readLoop;
          }
          if (welcomeSent) {
            // One hello per connection: a second one would restart the
            // handshake on a tunnel that already answered it.
            tunnel.close(1002, "hello_after_welcome");
            break readLoop;
          }
          let result: HelloDecision;
          try {
            result = await auth.onHello(exclaveId, msg, tunnel);
          } catch {
            tunnel.close(1011, "port failure", { hard: true });
            break readLoop;
          }
          // A tunnel that died while the port was deciding needs no welcome
          // (nor refusal): nothing is left to admit it into.
          if (finished || tunnel.state !== "open") break readLoop;
          if (result.ok) {
            welcomeSent = true;
            maxInflight = result.welcome.limits.maxInflight;
            if (!sendFrame(tunnel, result.welcome)) {
              tunnel.close(1011, "welcome write failed", { hard: true });
              break readLoop;
            }
            // The negotiated heartbeat reaches the kernel only once the
            // WELCOME is on the wire: a failed write must leave the fallback
            // timers alone. The auth port is host code and its welcome is not
            // schema-validated on this side (encoding checks size only), so
            // an invalid timing closes the tunnel instead of escaping the
            // read loop as an unhandled rejection.
            try {
              tunnel.reconfigureTiming({
                heartbeatMs: result.welcome.heartbeatMs,
                deadWindowMs: deriveDeadWindowMs(result.welcome.heartbeatMs, options.deadWindowMs),
              });
            } catch {
              tunnel.close(1011, "invalid welcome timing", { hard: true });
              break readLoop;
            }
          } else {
            sendErrorFrame(tunnel, {
              opId: null,
              code: result.errorCode,
              message: result.reason,
              retryable: result.retryable ?? result.retryAfterMs !== undefined,
            });
            tunnel.close(result.code, result.reason, { retryAfterMs: result.retryAfterMs });
            break readLoop;
          }
          break;
        }
        case MESSAGE_TYPE.ATTEST: {
          // Handshaking only, and only after the welcome: the attest answers it.
          if (phaseState.phase !== "handshaking") {
            closePhaseViolation(tunnel, msg.type, phaseState.phase);
            break readLoop;
          }
          if (!welcomeSent) {
            tunnel.close(1002, "attest_before_welcome");
            break readLoop;
          }
          let result: AttestDecision;
          try {
            result = await auth.onAttest(exclaveId, msg, tunnel);
          } catch {
            tunnel.close(1011, "port failure", { hard: true });
            break readLoop;
          }
          if (result.ok) {
            if (!admit(exclaveId, result.ready)) break readLoop;
          } else {
            // Same shape as an onHello refusal: the exclave learns a machine
            // code before the BYE, even though onAttest has no errorCode.
            sendErrorFrame(tunnel, {
              opId: null,
              code: "attest_rejected",
              message: result.reason,
              retryable: result.retryable ?? result.retryAfterMs !== undefined,
            });
            tunnel.close(result.code, result.reason, { retryAfterMs: result.retryAfterMs });
            break readLoop;
          }
          break;
        }
        case MESSAGE_TYPE.OP: {
          if (phaseState.phase === "handshaking") {
            // The ephemeral path: a whitelisted first-frame op is dispatched once,
            // outside the session slot; any other pre-HELLO op stays a phase violation.
            if (!welcomeSent && ephemeralOps.includes(msg.method)) {
              const onEphemeralOp = ops.onEphemeralOp;
              if (onEphemeralOp === undefined) {
                // Host misconfiguration: whitelisted but the ops port cannot serve it.
                tunnel.close(1011, "ephemeral op unsupported", { hard: true });
                break readLoop;
              }
              // The handshake deadline no longer applies (the op may outlive
              // it); the kernel's dead window stays the backstop.
              clearTimeout(handshakeTimer);
              // T3: the read loop waits for the ephemeral op's ANSWER before
              // it breaks — breaking first let the loop (and the connection's
              // phase bookkeeping) run ahead of the one answer the peer is
              // blocked on. One op per connection: frames behind it are
              // never read, exactly as before.
              try {
                await onEphemeralOp(exclaveId, tunnel, msg);
              } catch {
                tunnel.close(1011, "port failure", { hard: true });
                break readLoop;
              }
              // One op, one answer, then a clean close (a dead tunnel needs
              // no second close).
              if (tunnel.state === "open") {
                tunnel.close(1000, "ephemeral op complete");
              }
              break readLoop;
            }
            // Ready/draining only: any other op before admission is a phase
            // violation.
            closePhaseViolation(tunnel, msg.type, phaseState.phase);
            break readLoop;
          }
          if (phaseState.phase === "draining") {
            sendErrorFrame(tunnel, {
              opId: msg.opId,
              code: "draining",
              message: "tunnel is draining",
              retryable: true,
            });
            continue readLoop;
          }
          // Bounded queue: a peer faster than a slow port must not grow the
          // queue without limit. `maxInflight` is already the welcome value
          // here (an OP cannot arrive before READY). A free slot dispatches
          // immediately, so `maxQueuedOps: 0` means "never queue", not
          // "reject everything".
          const queuedOpLimit = options.maxQueuedOps ?? Math.max(16, maxInflight * 4);
          if (inflight >= maxInflight && opQueue.length >= queuedOpLimit) {
            sendErrorFrame(tunnel, {
              opId: msg.opId,
              code: "overloaded",
              message: "op queue is full",
              retryable: true,
            });
            continue readLoop;
          }
          // Queue and return to reading immediately: acks and renewals behind
          // this op must not wait for a slot. The dispatcher respects the
          // inflight window and the accepted-in-ready rule: an op that arrived
          // before the drain still runs even if the phase flipped meanwhile.
          // T17: a duplicate in-flight opId is rejected here, before it
          // takes a queue slot — the peer gets one structured error
          // instead of two answers racing on the same opId.
          if (acceptedOpIds.has(msg.opId)) {
            sendErrorFrame(tunnel, {
              opId: msg.opId,
              code: "bad_request",
              message: "duplicate in-flight opId",
              retryable: false,
            });
            continue readLoop;
          }
          acceptedOpIds.add(msg.opId);
          opQueue.push(msg);
          kickDispatcher(exclaveId);
          break;
        }
        case MESSAGE_TYPE.OP_CANCEL: {
          // T21: ready/draining only — a cancel references an accepted op,
          // which exists only after admission. An unwired port ignores the
          // frame (capability-gated peers never send it to a host that
          // cannot serve it).
          if (phaseState.phase === "handshaking") {
            closePhaseViolation(tunnel, msg.type, phaseState.phase);
            break readLoop;
          }
          const onOpCancel = ops.onOpCancel;
          if (onOpCancel === undefined) break;
          // Review follow-up (T21): a cancel for an op still sitting in the
          // queue never reached the port, so its invocation registry cannot
          // see the cancel — splice the op out here so it never reaches a
          // handler when a slot opens, and answer it exactly once.
          const queuedIndex = opQueue.findIndex((op) => op.opId === msg.opId);
          if (queuedIndex !== -1) {
            opQueue.splice(queuedIndex, 1);
            acceptedOpIds.delete(msg.opId);
            sendErrorFrame(tunnel, {
              opId: msg.opId,
              code: "cancelled",
              message: "Operation cancelled.",
              retryable: false,
            });
            closeIfDrained();
          } else if (acceptedOpIds.has(msg.opId)) {
            // In flight, or shifted with the onOp microtask still pending:
            // remember the cancel so the dispatcher skips the handler; the
            // port answers in-flight invocations itself.
            cancelledOpIds.add(msg.opId);
          }
          try {
            onOpCancel(exclaveId, msg);
          } catch {
            tunnel.close(1011, "port failure", { hard: true });
            break readLoop;
          }
          break;
        }
        case MESSAGE_TYPE.EVENT_ACK: {
          // Ready/draining only: acks exist once the tunnel is admitted.
          if (phaseState.phase === "handshaking") {
            closePhaseViolation(tunnel, msg.type, phaseState.phase);
            break readLoop;
          }
          try {
            ops.onEventAck?.(exclaveId, msg);
          } catch {
            tunnel.close(1011, "port failure", { hard: true });
            break readLoop;
          }
          break;
        }
        case MESSAGE_TYPE.DRAIN_ACK: {
          // Ready/draining only, and an ack is only meaningful after this hub
          // sent DRAIN; accepting it in ready would let a peer close a healthy
          // tunnel.
          if (phaseState.phase === "handshaking") {
            closePhaseViolation(tunnel, msg.type, phaseState.phase);
            break readLoop;
          }
          if (phaseState.phase !== "draining") {
            tunnel.close(1002, "drain_ack_unexpected");
            break readLoop;
          }
          try {
            ops.onDrainAck?.(exclaveId, msg);
          } catch {
            tunnel.close(1011, "port failure", { hard: true });
            break readLoop;
          }
          // The drain timer stays armed as the safety net for a hung op.
          // The close itself is deferred until every op accepted before the
          // drain has settled (their RESULTs must not be lost): keep reading,
          // and the loop ends once `closeIfDrained` closes the tunnel.
          drainAcked = true;
          closeIfDrained();
          break;
        }
        case MESSAGE_TYPE.RENEW: {
          // Ready/draining only: a renewal needs an admitted tunnel to renew.
          if (phaseState.phase === "handshaking") {
            closePhaseViolation(tunnel, msg.type, phaseState.phase);
            break readLoop;
          }
          if (phaseState.phase === "draining") {
            sendErrorFrame(tunnel, {
              opId: null,
              code: "draining",
              message: "tunnel is draining",
              retryable: true,
            });
            continue readLoop;
          }
          const onRenew = auth.onRenew;
          if (onRenew === undefined) {
            sendErrorFrame(tunnel, {
              opId: null,
              code: "renew_unsupported",
              message: "renew not supported",
              retryable: false,
            });
            continue readLoop;
          }
          let result: RenewDecision;
          try {
            result = await onRenew(exclaveId, msg);
          } catch {
            tunnel.close(1011, "port failure", { hard: true });
            break readLoop;
          }
          if (result.ok) {
            if (!sendFrame(tunnel, result.certNext)) {
              tunnel.close(1011, "cert_next write failed", { hard: true });
              break readLoop;
            }
          } else {
            sendErrorFrame(tunnel, {
              opId: null,
              code: result.errorCode,
              message: result.reason,
              retryable: false,
            });
          }
          break;
        }
        default:
          // Hub-to-exclave shapes (RESULT, EVENT, WELCOME, ...) never arrive
          // on this side; this is the bug guard for anything else.
          closePhaseViolation(tunnel, msg.type, phaseState.phase);
          break readLoop;
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Server surface
  // ---------------------------------------------------------------------------

  function drain(exclaveId: ExclaveId, drainMessage: Omit<Drain, "type">): boolean {
    const tunnel = admitted.get(exclaveId);
    if (tunnel === undefined) return false;
    const phaseState = phases.get(tunnel);
    // Drain is a one-way trip: only a ready tunnel can start it.
    if (phaseState === undefined || phaseState.phase !== "ready") return false;
    if (!sendFrame(tunnel, Drain.build(drainMessage))) return false;
    phaseState.phase = "draining";
    // A peer that keeps the socket alive but never acks must not hold the slot
    // forever; the deadline is the same one the exclave was given.
    drainTimers.set(
      tunnel,
      setTimeout(() => {
        tunnel.close(1000, "drain deadline", { hard: true });
      }, drainMessage.deadlineMs),
    );
    return true;
  }

  function getTunnel(exclaveId: ExclaveId): Tunnel | undefined {
    return admitted.get(exclaveId);
  }

  function sendEvent(
    exclaveId: ExclaveId,
    event: { kind: string; payload: unknown },
  ): number | null {
    const tunnel = admitted.get(exclaveId);
    if (tunnel === undefined) return null;
    const phaseState = phases.get(tunnel);
    // Eligibility matrix: events travel in `ready` and `draining` (a future
    // `sudo.revoke` must reach a draining peer too), never in `handshaking`.
    if (phaseState === undefined) return null;
    if (phaseState.phase !== "ready" && phaseState.phase !== "draining") return null;
    // 1..MAX_OP_ID, wrapping to 1 — the same window op ids share. The counter
    // advances only with a delivered event: a failed write allocates nothing.
    const prev = eventSeqByTunnel.get(tunnel) ?? 0;
    const eventId = prev >= MAX_OP_ID ? 1 : prev + 1;
    // Callers must keep payloads compact: an oversized body fails the
    // pre-encode here and the caller gets null — the kernel never sees an
    // unencodable frame, so a healthy tunnel is not hard-closed (1011) over
    // one oversized event (the 8 KiB `Event` cap).
    if (!sendFrame(tunnel, Event.build({ eventId, kind: event.kind, payload: event.payload }))) {
      return null;
    }
    eventSeqByTunnel.set(tunnel, eventId);
    return eventId;
  }

  return {
    tunnels: admitted,
    getTunnel,
    drain,
    sendEvent,
    listen,
    close,
  };
}
