/**
 * HITP Phase 1 PR 4: the operator live-view relay.
 *
 * One relay instance owns every live browser session's capture loop and
 * subscriber fan-out. The WS transport (live-transport.ts) authenticates
 * sockets and hands them here as {@link LiveSubscriber}s; this module is
 * transport-agnostic (no Bun socket types) so the pacing/backpressure/input
 * rules are unit-testable with fakes.
 *
 * Capture (per session, single-flight — one in-flight navigator live-frame
 * call at a time):
 * - adaptive FPS: 5 fps while a takeover is active and its controller is
 *   subscribed and visible; 1 fps while any subscriber is visible; 0 (the
 *   loop pauses) when there are no subscribers or every subscriber is
 *   hidden;
 * - SHA-256 dedup: the request carries the session's last digest when every
 *   visible subscriber already holds it, so an unchanged page costs no pixel
 *   bytes; a subscriber that joined late (or fell behind) forces one full
 *   frame;
 * - suppressed answers fan out as `frame_suppressed` control frames with
 *   ZERO pixel bytes.
 *
 * Fan-out (per session): at most 1 controller + 2 viewers. Credit-based
 * backpressure: at most ONE unacked outbound frame (binary or
 * frame_suppressed) in flight per subscriber; `frame_ack` returns the
 * credit; while the credit is spent, newer frames are DROPPED for that
 * subscriber (latest-frame-wins) — the capture loop keeps running for the
 * others. A per-subscriber digest dedup skips re-sending pixels the
 * subscriber already holds.
 *
 * Input (controller only, lease-checked against the live takeover state):
 * a 20 Hz token bucket with latest-wins coalescing of mouse_move and wheel;
 * discrete events (clicks, keys, text) queue FIFO. Every dispatched event
 * goes to the navigator's operator-input endpoint and refreshes the takeover
 * idle timer through BrowserService.recordTakeoverInput. A refused
 * browser-chrome combo answers a structured `shortcut_blocked` error frame —
 * the channel never crashes. Keys, coordinates and typed text are never
 * logged.
 *
 * Controller disconnect starts the takeover disconnect grace
 * (BrowserService.startTakeoverDisconnectGrace); the same operator
 * reconnecting with the matching lease resumes it
 * (BrowserService.resumeTakeoverDisconnect) and becomes the controller
 * again. Takeover transitions push `takeover_state` to every subscriber; a
 * ended takeover demotes the controller to a viewer (viewers keep watching
 * while the session lives). Session close/termination closes every live
 * socket.
 */

import {
  encodeLiveFrame,
  LIVE_FRAME_DEFAULT_QUALITY,
  type OperatorInputDto,
} from "@muzzle/protocol/browser-dto";
import { BROWSER_ERROR_MESSAGES } from "./error-catalog";
import { type NavigatorClient, NavigatorError } from "./navigator-client";
import type { BrowserService, BrowserSession, BrowserTakeoverAdminProjection } from "./service";

/**
 * Browser-live WS close codes — LOCAL to the operator live-view channel,
 * deliberately NOT part of `@muzzle/wire` WIRE_CLOSE_CODES (the exclave
 * tunnel vocabulary; the numeric overlap of 4401 with a tunnel code is
 * intentional and harmless — the channels never share a socket).
 */
export const LIVE_WS_CLOSE_AUTH_FAILED = 4001;
export const LIVE_WS_CLOSE_SUBSCRIBER_CAP = 4002;
export const LIVE_WS_CLOSE_SESSION_LIFECYCLE = 4401;
export const LIVE_WS_CLOSE_SESSION_CLOSED = 4004;

/** Fan-out caps (plan §C.3): one controller + up to two view-only viewers. */
export const LIVE_RELAY_MAX_VIEWERS = 2;

/** The input token bucket: at most 20 dispatched events per second. */
export const LIVE_RELAY_INPUT_RATE_PER_SEC = 20;

/** The discrete-input queue bound (overflow drops the OLDEST event). */
const LIVE_RELAY_DISCRETE_QUEUE_CAP = 64;

/** A failed outbound frame closes the channel honestly (never a zombie). */
const LIVE_WS_CLOSE_SEND_FAILED = 1011;

/** The default pacing timings (tests override through LiveRelayDeps.timings). */
export interface LiveRelayTimings {
  /** 5 fps while a takeover controller is active and visible. */
  activeFrameMs: number;
  /** 1 fps while any subscriber is visible but no controller is active. */
  idleFrameMs: number;
  /** The input flush tick (20 Hz bucket spend). */
  inputFlushMs: number;
  /** The navigator live-frame call deadline. */
  liveFrameTimeoutMs: number;
}

export const LIVE_RELAY_TIMINGS: LiveRelayTimings = {
  activeFrameMs: 200,
  idleFrameMs: 1000,
  inputFlushMs: 50,
  liveFrameTimeoutMs: 10_000,
};

/**
 * The transport-agnostic subscriber port. The WS transport implements it over
 * a Bun socket; tests implement it with recording fakes. `sendBinary` false
 * means the frame did not go out whole (gone socket or full send window) —
 * the relay closes the channel honestly instead of streaming into a void.
 */
export interface LiveSubscriber {
  /** Stable correlation id (minted by the transport per socket). */
  readonly id: string;
  /** The operator identity this subscriber authenticated as. */
  readonly operator: string;
  sendJson(payload: unknown): boolean;
  sendBinary(frame: Uint8Array): boolean;
  close(code: number, reason: string): void;
}

export type LiveRole = "controller" | "viewer";

export interface LiveSubscribeAnswer {
  ok: true;
  role: LiveRole;
  takeover: BrowserTakeoverAdminProjection | null;
  /** The last captured frame dimensions, when any (the auth_ok viewport). */
  viewport: { width: number; height: number } | null;
}

export type LiveSubscribeResult =
  | LiveSubscribeAnswer
  | { ok: false; code: "subscriber_cap" | "session_ended" };

interface SubscriberState {
  subscriber: LiveSubscriber;
  role: LiveRole;
  /** The controller's lease id (viewers carry null). */
  leaseId: string | null;
  hidden: boolean;
  /** One unacked outbound frame in flight (binary or frame_suppressed). */
  creditUsed: boolean;
  /** The seq of the frame that consumed the credit. */
  lastSentSeq: number;
  /** The digest of the last frame delivered to THIS subscriber. */
  lastSha256: string | null;
}

interface SessionLiveState {
  sessionId: string;
  subscribers: Map<string, SubscriberState>;
  controllerId: string | null;
  capture: {
    timer: NodeJS.Timeout | null;
    inFlight: boolean;
    seq: number;
    /** The digest of the last frame the navigator captured for this session. */
    lastSha256: string | null;
    width: number | null;
    height: number | null;
    /** A late joiner needs one full frame (the request omits lastSha256). */
    forceFull: boolean;
  };
  input: {
    tokens: number;
    lastRefillAt: number;
    pendingMove: OperatorInputDto | null;
    pendingWheel: OperatorInputDto | null;
    discrete: OperatorInputDto[];
    flushTimer: NodeJS.Timeout | null;
    inFlight: boolean;
    flushAgain: boolean;
  };
}

export interface BrowserLiveRelayDeps {
  navigator: NavigatorClient;
  service: BrowserService;
  /** Metadata-only log sink; defaults to console.log. Never input/pixels. */
  log?: (entry: Record<string, unknown>) => void;
  /** Clock override (tests). */
  now?: () => number;
  /** Timing overrides (tests). */
  timings?: Partial<LiveRelayTimings>;
}

/**
 * The live-view relay. Constructed by the composition root when the browser
 * feature is enabled; the WS transport and the service-lifecycle hook drive
 * it. All timers are unref'd and every public method is defensive — a relay
 * defect must never take down the Hub.
 */
export class BrowserLiveRelay {
  private readonly sessions = new Map<string, SessionLiveState>();
  private readonly navigator: NavigatorClient;
  private readonly service: BrowserService;
  private readonly log: (entry: Record<string, unknown>) => void;
  private readonly now: () => number;
  private readonly timings: LiveRelayTimings;

  constructor(deps: BrowserLiveRelayDeps) {
    this.navigator = deps.navigator;
    this.service = deps.service;
    this.log = deps.log ?? ((entry) => console.log(JSON.stringify(entry)));
    this.now = deps.now ?? (() => Date.now());
    this.timings = { ...LIVE_RELAY_TIMINGS, ...deps.timings };
  }

  // -------------------------------------------------------------------------
  // Subscription lifecycle
  // -------------------------------------------------------------------------

  /**
   * Subscribes one authenticated socket to a session. The role is decided
   * here, after auth: controller when the presented lease id matches the
   * live active takeover AND the takeover's claimedBy matches the
   * subscriber's operator (a reconnecting controller resumes the disconnect
   * grace); viewer otherwise. The caps (1 controller + 2 viewers) are
   * enforced before any state mutates.
   */
  subscribe(
    sessionId: string,
    subscriber: LiveSubscriber,
    opts: { leaseId?: string } = {},
  ): LiveSubscribeResult {
    if (!this.service.isSessionActive(sessionId)) {
      return { ok: false, code: "session_ended" };
    }
    const state = this.sessionState(sessionId);
    const takeover = this.service.getTakeover(sessionId);
    const leaseId = opts.leaseId ?? null;
    const isController =
      takeover !== null &&
      takeover.status === "active" &&
      leaseId !== null &&
      takeover.leaseId === leaseId &&
      takeover.claimedBy === subscriber.operator;

    if (isController) {
      if (state.controllerId !== null && state.controllerId !== subscriber.id) {
        return { ok: false, code: "subscriber_cap" };
      }
    } else {
      const viewers = [...state.subscribers.values()].filter((s) => s.role === "viewer").length;
      if (viewers >= LIVE_RELAY_MAX_VIEWERS) {
        return { ok: false, code: "subscriber_cap" };
      }
    }

    const entry: SubscriberState = {
      subscriber,
      role: isController ? "controller" : "viewer",
      leaseId: isController ? leaseId : null,
      hidden: false,
      creditUsed: false,
      lastSentSeq: 0,
      lastSha256: null,
    };
    state.subscribers.set(subscriber.id, entry);
    if (isController) {
      state.controllerId = subscriber.id;
      // The service's controller-socket correlation field (PR 3 placeholder,
      // PR 4 owner).
      takeover.controllerSocketId = subscriber.id;
      // A reconnecting controller resumes the disconnect grace.
      if (takeover.disconnectGraceUntil !== null && leaseId !== null) {
        this.service.resumeTakeoverDisconnect(leaseId);
      }
    }
    // A late joiner has no frame yet: force one full capture.
    state.capture.forceFull = true;
    this.scheduleCapture(state);
    return {
      ok: true,
      role: entry.role,
      takeover: this.service.takeoverProjectionFor(sessionId),
      viewport: this.viewport(sessionId),
    };
  }

  /**
   * Removes one subscriber. A controller disconnect starts the takeover
   * disconnect grace (the lease expires unless the same operator resumes it
   * within the grace window). The capture loop pauses when no subscribers
   * remain.
   */
  unsubscribe(sessionId: string, subscriberId: string): void {
    const state = this.sessions.get(sessionId);
    if (state === undefined) return;
    const entry = state.subscribers.get(subscriberId);
    if (entry === undefined) return;
    state.subscribers.delete(subscriberId);
    if (state.controllerId === subscriberId) {
      state.controllerId = null;
      const takeover = this.service.getTakeover(sessionId);
      if (takeover !== null) takeover.controllerSocketId = null;
      if (entry.leaseId !== null) {
        this.service.startTakeoverDisconnectGrace(entry.leaseId);
      }
    }
    if (state.subscribers.size === 0) {
      this.destroySession(state);
      return;
    }
    this.scheduleCapture(state);
  }

  /** The number of live subscribers of one session (the sessions-list viewerCount). */
  viewerCount(sessionId: string): number {
    return this.sessions.get(sessionId)?.subscribers.size ?? 0;
  }

  /** The last captured frame dimensions of one session, when any. */
  viewport(sessionId: string): { width: number; height: number } | null {
    const capture = this.sessions.get(sessionId)?.capture;
    if (capture === undefined || capture.width === null || capture.height === null) return null;
    return { width: capture.width, height: capture.height };
  }

  // -------------------------------------------------------------------------
  // Control plane (from the transport)
  // -------------------------------------------------------------------------

  /**
   * `frame_ack`: returns the subscriber's credit when the ack covers the
   * frame that consumed it. Stale acks (older seq) are ignored.
   */
  ack(sessionId: string, subscriberId: string, seq: number): void {
    const entry = this.sessions.get(sessionId)?.subscribers.get(subscriberId);
    if (entry === undefined) return;
    if (seq >= entry.lastSentSeq) entry.creditUsed = false;
  }

  /** `visibility`: hidden subscribers receive nothing and cost no captures. */
  setHidden(sessionId: string, subscriberId: string, hidden: boolean): void {
    const state = this.sessions.get(sessionId);
    const entry = state?.subscribers.get(subscriberId);
    if (state === undefined || entry === undefined) return;
    entry.hidden = hidden;
    this.scheduleCapture(state);
  }

  /**
   * `input`: accepted only from the active controller whose lease matches
   * the live takeover. mouse_move/wheel coalesce latest-wins; discrete
   * events queue FIFO; the 20 Hz token bucket paces every dispatch. Refusals
   * answer structured error frames — the channel never crashes.
   */
  input(sessionId: string, subscriberId: string, leaseId: string, event: OperatorInputDto): void {
    const state = this.sessions.get(sessionId);
    const entry = state?.subscribers.get(subscriberId);
    if (state === undefined || entry === undefined) return;
    if (entry.role !== "controller") {
      this.sendError(entry, "not_controller", "Only the active controller may send input.");
      return;
    }
    const takeover = this.service.getTakeover(sessionId);
    if (
      takeover === null ||
      takeover.status !== "active" ||
      takeover.leaseId !== leaseId ||
      entry.leaseId !== leaseId
    ) {
      this.sendError(entry, "lease_mismatch", "The input lease is not the live active lease.");
      return;
    }
    const input = state.input;
    if (event.action === "mouse_move") {
      input.pendingMove = event;
    } else if (event.action === "wheel") {
      input.pendingWheel = event;
    } else {
      input.discrete.push(event);
      if (input.discrete.length > LIVE_RELAY_DISCRETE_QUEUE_CAP) {
        input.discrete.shift();
      }
    }
    this.scheduleInputFlush(state);
  }

  // -------------------------------------------------------------------------
  // Service-lifecycle hooks (wired by the composition root)
  // -------------------------------------------------------------------------

  /**
   * A takeover transition (requested/claimed/released/expired/cancelled/
   * failed/grace events): pushes `takeover_state` to every subscriber and
   * demotes the controller to a viewer when the takeover ended (viewers keep
   * watching while the session lives). Metadata only.
   */
  handleTakeoverEvent(session: BrowserSession): void {
    const state = this.sessions.get(session.sessionId);
    if (state === undefined) return;
    const projection = this.service.takeoverProjection(session);
    for (const entry of state.subscribers.values()) {
      this.sendJson(entry, { type: "takeover_state", takeover: projection });
    }
    if (projection.status !== "active") {
      // The lease ended: queued input belongs to it and must never dispatch
      // after the takeover is gone (a demoted controller is a viewer now).
      state.input.pendingMove = null;
      state.input.pendingWheel = null;
      state.input.discrete.length = 0;
    }
    if (projection.status !== "active" && state.controllerId !== null) {
      const controller = state.subscribers.get(state.controllerId);
      state.controllerId = null;
      session.takeover.controllerSocketId = null;
      if (controller !== undefined) {
        controller.role = "viewer";
        controller.leaseId = null;
      }
      // Transient 3-viewer note: demoting the controller while two viewers
      // are subscribed briefly yields three viewers — over the subscribe-time
      // cap of two. The cap is enforced at subscribe time only; the extra
      // viewer leaves on its own disconnect, so no eviction happens here.
    }
    this.scheduleCapture(state);
  }

  /**
   * The browser session ended (close/termination): closes every live socket
   * and drops all relay state for the session.
   */
  handleSessionEnded(sessionId: string): void {
    const state = this.sessions.get(sessionId);
    if (state === undefined) return;
    for (const entry of state.subscribers.values()) {
      entry.subscriber.close(LIVE_WS_CLOSE_SESSION_CLOSED, "session_closed");
    }
    this.destroySession(state);
  }

  /** Service shutdown: closes every live socket and clears every timer. */
  stop(): void {
    for (const state of this.sessions.values()) {
      for (const entry of state.subscribers.values()) {
        entry.subscriber.close(1001, "server_shutdown");
      }
      this.destroySession(state);
    }
    this.sessions.clear();
  }

  // -------------------------------------------------------------------------
  // Capture loop
  // -------------------------------------------------------------------------

  private sessionState(sessionId: string): SessionLiveState {
    let state = this.sessions.get(sessionId);
    if (state === undefined) {
      state = {
        sessionId,
        subscribers: new Map(),
        controllerId: null,
        capture: {
          timer: null,
          inFlight: false,
          seq: 0,
          lastSha256: null,
          width: null,
          height: null,
          forceFull: false,
        },
        input: {
          tokens: LIVE_RELAY_INPUT_RATE_PER_SEC,
          lastRefillAt: this.now(),
          pendingMove: null,
          pendingWheel: null,
          discrete: [],
          flushTimer: null,
          inFlight: false,
          flushAgain: false,
        },
      };
      this.sessions.set(sessionId, state);
    }
    return state;
  }

  /** The capture interval for the current subscriber/takeover mix (0 = pause). */
  private captureIntervalMs(state: SessionLiveState): number {
    const visible = [...state.subscribers.values()].filter((s) => !s.hidden);
    if (visible.length === 0) return 0;
    const takeover = this.service.getTakeover(state.sessionId);
    const controller =
      state.controllerId === null ? undefined : state.subscribers.get(state.controllerId);
    if (
      takeover !== null &&
      takeover.status === "active" &&
      controller !== undefined &&
      !controller.hidden
    ) {
      return this.timings.activeFrameMs;
    }
    return this.timings.idleFrameMs;
  }

  private scheduleCapture(state: SessionLiveState): void {
    if (state.capture.timer !== null) {
      clearTimeout(state.capture.timer);
      state.capture.timer = null;
    }
    if (state.capture.inFlight) return; // the in-flight completion reschedules
    const intervalMs = this.captureIntervalMs(state);
    if (intervalMs <= 0) return;
    const timer = setTimeout(() => {
      state.capture.timer = null;
      void this.captureTick(state);
    }, intervalMs);
    timer.unref?.();
    state.capture.timer = timer;
  }

  /**
   * One capture tick: single-flight navigator live-frame call, then fan-out.
   * Every exit path reschedules; errors are logged metadata-only and never
   * propagate.
   */
  private async captureTick(state: SessionLiveState): Promise<void> {
    const capture = state.capture;
    if (capture.inFlight) return;
    if (this.captureIntervalMs(state) <= 0) return;
    if (!this.service.isSessionActive(state.sessionId)) {
      this.handleSessionEnded(state.sessionId);
      return;
    }
    capture.inFlight = true;
    try {
      // Dedup request: omit lastSha256 when any visible subscriber still
      // needs a frame (a late joiner or a credit-blocked laggard), so the
      // navigator returns the full frame once and the fan-out below delivers
      // it to whoever has credit. When everyone is caught up, the digest
      // rides the request and an unchanged page costs zero pixel bytes.
      const needsFull =
        capture.forceFull ||
        [...state.subscribers.values()].some(
          (s) => !s.hidden && s.lastSha256 !== capture.lastSha256,
        );
      const result = await this.navigator.liveFrame(
        state.sessionId,
        {
          quality: LIVE_FRAME_DEFAULT_QUALITY,
          ...(needsFull || capture.lastSha256 === null ? {} : { lastSha256: capture.lastSha256 }),
        },
        { timeoutMs: this.timings.liveFrameTimeoutMs },
      );
      // Re-validate after the await: the session may have closed mid-capture.
      if (!this.service.isSessionActive(state.sessionId)) {
        this.handleSessionEnded(state.sessionId);
        return;
      }
      if (result.kind === "frame") {
        capture.seq += 1;
        capture.lastSha256 = result.sha256;
        capture.width = result.width;
        capture.height = result.height;
        capture.forceFull = false;
        const frame = encodeLiveFrame(
          { seq: capture.seq, width: result.width, height: result.height },
          result.jpeg,
        );
        for (const entry of state.subscribers.values()) {
          if (entry.hidden) continue;
          if (entry.creditUsed) continue; // latest-frame-wins: drop intermediate
          if (entry.lastSha256 === result.sha256) continue; // dedup: no resend
          this.sendBinaryFrame(state, entry, frame, capture.seq, result.sha256);
        }
      } else if (result.kind === "suppressed") {
        // Zero pixel bytes: a control frame carrying the seq and the reason.
        // The redaction overlay REPLACED the pixels every subscriber holds,
        // so the dedup baseline is invalidated here: the session digest, each
        // subscriber's delivered digest and the force-full flag all reset.
        // Without this, the first non-suppressed capture whose pixels match
        // the pre-suppression frame would answer "unchanged" (or be deduped
        // per subscriber) and the client would stay stuck on the overlay.
        capture.lastSha256 = null;
        capture.forceFull = true;
        for (const entry of state.subscribers.values()) {
          entry.lastSha256 = null;
        }
        capture.seq += 1;
        for (const entry of state.subscribers.values()) {
          if (entry.hidden) continue;
          if (entry.creditUsed) continue;
          this.sendCreditControl(
            state,
            entry,
            {
              type: "frame_suppressed",
              seq: capture.seq,
              reason: result.reason,
            },
            capture.seq,
          );
        }
      }
      // "unchanged": every visible subscriber already holds the digest —
      // nothing to send.
    } catch (error) {
      // Metadata only: sessionId + structured code. Never pixels, never the
      // navigator's raw text.
      this.log({
        ts: new Date(this.now()).toISOString(),
        event: "live.capture_failed",
        sessionId: state.sessionId,
        code: error instanceof NavigatorError ? error.code : "unknown",
      });
      if (!this.service.isSessionActive(state.sessionId)) {
        this.handleSessionEnded(state.sessionId);
        return;
      }
    } finally {
      capture.inFlight = false;
    }
    this.scheduleCapture(state);
  }

  /**
   * Sends one binary frame to a subscriber, consuming its credit. A failed
   * send closes the channel honestly and unsubscribes it.
   */
  private sendBinaryFrame(
    state: SessionLiveState,
    entry: SubscriberState,
    frame: Uint8Array,
    seq: number,
    sha256: string,
  ): void {
    if (!entry.subscriber.sendBinary(frame)) {
      this.dropSubscriber(state, entry, LIVE_WS_CLOSE_SEND_FAILED, "send_failed");
      return;
    }
    entry.creditUsed = true;
    entry.lastSentSeq = seq;
    entry.lastSha256 = sha256;
  }

  /**
   * Sends one credit-consuming control frame (frame_suppressed) with its
   * seq. A failed send closes the channel honestly and unsubscribes it.
   */
  private sendCreditControl(
    state: SessionLiveState,
    entry: SubscriberState,
    payload: unknown,
    seq: number,
  ): void {
    if (!entry.subscriber.sendJson(payload)) {
      this.dropSubscriber(state, entry, LIVE_WS_CLOSE_SEND_FAILED, "send_failed");
      return;
    }
    entry.creditUsed = true;
    entry.lastSentSeq = seq;
  }

  /** Sends a non-credit control frame (takeover_state, error). */
  private sendJson(entry: SubscriberState, payload: unknown): void {
    entry.subscriber.sendJson(payload);
  }

  private sendError(entry: SubscriberState, code: string, message: string): void {
    this.sendJson(entry, { type: "error", code, message });
  }

  /** Closes and removes one subscriber (failed send, session end). */
  private dropSubscriber(
    state: SessionLiveState,
    entry: SubscriberState,
    code: number,
    reason: string,
  ): void {
    state.subscribers.delete(entry.subscriber.id);
    if (state.controllerId === entry.subscriber.id) {
      state.controllerId = null;
      const takeover = this.service.getTakeover(state.sessionId);
      if (takeover !== null) takeover.controllerSocketId = null;
      if (entry.leaseId !== null) {
        this.service.startTakeoverDisconnectGrace(entry.leaseId);
      }
    }
    entry.subscriber.close(code, reason);
    if (state.subscribers.size === 0) this.destroySession(state);
  }

  /** Clears every timer of one session and drops its relay state. */
  private destroySession(state: SessionLiveState): void {
    if (state.capture.timer !== null) {
      clearTimeout(state.capture.timer);
      state.capture.timer = null;
    }
    if (state.input.flushTimer !== null) {
      clearTimeout(state.input.flushTimer);
      state.input.flushTimer = null;
    }
    // Detach the queued input as well: a flush continuation that is still
    // awaiting the navigator when the session is destroyed must find no work
    // (and no flushAgain flag) to resurrect timers or dispatches with.
    state.input.pendingMove = null;
    state.input.pendingWheel = null;
    state.input.discrete.length = 0;
    state.input.flushAgain = false;
    this.sessions.delete(state.sessionId);
  }

  // -------------------------------------------------------------------------
  // Input dispatch (20 Hz token bucket + coalescing)
  // -------------------------------------------------------------------------

  private scheduleInputFlush(state: SessionLiveState): void {
    // A detached state (session destroyed while a continuation was in
    // flight) never re-arms timers.
    if (this.sessions.get(state.sessionId) !== state) return;
    const input = state.input;
    if (input.flushTimer !== null || input.inFlight) {
      if (input.inFlight) input.flushAgain = true;
      return;
    }
    const timer = setTimeout(() => {
      input.flushTimer = null;
      void this.flushInput(state);
    }, this.timings.inputFlushMs);
    timer.unref?.();
    input.flushTimer = timer;
  }

  /**
   * One input flush: refills the token bucket, then dispatches the coalesced
   * move/wheel and the queued discrete events while tokens remain. Each
   * dispatch goes to the navigator and refreshes the takeover idle timer;
   * a refused combo answers a structured error frame to the controller.
   * Every post-await continuation re-checks that the state is still the
   * registered one — a session destroyed mid-flush never dispatches again
   * and never re-arms the flush timer.
   */
  private async flushInput(state: SessionLiveState): Promise<void> {
    if (this.sessions.get(state.sessionId) !== state) return;
    const input = state.input;
    if (input.inFlight) {
      input.flushAgain = true;
      return;
    }
    input.inFlight = true;
    try {
      this.refillTokens(input);
      const controllerId = state.controllerId;
      const controller = controllerId === null ? undefined : state.subscribers.get(controllerId);
      while (input.tokens >= 1) {
        if (this.sessions.get(state.sessionId) !== state) return;
        const event = input.pendingMove ?? input.pendingWheel ?? input.discrete[0];
        if (event === undefined) break;
        if (event === input.pendingMove) input.pendingMove = null;
        else if (event === input.pendingWheel) input.pendingWheel = null;
        else input.discrete.shift();
        input.tokens -= 1;
        await this.dispatchInput(state, controller, event);
        this.refillTokens(input);
      }
    } catch (error) {
      // A relay defect must never take down the Hub; log metadata only.
      this.log({
        ts: new Date(this.now()).toISOString(),
        event: "live.input_flush_failed",
        sessionId: state.sessionId,
        error: error instanceof Error ? error.message : String(error),
      });
    } finally {
      input.inFlight = false;
    }
    if (this.sessions.get(state.sessionId) !== state) return;
    const hasWork =
      input.pendingMove !== null || input.pendingWheel !== null || input.discrete.length > 0;
    if (input.flushAgain || hasWork) {
      input.flushAgain = false;
      this.scheduleInputFlush(state);
    }
  }

  private refillTokens(input: SessionLiveState["input"]): void {
    const now = this.now();
    const elapsedMs = now - input.lastRefillAt;
    if (elapsedMs <= 0) return;
    input.lastRefillAt = now;
    input.tokens = Math.min(
      LIVE_RELAY_INPUT_RATE_PER_SEC,
      input.tokens + (elapsedMs / 1000) * LIVE_RELAY_INPUT_RATE_PER_SEC,
    );
  }

  /**
   * Dispatches one accepted input event: navigator operator-input first,
   * then the takeover idle-timer refresh (recordTakeoverInput) — the input
   * counts only once the navigator accepted it. A shortcut_blocked refusal
   * answers a structured error frame; any other navigator failure answers a
   * generic input_failed frame. Keys/coords/text are never logged.
   */
  private async dispatchInput(
    state: SessionLiveState,
    controller: SubscriberState | undefined,
    event: OperatorInputDto,
  ): Promise<void> {
    const leaseId = controller?.leaseId ?? null;
    if (controller === undefined || leaseId === null) return;
    try {
      await this.navigator.operatorInput(state.sessionId, event);
    } catch (error) {
      if (error instanceof NavigatorError && error.code === "shortcut_blocked") {
        this.sendError(controller, "shortcut_blocked", BROWSER_ERROR_MESSAGES.shortcut_blocked);
      } else {
        this.log({
          ts: new Date(this.now()).toISOString(),
          event: "live.input_dispatch_failed",
          sessionId: state.sessionId,
          code: error instanceof NavigatorError ? error.code : "unknown",
        });
        this.sendError(controller, "input_failed", "The operator input could not be dispatched.");
      }
      return;
    }
    this.service.recordTakeoverInput(state.sessionId, leaseId);
  }
}
