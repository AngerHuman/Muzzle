/**
 * HITP Phase 1 PR 4: the BrowserLiveRelay unit tests — role decision and
 * fan-out caps (1 controller + 2 viewers), the single-flight capture loop
 * with adaptive FPS, credit backpressure (one unacked frame, latest-frame-
 * wins), SHA-256 dedup, suppressed zero-pixel frames, hidden pause, the
 * 20 Hz input bucket with mouse_move/wheel coalescing, controller-only lease-
 * checked input with structured error frames, the disconnect grace
 * start/resume, takeover_state pushes with controller demotion, session-end
 * cleanup and the zero-leak log guarantee — all against a stubbed navigator
 * and fake subscribers with fast timing overrides.
 */

import type { Database } from "bun:sqlite";
import { afterEach, describe, expect, test } from "bun:test";
import { decodeLiveFrame, OperatorInputDto } from "@muzzle/protocol/browser-dto";
import { loadConfig } from "../src/core/config";
import { openDatabase } from "../src/core/db";
import {
  BrowserLiveRelay,
  LIVE_WS_CLOSE_SESSION_CLOSED,
  type LiveSubscriber,
} from "../src/features/browser/live-relay";
import { type NavigatorClient, NavigatorError } from "../src/features/browser/navigator-client";
import { BrowserService, type BrowserSession } from "../src/features/browser/service";

const OPERATOR = "operator-1";
const SESSION_ID_RE_PIN = "sha256/dGVzdC1pbmdyZXNzLXNwa2ktcGluLWZvci10ZXN0cyE=";

/** Polls a condition with tiny real sleeps (the relay timers are real). */
async function waitFor(cond: () => boolean, timeoutMs = 3_000, what = "condition"): Promise<void> {
  const started = Date.now();
  while (!cond()) {
    if (Date.now() - started > timeoutMs) throw new Error(`waitFor timed out: ${what}`);
    await Bun.sleep(5);
  }
}

class FakeSubscriber implements LiveSubscriber {
  readonly json: unknown[] = [];
  readonly binary: Uint8Array[] = [];
  closed: { code: number; reason: string } | null = null;
  /** When false, sends fail (the honest-eviction path). */
  sendOk = true;

  constructor(
    readonly id: string,
    readonly operator: string,
  ) {}

  sendJson(payload: unknown): boolean {
    if (!this.sendOk) return false;
    this.json.push(payload);
    return true;
  }

  sendBinary(frame: Uint8Array): boolean {
    if (!this.sendOk) return false;
    this.binary.push(frame);
    return true;
  }

  close(code: number, reason: string): void {
    this.closed = { code, reason };
  }

  ofType(type: string): Array<Record<string, unknown>> {
    return this.json.filter((frame) => (frame as Record<string, unknown>).type === type) as Array<
      Record<string, unknown>
    >;
  }
}

interface NavigatorStubState {
  /** The JPEG bytes the next live-frame answers (mutate between ticks). */
  jpeg: Uint8Array<ArrayBuffer>;
  width: number;
  height: number;
  /** "frame" | "unchanged" | "suppressed" answer mode. */
  mode: "frame" | "unchanged" | "suppressed";
  suppressedReason: string;
  /** Recorded live-frame requests. */
  liveFrameRequests: Array<{ sessionId: string; quality?: number; lastSha256?: string }>;
  /** Recorded operator-input events. */
  operatorInputs: Array<{ sessionId: string; event: Record<string, unknown> }>;
  /** Every operatorInput call, counted at entry (before any gate). */
  operatorInputCalls: number;
  /** When set, operatorInput awaits this promise before answering. */
  operatorInputGate: Promise<void> | null;
  /** When set, operatorInput throws this NavigatorError. */
  failOperatorInput: NavigatorError | null;
  liveFrameCalls: number;
}

interface Harness {
  service: BrowserService;
  relay: BrowserLiveRelay;
  nav: NavigatorStubState;
  logs: Array<Record<string, unknown>>;
  db: Database;
  session: BrowserSession;
  cleanup: () => void;
}

async function makeHarness(): Promise<Harness> {
  const db = openDatabase(":memory:");
  const config = loadConfig(
    {
      dbPath: ":memory:",
      navigatorUrl: "http://127.0.0.1:1",
      navigatorToken: "test-navigator-token",
      browserAllowInsecureNavigator: true,
      browserEgressIngressHost: "navigator.test",
      browserEgressIngressSpkiPins: [SESSION_ID_RE_PIN],
      browserGrantTtlMs: 3_600_000,
      browserSessionIdleMs: 60_000,
      browserHealthMs: 60_000,
    },
    {},
  );
  const nav: NavigatorStubState = {
    jpeg: new TextEncoder().encode("jpeg-frame-A"),
    width: 800,
    height: 600,
    mode: "frame",
    suppressedReason: "sensitive",
    liveFrameRequests: [],
    operatorInputs: [],
    operatorInputCalls: 0,
    operatorInputGate: null,
    failOperatorInput: null,
    liveFrameCalls: 0,
  };
  const navigatorStub = {
    openSession: async (input: { sessionId: string }) => ({ ok: true, sessionId: input.sessionId }),
    closeSession: async () => ({ ok: true }),
    setTakeoverState: async (_sessionId: string, state: { active: boolean }) => ({
      ok: true,
      active: state.active,
    }),
    health: async () => ({ ok: true, sessions: 0, version: "stub" }),
    revokeStale: async () => ({ ok: true, revoked: 0 }),
    gcProfiles: async () => ({ ok: true, removed: 0 }),
    deleteProfile: async () => ({ ok: true, deleted: true }),
    liveFrame: async (sessionId: string, request: { quality?: number; lastSha256?: string }) => {
      nav.liveFrameCalls += 1;
      nav.liveFrameRequests.push({
        sessionId,
        ...(request.quality !== undefined ? { quality: request.quality } : {}),
        ...(request.lastSha256 !== undefined ? { lastSha256: request.lastSha256 } : {}),
      });
      const sha256 = await crypto.subtle
        .digest("SHA-256", nav.jpeg)
        .then((buf) =>
          [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join(""),
        );
      if (nav.mode === "suppressed") {
        return { kind: "suppressed" as const, reason: nav.suppressedReason };
      }
      // The real navigator dedups on a matching digest in every mode: a
      // request carrying the current lastSha256 answers "unchanged".
      if (request.lastSha256 === sha256) {
        return {
          kind: "unchanged" as const,
          sha256,
          width: nav.width,
          height: nav.height,
        };
      }
      return {
        kind: "frame" as const,
        jpeg: nav.jpeg,
        sha256,
        width: nav.width,
        height: nav.height,
      };
    },
    operatorInput: async (sessionId: string, event: OperatorInputDto) => {
      nav.operatorInputCalls += 1;
      const gate = nav.operatorInputGate;
      if (gate !== null) await gate;
      if (nav.failOperatorInput !== null) throw nav.failOperatorInput;
      nav.operatorInputs.push({ sessionId, event: { ...event } });
      return { ok: true };
    },
  } as unknown as NavigatorClient;
  const logs: Array<Record<string, unknown>> = [];
  const service = new BrowserService({
    config,
    db,
    navigator: navigatorStub,
    log: (entry) => logs.push(entry),
  });
  const relay = new BrowserLiveRelay({
    navigator: navigatorStub,
    service,
    log: (entry) => logs.push(entry),
    timings: { activeFrameMs: 10, idleFrameMs: 25, inputFlushMs: 5, liveFrameTimeoutMs: 1_000 },
  });
  const { session } = await service.open("ex_live_relay", "hub-sess-1");
  return {
    service,
    relay,
    nav,
    logs,
    db,
    session,
    cleanup: () => {
      relay.stop();
      db.close();
    },
  };
}

/** Claims an operator-initiated active takeover for the harness session. */
async function claimActive(h: Harness, operator = OPERATOR): Promise<string> {
  const claim = await h.service.claimTakeover(h.session.sessionId, operator);
  return claim.leaseId;
}

function inputEvent(fields: Record<string, unknown>): OperatorInputDto {
  const parsed = OperatorInputDto.validate(fields);
  if (!parsed.ok) throw new Error(`bad test input: ${parsed.issues[0]?.message}`);
  return parsed.value;
}

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()?.();
});

async function harness(): Promise<Harness> {
  const h = await makeHarness();
  cleanups.push(h.cleanup);
  return h;
}

describe("live relay: subscription roles and caps", () => {
  test("a subscriber without a lease joins as a viewer", async () => {
    const h = await harness();
    const sub = new FakeSubscriber("s1", OPERATOR);
    const result = h.relay.subscribe(h.session.sessionId, sub);
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.role).toBe("viewer");
    expect(h.relay.viewerCount(h.session.sessionId)).toBe(1);
  });

  test("a matching lease + operator joins as the controller and resumes the grace", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    h.service.startTakeoverDisconnectGrace(leaseId);
    const sub = new FakeSubscriber("s1", OPERATOR);
    const result = h.relay.subscribe(h.session.sessionId, sub, { leaseId });
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.role).toBe("controller");
    // The reconnect resumed the disconnect grace.
    expect(h.service.getTakeover(h.session.sessionId)?.disconnectGraceUntil).toBeNull();
    expect(h.service.getTakeover(h.session.sessionId)?.controllerSocketId).toBe("s1");
  });

  test("a valid lease presented by a different operator joins as a viewer", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    const sub = new FakeSubscriber("s1", "someone-else");
    const result = h.relay.subscribe(h.session.sessionId, sub, { leaseId });
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.role).toBe("viewer");
  });

  test("the caps hold: one controller + two viewers, extras are rejected", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    const controller = new FakeSubscriber("c1", OPERATOR);
    expect(h.relay.subscribe(h.session.sessionId, controller, { leaseId }).ok).toBe(true);
    // A second controller (even the same operator/lease, a new socket) is capped.
    const secondController = new FakeSubscriber("c2", OPERATOR);
    const capResult = h.relay.subscribe(h.session.sessionId, secondController, { leaseId });
    expect(capResult).toEqual({ ok: false, code: "subscriber_cap" });
    // Two viewers fit; the third is capped.
    expect(h.relay.subscribe(h.session.sessionId, new FakeSubscriber("v1", OPERATOR)).ok).toBe(
      true,
    );
    expect(h.relay.subscribe(h.session.sessionId, new FakeSubscriber("v2", OPERATOR)).ok).toBe(
      true,
    );
    const third = h.relay.subscribe(h.session.sessionId, new FakeSubscriber("v3", OPERATOR));
    expect(third).toEqual({ ok: false, code: "subscriber_cap" });
    expect(h.relay.viewerCount(h.session.sessionId)).toBe(3);
  });

  test("subscribing to an unknown or ended session fails closed", async () => {
    const h = await harness();
    const result = h.relay.subscribe("bs_unknown", new FakeSubscriber("s1", OPERATOR));
    expect(result).toEqual({ ok: false, code: "session_ended" });
  });
});

describe("live relay: capture loop, credit and dedup", () => {
  test("a subscriber receives binary frames with the exact 12-byte header + JPEG", async () => {
    const h = await harness();
    const sub = new FakeSubscriber("s1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, sub);
    await waitFor(() => sub.binary.length >= 1, 3_000, "first binary frame");
    const frame = decodeLiveFrame(sub.binary[0] as Uint8Array);
    expect(frame.header.seq).toBe(1);
    expect(frame.header.width).toBe(800);
    expect(frame.header.height).toBe(600);
    expect(new TextDecoder().decode(frame.jpeg)).toBe("jpeg-frame-A");
    // The auth-time viewport is exposed once a frame was captured.
    expect(h.relay.viewport(h.session.sessionId)).toEqual({ width: 800, height: 600 });
  });

  test("credit backpressure: one unacked frame in flight, frame_ack returns the credit", async () => {
    const h = await harness();
    const sub = new FakeSubscriber("s1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, sub);
    await waitFor(() => sub.binary.length >= 1, 3_000, "first frame");
    // The page changes while the subscriber holds no credit: captures
    // continue, but no second frame is delivered until the ack returns the
    // credit.
    h.nav.jpeg = new TextEncoder().encode("jpeg-frame-B");
    await Bun.sleep(80);
    expect(sub.binary.length).toBe(1);
    const seq = decodeLiveFrame(sub.binary[0] as Uint8Array).header.seq;
    h.relay.ack(h.session.sessionId, sub.id, seq);
    await waitFor(() => sub.binary.length >= 2, 3_000, "second frame after ack");
    const second = decodeLiveFrame(sub.binary[1] as Uint8Array);
    expect(new TextDecoder().decode(second.jpeg)).toBe("jpeg-frame-B");
  });

  test("latest-frame-wins: a credit-blocked subscriber receives the newest frame, not intermediates", async () => {
    const h = await harness();
    const sub = new FakeSubscriber("s1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, sub);
    await waitFor(() => sub.binary.length >= 1, 3_000, "frame A");
    const firstSeq = decodeLiveFrame(sub.binary[0] as Uint8Array).header.seq;
    // The page changes twice while the subscriber holds no credit.
    h.nav.jpeg = new TextEncoder().encode("jpeg-frame-B");
    await Bun.sleep(40);
    h.nav.jpeg = new TextEncoder().encode("jpeg-frame-C");
    await Bun.sleep(40);
    expect(sub.binary.length).toBe(1);
    h.relay.ack(h.session.sessionId, sub.id, firstSeq);
    await waitFor(() => sub.binary.length >= 2, 3_000, "latest frame after ack");
    const latest = decodeLiveFrame(sub.binary[1] as Uint8Array);
    expect(new TextDecoder().decode(latest.jpeg)).toBe("jpeg-frame-C");
    expect(latest.header.seq).toBeGreaterThan(firstSeq);
  });

  test("SHA-256 dedup: an unchanged page costs no pixel bytes and no resend", async () => {
    const h = await harness();
    const sub = new FakeSubscriber("s1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, sub);
    await waitFor(() => sub.binary.length >= 1, 3_000, "first frame");
    const seq = decodeLiveFrame(sub.binary[0] as Uint8Array).header.seq;
    h.relay.ack(h.session.sessionId, sub.id, seq);
    // The page stops changing: the navigator answers "unchanged" once the
    // request carries the session digest.
    h.nav.mode = "unchanged";
    await waitFor(
      () => h.nav.liveFrameRequests.some((r) => r.lastSha256 !== undefined),
      3_000,
      "dedup request with lastSha256",
    );
    const before = sub.binary.length;
    await Bun.sleep(80);
    expect(sub.binary.length).toBe(before);
  });

  test("suppressed answers fan out frame_suppressed with zero pixel bytes", async () => {
    const h = await harness();
    h.nav.mode = "suppressed";
    const sub = new FakeSubscriber("s1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, sub);
    await waitFor(() => sub.ofType("frame_suppressed").length >= 1, 3_000, "frame_suppressed");
    expect(sub.binary.length).toBe(0);
    const suppressed = sub.ofType("frame_suppressed")[0] as Record<string, unknown>;
    expect(suppressed.reason).toBe("sensitive");
    expect(typeof suppressed.seq).toBe("number");
  });

  test("suppression invalidates the dedup baseline: same pixels afterwards deliver a fresh frame", async () => {
    const h = await harness();
    const sub = new FakeSubscriber("s1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, sub);
    await waitFor(() => sub.binary.length >= 1, 3_000, "frame before suppression");
    const firstSeq = decodeLiveFrame(sub.binary[0] as Uint8Array).header.seq;
    h.relay.ack(h.session.sessionId, sub.id, firstSeq);
    // The page becomes sensitive: captures are suppressed (overlay shown).
    h.nav.mode = "suppressed";
    await waitFor(() => sub.ofType("frame_suppressed").length >= 1, 3_000, "frame_suppressed");
    const suppressed = sub.ofType("frame_suppressed")[0] as Record<string, unknown>;
    h.relay.ack(h.session.sessionId, sub.id, suppressed.seq as number);
    // The page clears with the SAME pixels as before the suppression. Without
    // the baseline invalidation the navigator would answer "unchanged" (the
    // digest still matches) and the client would stay stuck on the overlay.
    h.nav.mode = "frame";
    await waitFor(() => sub.binary.length >= 2, 3_000, "fresh frame after suppression");
    const fresh = decodeLiveFrame(sub.binary[1] as Uint8Array);
    expect(new TextDecoder().decode(fresh.jpeg)).toBe("jpeg-frame-A");
    expect(fresh.header.seq).toBeGreaterThan(firstSeq);
  });

  test("hidden subscribers pause the capture loop (0 fps)", async () => {
    const h = await harness();
    const sub = new FakeSubscriber("s1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, sub);
    await waitFor(() => h.nav.liveFrameCalls >= 1, 3_000, "first capture");
    h.relay.setHidden(h.session.sessionId, sub.id, true);
    await Bun.sleep(30);
    const callsAtHide = h.nav.liveFrameCalls;
    await Bun.sleep(80);
    expect(h.nav.liveFrameCalls).toBe(callsAtHide);
    // Visible again: the loop resumes.
    h.relay.setHidden(h.session.sessionId, sub.id, false);
    await waitFor(() => h.nav.liveFrameCalls > callsAtHide, 3_000, "capture resumed");
  });

  test("adaptive FPS: an active visible controller captures faster than an idle viewer", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    const controller = new FakeSubscriber("c1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, controller, { leaseId });
    await waitFor(() => h.nav.liveFrameCalls >= 1, 3_000, "first capture");
    const startCalls = h.nav.liveFrameCalls;
    await Bun.sleep(105);
    const activeCalls = h.nav.liveFrameCalls - startCalls;
    // 10 ms active interval: many captures in ~100 ms (credit blocks delivery,
    // not capture).
    expect(activeCalls).toBeGreaterThanOrEqual(5);

    // Release the takeover: the loop drops to the 25 ms idle interval.
    await h.service.releaseTakeover(leaseId, OPERATOR);
    await Bun.sleep(30);
    const idleStart = h.nav.liveFrameCalls;
    await Bun.sleep(105);
    const idleCalls = h.nav.liveFrameCalls - idleStart;
    expect(idleCalls).toBeLessThan(activeCalls);
    expect(idleCalls).toBeGreaterThanOrEqual(1);
  });

  test("the capture loop pauses when the last subscriber leaves", async () => {
    const h = await harness();
    const sub = new FakeSubscriber("s1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, sub);
    await waitFor(() => h.nav.liveFrameCalls >= 1, 3_000, "first capture");
    h.relay.unsubscribe(h.session.sessionId, sub.id);
    await Bun.sleep(30);
    const calls = h.nav.liveFrameCalls;
    await Bun.sleep(80);
    expect(h.nav.liveFrameCalls).toBe(calls);
    expect(h.relay.viewerCount(h.session.sessionId)).toBe(0);
  });

  test("a failed send closes the subscriber honestly (send_failed) and unsubscribes it", async () => {
    const h = await harness();
    const sub = new FakeSubscriber("s1", OPERATOR);
    sub.sendOk = false;
    h.relay.subscribe(h.session.sessionId, sub);
    await waitFor(() => sub.closed !== null, 3_000, "honest close on failed send");
    expect(sub.closed?.code).toBe(1011);
    expect(sub.closed?.reason).toBe("send_failed");
    expect(h.relay.viewerCount(h.session.sessionId)).toBe(0);
  });

  test("a capture failure is logged metadata-only and the loop recovers", async () => {
    const h = await harness();
    const sub = new FakeSubscriber("s1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, sub);
    await waitFor(() => sub.binary.length >= 1, 3_000, "first frame");
    // The navigator hiccups: the next capture fails, then recovers.
    const original = h.nav.jpeg;
    h.nav.jpeg = null as unknown as Uint8Array<ArrayBuffer>;
    await waitFor(
      () => h.logs.some((entry) => entry.event === "live.capture_failed"),
      3_000,
      "capture failure logged",
    );
    const failure = h.logs.find((entry) => entry.event === "live.capture_failed");
    expect(failure?.sessionId).toBe(h.session.sessionId);
    expect(JSON.stringify(failure)).not.toContain("jpeg");
    h.nav.jpeg = original;
    // The loop keeps running for the healthy subscriber.
    const seqBefore = sub.binary.length;
    h.relay.ack(h.session.sessionId, sub.id, 1);
    h.nav.jpeg = new TextEncoder().encode("jpeg-frame-recovered");
    await waitFor(() => sub.binary.length > seqBefore, 3_000, "capture recovered");
  });
});

describe("live relay: operator input", () => {
  test("controller input is dispatched to the navigator and refreshes the idle timer", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    const controller = new FakeSubscriber("c1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, controller, { leaseId });
    const before = h.service.getTakeover(h.session.sessionId)?.lastInputAt ?? 0;
    await Bun.sleep(5);
    h.relay.input(
      h.session.sessionId,
      controller.id,
      leaseId,
      inputEvent({ action: "click", x: 10, y: 20 }),
    );
    await waitFor(() => h.nav.operatorInputs.length >= 1, 3_000, "input dispatched");
    expect(h.nav.operatorInputs[0]?.event.action).toBe("click");
    const after = h.service.getTakeover(h.session.sessionId)?.lastInputAt ?? 0;
    expect(after).toBeGreaterThanOrEqual(before);
  });

  test("viewer input is rejected with a structured error frame and never dispatched", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    const controller = new FakeSubscriber("c1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, controller, { leaseId });
    const viewer = new FakeSubscriber("v1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, viewer);
    h.relay.input(
      h.session.sessionId,
      viewer.id,
      leaseId,
      inputEvent({ action: "click", x: 1, y: 1 }),
    );
    await waitFor(() => viewer.ofType("error").length >= 1, 3_000, "viewer error frame");
    expect(viewer.ofType("error")[0]?.code).toBe("not_controller");
    await Bun.sleep(30);
    expect(h.nav.operatorInputs.length).toBe(0);
  });

  test("a stale or wrong lease is rejected with lease_mismatch", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    const controller = new FakeSubscriber("c1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, controller, { leaseId });
    h.relay.input(
      h.session.sessionId,
      controller.id,
      "lse_00000000000000000000000000000000",
      inputEvent({ action: "click", x: 1, y: 1 }),
    );
    await waitFor(() => controller.ofType("error").length >= 1, 3_000, "lease error frame");
    expect(controller.ofType("error")[0]?.code).toBe("lease_mismatch");
    expect(h.nav.operatorInputs.length).toBe(0);
  });

  test("a blocked shortcut answers a structured shortcut_blocked error frame", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    h.nav.failOperatorInput = new NavigatorError("refused", 422, "shortcut_blocked");
    const controller = new FakeSubscriber("c1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, controller, { leaseId });
    h.relay.input(
      h.session.sessionId,
      controller.id,
      leaseId,
      inputEvent({ action: "key_press", key: "SentinelKey123" }),
    );
    await waitFor(() => controller.ofType("error").length >= 1, 3_000, "shortcut error frame");
    const error = controller.ofType("error")[0] as Record<string, unknown>;
    expect(error.code).toBe("shortcut_blocked");
    // The channel stays open and usable.
    expect(controller.closed).toBeNull();
  });

  test("a non-shortcut navigator input failure answers a generic input_failed frame", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    h.nav.failOperatorInput = new NavigatorError("down", 0, "unreachable");
    const controller = new FakeSubscriber("c1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, controller, { leaseId });
    h.relay.input(
      h.session.sessionId,
      controller.id,
      leaseId,
      inputEvent({ action: "click", x: 3, y: 4 }),
    );
    await waitFor(() => controller.ofType("error").length >= 1, 3_000, "input_failed frame");
    expect(controller.ofType("error")[0]?.code).toBe("input_failed");
    // Metadata-only log: the navigator's raw text never propagates.
    const logged = JSON.stringify(h.logs);
    expect(logged).not.toContain("down");
    expect(controller.closed).toBeNull();
  });

  test("mouse_move coalesces latest-wins under the 20 Hz bucket", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    const controller = new FakeSubscriber("c1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, controller, { leaseId });
    for (let i = 0; i < 10; i += 1) {
      h.relay.input(
        h.session.sessionId,
        controller.id,
        leaseId,
        inputEvent({ action: "mouse_move", x: i, y: i }),
      );
    }
    await waitFor(() => h.nav.operatorInputs.length >= 1, 3_000, "coalesced move dispatched");
    await Bun.sleep(60);
    // Ten rapid moves coalesce into a handful of dispatches, and the last
    // dispatched move carries the FINAL coordinates.
    expect(h.nav.operatorInputs.length).toBeLessThanOrEqual(4);
    const last = h.nav.operatorInputs[h.nav.operatorInputs.length - 1]?.event;
    expect(last?.action).toBe("mouse_move");
    expect(last?.x).toBe(9);
    expect(last?.y).toBe(9);
  });

  test("the 20 Hz bucket caps a discrete-event flood", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    const controller = new FakeSubscriber("c1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, controller, { leaseId });
    for (let i = 0; i < 100; i += 1) {
      h.relay.input(
        h.session.sessionId,
        controller.id,
        leaseId,
        inputEvent({ action: "key_press", key: "a" }),
      );
    }
    await Bun.sleep(150);
    // The burst is capped near the bucket size (20) plus a small refill —
    // never the full 100.
    expect(h.nav.operatorInputs.length).toBeLessThanOrEqual(30);
    expect(h.nav.operatorInputs.length).toBeGreaterThanOrEqual(15);
  });
});

describe("live relay: controller disconnect, takeover events, session end", () => {
  test("controller disconnect starts the grace; reconnect with the lease resumes it", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    const controller = new FakeSubscriber("c1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, controller, { leaseId });
    h.relay.unsubscribe(h.session.sessionId, controller.id);
    const graceUntil = h.service.getTakeover(h.session.sessionId)?.disconnectGraceUntil;
    expect(graceUntil).not.toBeNull();
    // The same operator reconnecting with the matching lease becomes the
    // controller again and clears the grace.
    const reconnected = new FakeSubscriber("c2", OPERATOR);
    const result = h.relay.subscribe(h.session.sessionId, reconnected, { leaseId });
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.role).toBe("controller");
    expect(h.service.getTakeover(h.session.sessionId)?.disconnectGraceUntil).toBeNull();
  });

  test("takeover transitions push takeover_state and demote the controller on release", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    const controller = new FakeSubscriber("c1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, controller, { leaseId });
    await h.service.releaseTakeover(leaseId, OPERATOR);
    // The composition root forwards the service lifecycle event to the relay.
    h.relay.handleTakeoverEvent(h.session);
    await waitFor(() => controller.ofType("takeover_state").length >= 1, 3_000, "takeover_state");
    const state = controller.ofType("takeover_state")[0] as Record<string, unknown>;
    expect((state.takeover as Record<string, unknown>).status).toBe("none");
    // The demoted controller is now a viewer: its input is refused.
    h.relay.input(
      h.session.sessionId,
      controller.id,
      leaseId,
      inputEvent({ action: "click", x: 1, y: 1 }),
    );
    await waitFor(() => controller.ofType("error").length >= 1, 3_000, "demoted controller error");
    expect(controller.ofType("error")[0]?.code).toBe("not_controller");
    // The channel itself stays open — viewers keep watching.
    expect(controller.closed).toBeNull();
  });

  test("session end closes every live socket with the session-closed code", async () => {
    const h = await harness();
    const sub = new FakeSubscriber("s1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, sub);
    h.relay.handleSessionEnded(h.session.sessionId);
    expect(sub.closed).toEqual({ code: LIVE_WS_CLOSE_SESSION_CLOSED, reason: "session_closed" });
    expect(h.relay.viewerCount(h.session.sessionId)).toBe(0);
  });

  test("destroying the session mid-flush never resurrects timers or dispatches", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    const controller = new FakeSubscriber("c1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, controller, { leaseId });
    // Hold the navigator operator-input call in flight.
    let releaseGate: () => void = () => {};
    h.nav.operatorInputGate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    h.relay.input(
      h.session.sessionId,
      controller.id,
      leaseId,
      inputEvent({ action: "click", x: 1, y: 1 }),
    );
    await waitFor(() => h.nav.operatorInputCalls >= 1, 3_000, "flush in flight");
    // Queue more input behind the in-flight dispatch (coalesced move + discrete).
    h.relay.input(
      h.session.sessionId,
      controller.id,
      leaseId,
      inputEvent({ action: "mouse_move", x: 5, y: 5 }),
    );
    h.relay.input(
      h.session.sessionId,
      controller.id,
      leaseId,
      inputEvent({ action: "click", x: 2, y: 2 }),
    );
    // The session ends while the flush awaits the navigator.
    h.relay.handleSessionEnded(h.session.sessionId);
    expect(controller.closed?.code).toBe(LIVE_WS_CLOSE_SESSION_CLOSED);
    releaseGate();
    await Bun.sleep(150);
    // Exactly the one in-flight call ever reached the navigator: the queued
    // input was detached with the state and no flush timer was resurrected.
    expect(h.nav.operatorInputCalls).toBe(1);
    expect(h.relay.viewerCount(h.session.sessionId)).toBe(0);
  });

  test("takeover end clears queued input so nothing dispatches after demotion", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    const controller = new FakeSubscriber("c1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, controller, { leaseId });
    let releaseGate: () => void = () => {};
    h.nav.operatorInputGate = new Promise<void>((resolve) => {
      releaseGate = resolve;
    });
    h.relay.input(
      h.session.sessionId,
      controller.id,
      leaseId,
      inputEvent({ action: "click", x: 1, y: 1 }),
    );
    await waitFor(() => h.nav.operatorInputCalls >= 1, 3_000, "flush in flight");
    h.relay.input(
      h.session.sessionId,
      controller.id,
      leaseId,
      inputEvent({ action: "mouse_move", x: 9, y: 9 }),
    );
    // The takeover ends: the lifecycle event demotes the controller and
    // clears the queued input.
    await h.service.releaseTakeover(leaseId, OPERATOR);
    h.relay.handleTakeoverEvent(h.session);
    releaseGate();
    await Bun.sleep(150);
    expect(h.nav.operatorInputCalls).toBe(1);
  });
});

describe("live relay: zero-leak logging", () => {
  test("no ticket, key, text, coordinate or pixel sentinel appears in any log entry", async () => {
    const h = await harness();
    const leaseId = await claimActive(h);
    const controller = new FakeSubscriber("c1", OPERATOR);
    h.relay.subscribe(h.session.sessionId, controller, { leaseId });
    h.nav.failOperatorInput = new NavigatorError("refused", 422, "shortcut_blocked");
    h.relay.input(
      h.session.sessionId,
      controller.id,
      leaseId,
      inputEvent({ action: "key_press", key: "SentinelKey123" }),
    );
    h.relay.input(
      h.session.sessionId,
      controller.id,
      leaseId,
      inputEvent({ action: "insert_text", text: "SentinelText456" }),
    );
    h.relay.input(
      h.session.sessionId,
      controller.id,
      leaseId,
      inputEvent({ action: "mouse_move", x: 4242, y: 4242 }),
    );
    await waitFor(() => h.nav.liveFrameCalls >= 1, 3_000, "capture ran");
    await Bun.sleep(50);
    const logged = JSON.stringify(h.logs);
    // Tickets, keys, typed text, coordinates and pixel bytes never appear.
    // (The lease id IS part of the service's documented metadata allowlist —
    // plan §C.4 — so it is deliberately not asserted here.)
    expect(logged).not.toContain("SentinelKey123");
    expect(logged).not.toContain("SentinelText456");
    expect(logged).not.toContain("4242");
    expect(logged).not.toContain("jpeg-frame-A");
  });
});
