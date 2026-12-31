/**
 * ExclaveSession integration tests: the session drives the exclave half of the
 * protocol over in-memory socket pairs, with a fake dialer whose hub side is a
 * plain `createTunnel` collecting what the session sends.
 *
 * Timing is wall-clock: every wait polls with a deadline instead of sleeping a
 * fixed amount (same style as `hub.test.ts`).
 */

import { describe, expect, test } from "bun:test";
import { MESSAGE_TYPE } from "@muzzle/wire";
import { MemorySocket, MemorySocketPair } from "../test/test-socket";
import {
  type ConnectedSocket,
  createExclaveSession,
  DEFAULT_RECONNECT_POLICY,
  type ExclaveDialer,
  ExclavePinError,
  type ExclaveSession,
  type ExclaveSessionHandlers,
  type ExclaveSessionOptions,
  type ExclaveSessionState,
  type ReconnectPolicy,
} from "./exclave";
import { createTunnel } from "./tunnel";
import type {
  Attest,
  CertNext,
  Drain,
  Enroll,
  EnrollResult,
  ErrorMessage,
  Event,
  Hello,
  Op,
  OpResult,
  Ready,
  Renew,
  SocketHooks,
  Tunnel,
  TunnelCloseCode,
  TunnelCloseInfo,
  Welcome,
  WireMessage,
} from "./types";

// ---------------------------------------------------------------------------
// Timing helpers (same contract as hub.test.ts)
// ---------------------------------------------------------------------------

const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

async function waitFor(label: string, predicate: () => boolean, timeoutMs = 2000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error(`waitFor: ${label} timed out`);
    await sleep(2);
  }
}

// ---------------------------------------------------------------------------
// Valid wire messages (every required field)
// ---------------------------------------------------------------------------

function makeHello(): Hello {
  return {
    type: MESSAGE_TYPE.HELLO,
    tenant: "tenant-1",
    agentId: "agent-1",
    instanceId: "instance-1",
    bootId: "boot-1",
    nonce: "nonce-1",
    resume: null,
    capabilities: [],
    clientTime: "2026-01-01T00:00:00Z",
  };
}

function makeWelcome(): Welcome {
  return {
    type: MESSAGE_TYPE.WELCOME,
    sessionId: "session-1",
    serverNonce: "server-nonce",
    heartbeatMs: 15_000,
    ackEvery: 1,
    trustEpoch: 0,
    resume: false,
    limits: {
      maxBody: 4096,
      maxInflight: 2,
      opsPerWindow: 100,
      windowMs: 1000,
      sendWindowBytes: 0,
      eventWindow: 0,
    },
    capabilities: [],
    serverTime: "2026-01-01T00:00:00Z",
  };
}

function makeAttest(): Attest {
  return { type: MESSAGE_TYPE.ATTEST, pins: [], posture: {}, binaryVersion: "1.0.0" };
}

function makeReady(expiresAt = new Date(Date.now() + 3_600_000).toISOString()): Ready {
  return { type: MESSAGE_TYPE.READY, capabilities: [], sudoEnabled: false, expiresAt };
}

function makeEnroll(): Enroll {
  return {
    type: MESSAGE_TYPE.ENROLL,
    token: "token-1",
    certPem: "cert-pem",
    instanceId: "instance-1",
    hostname: "host-1",
  };
}

function makeEnrollResult(): EnrollResult {
  return {
    type: MESSAGE_TYPE.ENROLL_RESULT,
    agentId: "agent-1",
    tenantId: "tenant-1",
    pins: [],
    epoch: 0,
  };
}

function makeOp(opId: number): Op {
  return {
    type: MESSAGE_TYPE.OP,
    opId,
    method: "test.method",
    params: { i: opId },
    deadlineMs: 5000,
  };
}

function makeOpResult(opId: number): OpResult {
  return { type: MESSAGE_TYPE.RESULT, opId, result: null, durationMs: 0 };
}

function makeErrorMessage(): ErrorMessage {
  return {
    type: MESSAGE_TYPE.ERROR,
    opId: null,
    code: "test_error",
    message: "boom",
    retryable: false,
  };
}

function makeEvent(eventId: number): Event {
  return { type: MESSAGE_TYPE.EVENT, eventId, kind: "test.event", payload: null };
}

function makeDrain(): Drain {
  return { type: MESSAGE_TYPE.DRAIN, deadlineMs: 5000, reason: "maintenance" };
}

function makeRenew(): Renew {
  return { type: MESSAGE_TYPE.RENEW, newCertPem: "pem", nonce: "nonce" };
}

function makeCertNext(): CertNext {
  return {
    type: MESSAGE_TYPE.CERT_NEXT,
    notAfter: "2026-02-01T00:00:00Z",
    overlapUntil: "2026-01-15T00:00:00Z",
  };
}

// ---------------------------------------------------------------------------
// Harness: a fake dialer whose hub side collects what the session sends
// ---------------------------------------------------------------------------

interface FakeAttempt {
  /** The hub-side tunnel of this attempt: what the test sends into the session. */
  hub: Tunnel;
  /** Everything the session sent on this attempt (kernel plane filtered out). */
  received: WireMessage[];
  signal: AbortSignal;
}

interface FakeDialer extends ExclaveDialer {
  attempts: FakeAttempt[];
}

function makeFakeDialer(): FakeDialer {
  const attempts: FakeAttempt[] = [];
  return {
    attempts,
    dial(signal: AbortSignal): Promise<ConnectedSocket> {
      const pair = new MemorySocketPair();
      const hub = createTunnel({ socket: pair.socketB });
      hub.tunnel.start();
      const received: WireMessage[] = [];
      void (async () => {
        for await (const message of hub.tunnel.listen()) received.push(message);
      })();
      attempts.push({ hub: hub.tunnel, received, signal });
      return Promise.resolve({
        socket: pair.socketA,
        attach(clientHooks: SocketHooks) {
          pair.connect(clientHooks, hub.hooks);
        },
      });
    },
  };
}

function attemptAt(dialer: FakeDialer, index: number): FakeAttempt {
  const attempt = dialer.attempts[index];
  if (attempt === undefined) throw new Error(`no dial attempt at ${index}`);
  return attempt;
}

// ---------------------------------------------------------------------------
// Harness: the session with recording handlers
// ---------------------------------------------------------------------------

interface Calls {
  states: ExclaveSessionState[];
  welcomes: Array<{ welcome: Welcome; gen: number }>;
  readys: Array<{ ready: Ready; gen: number }>;
  connecteds: Array<{ tunnel: Tunnel; ready: Ready; gen: number }>;
  disconnected: Array<{ info: TunnelCloseInfo; gen: number }>;
  results: OpResult[];
  opErrors: ErrorMessage[];
  events: Event[];
  drains: Drain[];
  enrollResults: EnrollResult[];
  certNexts: CertNext[];
}

function makeCalls(): Calls {
  return {
    states: [],
    welcomes: [],
    readys: [],
    connecteds: [],
    disconnected: [],
    results: [],
    opErrors: [],
    events: [],
    drains: [],
    enrollResults: [],
    certNexts: [],
  };
}

interface Rig {
  session: ExclaveSession;
  dialer: FakeDialer;
  calls: Calls;
}

function makeRig(
  overrides: Partial<ExclaveSessionOptions> = {},
  handlerOverrides: Partial<ExclaveSessionHandlers> = {},
): Rig {
  const calls = makeCalls();
  const fakeDialer = makeFakeDialer();
  const session = createExclaveSession({
    dialer: fakeDialer,
    buildHello: () => makeHello(),
    buildAttest: () => makeAttest(),
    ...overrides,
    handlers: {
      onStateChange: (state) => {
        calls.states.push(state);
      },
      onConnected: (tunnel, ready, gen) => {
        calls.connecteds.push({ tunnel, ready, gen });
      },
      onDisconnected: (info, gen) => {
        calls.disconnected.push({ info, gen });
      },
      onWelcome: (welcome, gen) => {
        calls.welcomes.push({ welcome, gen });
      },
      onReady: (ready, gen) => {
        calls.readys.push({ ready, gen });
      },
      onResult: (result) => {
        calls.results.push(result);
      },
      onOpError: (error) => {
        calls.opErrors.push(error);
      },
      onEvent: (event) => {
        calls.events.push(event);
      },
      onDrain: (drain) => {
        calls.drains.push(drain);
      },
      onEnrollResult: (result) => {
        calls.enrollResults.push(result);
      },
      ...handlerOverrides,
    },
  });
  return { session, dialer: fakeDialer, calls };
}

/** Drives one full handshake (HELLO → WELCOME → ATTEST → READY) to `connected`. */
async function connectToReady(
  session: ExclaveSession,
  dialer: FakeDialer,
  attemptIndex = 0,
  ready: Ready = makeReady(),
): Promise<FakeAttempt> {
  await waitFor("dial attempt", () => dialer.attempts.length > attemptIndex);
  const attempt = attemptAt(dialer, attemptIndex);
  await waitFor("hello sent", () => attempt.received.some((m) => m.type === MESSAGE_TYPE.HELLO));
  attempt.hub.send(makeWelcome());
  await waitFor("attest sent", () => attempt.received.some((m) => m.type === MESSAGE_TYPE.ATTEST));
  attempt.hub.send(ready);
  await waitFor("connected", () => session.state === "connected");
  return attempt;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("createExclaveSession", () => {
  test("1. happy path: idle → connecting → connected with gen 1", async () => {
    const { session, dialer, calls } = makeRig();
    expect(session.state).toBe("idle");

    session.start();
    expect(session.state).toBe("connecting");

    const attempt = await connectToReady(session, dialer);

    expect(session.state).toBe("connected");
    expect(session.phase).toBe("ready");
    expect(session.connectGen).toBe(1);
    expect(calls.states).toEqual(["connecting", "connected"]);
    expect(calls.welcomes).toHaveLength(1);
    expect(calls.welcomes[0]?.gen).toBe(1);
    expect(calls.readys).toHaveLength(1);
    expect(calls.readys[0]?.gen).toBe(1);
    expect(calls.connecteds).toHaveLength(1);
    expect(calls.connecteds[0]?.gen).toBe(1);
    expect(calls.connecteds[0]?.tunnel ?? null).toBe(session.currentTunnel);
    expect(attempt.received.map((m) => m.type)).toEqual([MESSAGE_TYPE.HELLO, MESSAGE_TYPE.ATTEST]);

    await session.stop();
  });

  test("2. READY before WELCOME closes with 1002 and stops the session", async () => {
    const { session, dialer, calls } = makeRig();
    session.start();
    await waitFor("dial attempt", () => dialer.attempts.length === 1);
    const attempt = attemptAt(dialer, 0);

    attempt.hub.send(makeReady());

    await waitFor("stopped", () => session.state === "stopped");
    expect(calls.disconnected).toHaveLength(1);
    expect(calls.disconnected[0]?.info.code).toBe(1002);
    expect(calls.disconnected[0]?.gen).toBe(1);
    expect(calls.readys).toHaveLength(0);
    expect(attempt.received.some((m) => m.type === MESSAGE_TYPE.HELLO)).toBe(true);

    await session.stop();
  });

  test("3. a silent hub hits the handshake timeout (4408)", async () => {
    const { session, dialer, calls } = makeRig({ handshakeTimeoutMs: 20 });
    session.start();
    await waitFor("dial attempt", () => dialer.attempts.length === 1);

    await waitFor("stopped", () => session.state === "stopped");
    expect(calls.disconnected).toHaveLength(1);
    expect(calls.disconnected[0]?.info.code).toBe(4408);
    expect(calls.disconnected[0]?.info.reason).toBe("handshake timeout");
    expect(dialer.attempts).toHaveLength(1);

    await session.stop();
  });

  test("4. reconnect after the peer closes: gen 2 reaches connected", async () => {
    const { session, dialer, calls } = makeRig({
      reconnect: { nextDelayMs: () => 0 },
    });
    session.start();
    await connectToReady(session, dialer);
    expect(session.connectGen).toBe(1);

    attemptAt(dialer, 0).hub.close(1000, "hub shutdown");

    await waitFor("second attempt", () => dialer.attempts.length === 2);
    expect(session.connectGen).toBe(2);
    expect(calls.states).toContain("backoff");
    expect(calls.disconnected).toHaveLength(1);
    expect(calls.disconnected[0]?.gen).toBe(1);

    await connectToReady(session, dialer, 1);
    expect(session.state).toBe("connected");
    expect(session.phase).toBe("ready");

    await session.stop();
  });

  test("5. a null policy delay stops the session instead of reconnecting", async () => {
    const { session, dialer } = makeRig({
      reconnect: { nextDelayMs: () => null },
    });
    session.start();
    await connectToReady(session, dialer);

    attemptAt(dialer, 0).hub.close(1000, "hub shutdown");

    await waitFor("stopped", () => session.state === "stopped");
    expect(dialer.attempts).toHaveLength(1);

    await session.stop();
  });

  test("6. 4403 from the hub is terminal because the policy returns null", async () => {
    const policyCalls: Array<{ attempt: number; code: TunnelCloseCode }> = [];
    const { session, dialer } = makeRig({
      reconnect: {
        nextDelayMs: (attempt, lastClose) => {
          policyCalls.push({ attempt, code: lastClose.code });
          return null;
        },
      },
    });
    session.start();
    await connectToReady(session, dialer);

    attemptAt(dialer, 0).hub.close(4403, "revoked");

    await waitFor("stopped", () => session.state === "stopped");
    expect(dialer.attempts).toHaveLength(1);
    // Terminality is the policy's decision: it is consulted exactly once and
    // its null verdict stops the session.
    expect(policyCalls).toEqual([{ attempt: 0, code: 4403 }]);

    await session.stop();
  });

  test("7. stop() during a dial aborts the signal and never creates a tunnel", async () => {
    let dials = 0;
    let capturedSignal: AbortSignal | undefined;
    const dialer: ExclaveDialer = {
      dial(signal) {
        dials++;
        capturedSignal = signal;
        return new Promise<ConnectedSocket>((resolve, reject) => {
          const timer = setTimeout(
            () => resolve({ socket: new MemorySocket(), attach() {} }),
            5000,
          );
          signal.addEventListener("abort", () => {
            clearTimeout(timer);
            reject(new Error("aborted"));
          });
        });
      },
    };
    const { session, calls } = makeRig({ dialer });
    session.start();
    await waitFor("connecting", () => session.state === "connecting");

    await session.stop();

    expect(session.state).toBe("stopped");
    expect(capturedSignal?.aborted).toBe(true);
    expect(calls.states).toEqual(["connecting", "stopped"]);
    await sleep(20);
    expect(dials).toBe(1);
  });

  test("8. stop() during backoff cancels the scheduled attempt", async () => {
    const { session, dialer } = makeRig({
      reconnect: { nextDelayMs: () => 50 },
    });
    session.start();
    await connectToReady(session, dialer);

    attemptAt(dialer, 0).hub.close(1000, "hub shutdown");
    await waitFor("backoff", () => session.state === "backoff");

    await session.stop();
    await sleep(120);

    expect(dialer.attempts).toHaveLength(1);
    expect(session.state).toBe("stopped");
  });

  test("9. a pin-mismatch dial failure is retried when the policy allows", async () => {
    const policyCalls: Array<{ attempt: number; code: TunnelCloseCode }> = [];
    const fakeDialer = makeFakeDialer();
    let dials = 0;
    const dialer: ExclaveDialer = {
      dial: (signal) => {
        dials++;
        // The first dial fails the pin check; the second one goes through
        // (e.g. the host refreshed its pin between attempts).
        if (dials === 1) return Promise.reject(new ExclavePinError("pin mismatch"));
        return fakeDialer.dial(signal);
      },
    };
    const reconnect: ReconnectPolicy = {
      nextDelayMs: (attempt, lastClose) => {
        policyCalls.push({ attempt, code: lastClose.code });
        return 0;
      },
    };
    const { session, calls } = makeRig({ dialer, reconnect });
    session.start();

    await waitFor("first disconnect", () => calls.disconnected.length === 1);
    expect(calls.disconnected[0]?.info.code).toBe(4402);
    expect(calls.disconnected[0]?.info.initiatedBy).toBe("local");
    expect(calls.disconnected[0]?.gen).toBe(1);
    // The policy saw the 4402 and allowed a retry; the session asked it once.
    expect(policyCalls).toEqual([{ attempt: 0, code: 4402 }]);

    // Drive the second attempt's handshake manually: hello → welcome → attest → ready.
    await waitFor("second dial", () => fakeDialer.attempts.length === 1);
    const attempt = attemptAt(fakeDialer, 0);
    await waitFor("hello sent", () => attempt.received.some((m) => m.type === MESSAGE_TYPE.HELLO));
    attempt.hub.send(makeWelcome());
    await waitFor("attest sent", () =>
      attempt.received.some((m) => m.type === MESSAGE_TYPE.ATTEST),
    );
    attempt.hub.send(makeReady());
    await waitFor("connected", () => session.state === "connected");

    expect(dials).toBe(2);
    expect(session.connectGen).toBe(2);
    expect(calls.disconnected).toHaveLength(1);
    expect(calls.disconnected[0]?.info.code).toBe(4402);

    await session.stop();
  });

  test("10. enroll replaces the hello; the result stops the session with 1000", async () => {
    const { session, dialer, calls } = makeRig({ enroll: () => makeEnroll() });
    session.start();

    await waitFor("dial attempt", () => dialer.attempts.length === 1);
    const attempt = attemptAt(dialer, 0);
    await waitFor("enroll sent", () =>
      attempt.received.some((m) => m.type === MESSAGE_TYPE.ENROLL),
    );
    attempt.hub.send(makeEnrollResult());

    await waitFor("stopped", () => session.state === "stopped");
    expect(calls.enrollResults).toHaveLength(1);
    expect(calls.disconnected).toHaveLength(1);
    expect(calls.disconnected[0]?.info.code).toBe(1000);
    expect(calls.disconnected[0]?.info.reason).toBe("enrolled");
    expect(session.currentTunnel).toBeNull();
    // The hello never went out, and nothing else did either.
    expect(attempt.received.map((m) => m.type)).toEqual([MESSAGE_TYPE.ENROLL]);

    await session.stop();
  });

  test("11. dispatch after ready: result, error, event (+ack), drain (+ack)", async () => {
    const { session, dialer, calls } = makeRig();
    session.start();
    const attempt = await connectToReady(session, dialer);

    attempt.hub.send(makeOpResult(1));
    attempt.hub.send(makeErrorMessage());
    attempt.hub.send(makeEvent(42));

    await waitFor("event acked", () =>
      attempt.received.some((m) => m.type === MESSAGE_TYPE.EVENT_ACK && m.eventId === 42),
    );
    expect(calls.results).toHaveLength(1);
    expect(calls.results[0]?.opId).toBe(1);
    expect(calls.opErrors).toHaveLength(1);
    expect(calls.events).toHaveLength(1);
    expect(calls.events[0]?.eventId).toBe(42);

    attempt.hub.send(makeDrain());
    await waitFor("drain acked", () =>
      attempt.received.some((m) => m.type === MESSAGE_TYPE.DRAIN_ACK && m.inFlight === 0),
    );
    expect(calls.drains).toHaveLength(1);
    expect(calls.drains[0]?.reason).toBe("maintenance");
    expect(session.phase).toBe("draining");

    await session.stop();
  });

  test("12. auto-renew sends RENEW and dispatches CERT_NEXT", async () => {
    const { session, dialer, calls } = makeRig({
      autoRenew: {
        shouldRenew: () => true,
        buildRenew: () => makeRenew(),
        onCertNext: async (certNext) => {
          calls.certNexts.push(certNext);
        },
        renewDelayMs: 5,
      },
    });
    session.start();
    const attempt = await connectToReady(
      session,
      dialer,
      0,
      makeReady(new Date(Date.now() + 2000).toISOString()),
    );

    await waitFor("renew sent", () => attempt.received.some((m) => m.type === MESSAGE_TYPE.RENEW));
    attempt.hub.send(makeCertNext());
    await waitFor("certNext dispatched", () => calls.certNexts.length === 1);
    expect(calls.certNexts[0]).toMatchObject({ type: MESSAGE_TYPE.CERT_NEXT });
    // One renewal per attempt: no second RENEW after the certNext.
    await sleep(20);
    expect(attempt.received.filter((m) => m.type === MESSAGE_TYPE.RENEW)).toHaveLength(1);

    await session.stop();
  });

  test("13. auto-renew without renewDelayMs renews at half the remaining lifetime", async () => {
    const { session, dialer, calls } = makeRig({
      autoRenew: {
        shouldRenew: () => true,
        buildRenew: () => makeRenew(),
        onCertNext: async (certNext) => {
          calls.certNexts.push(certNext);
        },
      },
    });
    session.start();
    // 400 ms of remaining lifetime → the default delay is ~200 ms, not 60 s.
    const attempt = await connectToReady(
      session,
      dialer,
      0,
      makeReady(new Date(Date.now() + 400).toISOString()),
    );

    await waitFor("renew sent", () => attempt.received.some((m) => m.type === MESSAGE_TYPE.RENEW));
    attempt.hub.send(makeCertNext());
    await waitFor("certNext dispatched", () => calls.certNexts.length === 1);
    expect(calls.certNexts[0]).toMatchObject({ type: MESSAGE_TYPE.CERT_NEXT });

    await session.stop();
  });

  test("14. send() gates on the session state and phase", async () => {
    const { session, dialer } = makeRig();
    expect(session.send(makeOp(1))).toBe(false); // idle

    session.start();
    expect(session.send(makeOp(1))).toBe(false); // connecting

    const attempt = await connectToReady(session, dialer);
    expect(session.phase).toBe("ready");
    expect(session.send(makeOp(1))).toBe(true);
    await waitFor("op arrives", () =>
      attempt.received.some((m) => m.type === MESSAGE_TYPE.OP && m.opId === 1),
    );

    await session.stop();
    expect(session.send(makeOp(2))).toBe(false); // stopped
  });

  test("15. throwing handlers never break the session", async () => {
    let welcomes = 0;
    let readys = 0;
    const { session, dialer } = makeRig(
      {},
      {
        onStateChange: () => {
          throw new Error("boom");
        },
        onWelcome: () => {
          welcomes++;
          throw new Error("boom");
        },
        onReady: () => {
          readys++;
          throw new Error("boom");
        },
        onConnected: () => {
          throw new Error("boom");
        },
      },
    );
    session.start();
    await connectToReady(session, dialer);

    expect(session.state).toBe("connected");
    expect(session.phase).toBe("ready");
    expect(welcomes).toBe(1);
    expect(readys).toBe(1);

    await session.stop();
  });

  test("16. DEFAULT_RECONNECT_POLICY: exponential backoff, capped, null on terminal codes", () => {
    const closeInfo = (code: TunnelCloseCode): TunnelCloseInfo => ({
      code,
      reason: "x",
      initiatedBy: "peer",
    });
    expect(DEFAULT_RECONNECT_POLICY.nextDelayMs(0, closeInfo(1006))).toBe(250);
    expect(DEFAULT_RECONNECT_POLICY.nextDelayMs(1, closeInfo(1006))).toBe(500);
    expect(DEFAULT_RECONNECT_POLICY.nextDelayMs(5, closeInfo(1006))).toBe(8000);
    expect(DEFAULT_RECONNECT_POLICY.nextDelayMs(10, closeInfo(1006))).toBe(30_000);
    expect(DEFAULT_RECONNECT_POLICY.nextDelayMs(20, closeInfo(1006))).toBe(30_000);
    expect(DEFAULT_RECONNECT_POLICY.nextDelayMs(0, closeInfo(4401))).toBeNull();
    expect(DEFAULT_RECONNECT_POLICY.nextDelayMs(0, closeInfo(4402))).toBeNull();
    expect(DEFAULT_RECONNECT_POLICY.nextDelayMs(0, closeInfo(4403))).toBeNull();
  });

  test("17. a throwing buildHello closes the attempt instead of leaking a rejection", async () => {
    const { session, dialer, calls } = makeRig({
      buildHello: () => {
        throw new Error("no hello");
      },
    });
    session.start();

    await waitFor("stopped", () => session.state === "stopped");
    expect(calls.disconnected).toHaveLength(1);
    expect(calls.disconnected[0]?.info.code).toBe(1011);
    expect(calls.disconnected[0]?.info.reason).toBe("handshake build failed");
    expect(dialer.attempts).toHaveLength(1);

    await session.stop();
  });

  test("18. an enrollment session rejects a welcome", async () => {
    const { session, dialer, calls } = makeRig({ enroll: () => makeEnroll() });
    session.start();
    await waitFor("dial attempt", () => dialer.attempts.length === 1);
    const attempt = attemptAt(dialer, 0);
    await waitFor("enroll sent", () =>
      attempt.received.some((m) => m.type === MESSAGE_TYPE.ENROLL),
    );

    attempt.hub.send(makeWelcome());

    await waitFor("stopped", () => session.state === "stopped");
    expect(calls.disconnected[0]?.info.code).toBe(1002);
    expect(calls.disconnected[0]?.info.reason).toBe("welcome_unexpected");
    expect(calls.welcomes).toHaveLength(0);

    await session.stop();
  });

  test("19. a non-enrollment session rejects an unexpected enrollResult", async () => {
    const { session, dialer, calls } = makeRig();
    session.start();
    await waitFor("dial attempt", () => dialer.attempts.length === 1);
    const attempt = attemptAt(dialer, 0);

    attempt.hub.send(makeEnrollResult());

    await waitFor("stopped", () => session.state === "stopped");
    expect(calls.disconnected[0]?.info.code).toBe(1002);
    expect(calls.disconnected[0]?.info.reason).toBe("enroll_result_unexpected");
    expect(calls.enrollResults).toHaveLength(0);

    await session.stop();
  });

  test("20. stop() during the handshake does not reconnect", async () => {
    const { session, dialer, calls } = makeRig({ reconnect: { nextDelayMs: () => 0 } });
    session.start();
    await waitFor("dial attempt", () => dialer.attempts.length === 1);
    const attempt = attemptAt(dialer, 0);
    await waitFor("hello sent", () => attempt.received.some((m) => m.type === MESSAGE_TYPE.HELLO));

    await session.stop();
    await sleep(30);

    expect(session.state).toBe("stopped");
    expect(dialer.attempts).toHaveLength(1);
    expect(calls.disconnected).toHaveLength(1);
    expect(calls.disconnected[0]?.info.code).toBe(1000);
  });

  test("21. a slow handler delays the next attempt, then its deadline still fires", async () => {
    let releaseAttest!: () => void;
    let attestCalls = 0;
    let policyCalls = 0;
    const { session, dialer, calls } = makeRig({
      handshakeTimeoutMs: 150,
      reconnect: {
        nextDelayMs: () => (policyCalls++ === 0 ? 0 : null),
      },
      buildAttest: () => {
        attestCalls++;
        if (attestCalls === 1) {
          return new Promise<Attest>((resolve) => {
            releaseAttest = () => resolve(makeAttest());
          });
        }
        return makeAttest();
      },
    });
    session.start();
    await waitFor("attempt 1", () => dialer.attempts.length === 1);
    const first = attemptAt(dialer, 0);
    await waitFor("hello 1", () => first.received.some((m) => m.type === MESSAGE_TYPE.HELLO));
    // The welcome parks attempt 1 inside buildAttest.
    first.hub.send(makeWelcome());

    await sleep(200); // well past the 150 ms deadline
    // The next attempt must not overlap the parked one.
    expect(dialer.attempts).toHaveLength(1);

    releaseAttest();
    await waitFor("attempt 2", () => dialer.attempts.length === 2);
    // Attempt 2 never gets a welcome: its own 4408 must still fire.
    await waitFor("attempt 2 times out", () => session.state === "stopped");
    expect(calls.disconnected.map((d) => d.info.code)).toEqual([4408, 4408]);
    expect(dialer.attempts).toHaveLength(2);
  });

  test("22. a queued READY after the tunnel closed cannot resurrect the session", async () => {
    let releaseAttest!: () => void;
    const { session, dialer, calls } = makeRig({
      buildAttest: () =>
        new Promise<Attest>((resolve) => {
          releaseAttest = () => resolve(makeAttest());
        }),
    });
    session.start();
    await waitFor("attempt 1", () => dialer.attempts.length === 1);
    const first = attemptAt(dialer, 0);
    await waitFor("hello", () => first.received.some((m) => m.type === MESSAGE_TYPE.HELLO));

    first.hub.send(makeWelcome());
    await waitFor("attest build started", () => releaseAttest !== undefined);
    // READY is queued behind the parked handler; then the tunnel dies.
    first.hub.send(makeReady());
    first.hub.close(1000, "done");
    await sleep(10);

    releaseAttest();
    await waitFor("stopped", () => session.state === "stopped");

    expect(session.state).toBe("stopped");
    expect(session.currentTunnel).toBeNull();
    expect(calls.readys).toHaveLength(0);
    expect(calls.connecteds).toHaveLength(0);
  });

  test("23. stop() from onDisconnected on a dial failure stays stopped", async () => {
    let sessionRef: ExclaveSession | undefined;
    let dials = 0;
    const dialer: ExclaveDialer = {
      dial: async () => {
        dials++;
        throw new Error("refused");
      },
    };
    const { session } = makeRig(
      { dialer, reconnect: { nextDelayMs: () => 0 } },
      {
        onDisconnected: () => {
          void sessionRef?.stop();
        },
      },
    );
    sessionRef = session;
    session.start();

    await waitFor("stopped", () => session.state === "stopped");
    await sleep(30);
    expect(session.state).toBe("stopped");
    expect(dials).toBe(1);
  });

  test("24. a throwing reconnect policy stops instead of hanging", async () => {
    const { session, dialer } = makeRig({
      reconnect: {
        nextDelayMs: () => {
          throw new Error("policy bug");
        },
      },
    });
    session.start();
    await connectToReady(session, dialer);

    attemptAt(dialer, 0).hub.close(1000, "done");

    await waitFor("stopped", () => session.state === "stopped");
    expect(session.currentTunnel).toBeNull();
    expect(dialer.attempts).toHaveLength(1);

    await session.stop();
  });

  test("25. a queued error is dispatched before onDisconnected", async () => {
    const order: string[] = [];
    const { session, dialer } = makeRig(
      {},
      {
        onOpError: () => order.push("error"),
        onDisconnected: () => order.push("disconnected"),
      },
    );
    session.start();
    const attempt = await connectToReady(session, dialer);

    attempt.hub.send(makeErrorMessage());
    attempt.hub.close(1000, "done");

    await waitFor("the close is reported", () => order.includes("disconnected"));
    expect(order).toEqual(["error", "disconnected"]);
    expect(session.state).toBe("stopped");

    await session.stop();
  });

  test("26. a dial that never settles is cut by the handshake deadline", async () => {
    let dials = 0;
    const dialer: ExclaveDialer = {
      dial() {
        dials++;
        // Ignores the abort signal on purpose: the session must still move on.
        return new Promise<ConnectedSocket>(() => {});
      },
    };
    const { session, calls } = makeRig({ dialer, handshakeTimeoutMs: 20 });
    session.start();

    await waitFor("stopped", () => session.state === "stopped");
    expect(calls.disconnected).toHaveLength(1);
    expect(calls.disconnected[0]?.info.code).toBe(4408);
    expect(calls.disconnected[0]?.info.initiatedBy).toBe("local");
    expect(session.currentTunnel).toBeNull();
    expect(dials).toBe(1);

    await session.stop();
  });

  test("27. a dial that resolves after stop is terminated, not joined", async () => {
    let resolveDial!: (value: ConnectedSocket) => void;
    const socket = new MemorySocket();
    const dialer: ExclaveDialer = {
      dial: () =>
        new Promise<ConnectedSocket>((resolve) => {
          resolveDial = resolve;
        }),
    };
    const { session } = makeRig({ dialer });
    session.start();
    await waitFor("connecting", () => session.state === "connecting");

    await session.stop();
    resolveDial({ socket, attach: () => {} });
    await sleep(20);

    expect(socket.done).toBe(true);
    expect(session.currentTunnel).toBeNull();
    expect(session.state).toBe("stopped");
  });

  test("28. a dial that resolves after the deadline is terminated, not attached", async () => {
    let resolveDial!: (value: ConnectedSocket) => void;
    const socket = new MemorySocket();
    let attachCalls = 0;
    const dialer: ExclaveDialer = {
      dial: () =>
        new Promise<ConnectedSocket>((resolve) => {
          resolveDial = resolve;
        }),
    };
    const { session, calls } = makeRig({
      dialer,
      handshakeTimeoutMs: 20,
      reconnect: { nextDelayMs: () => 50 },
    });
    session.start();
    // The deadline fires while the dial is still pending: the session backs
    // off, but the dial itself cannot be cancelled.
    await waitFor("backoff", () => session.state === "backoff");

    resolveDial({
      socket,
      attach: () => {
        attachCalls++;
      },
    });
    await sleep(20);

    expect(attachCalls).toBe(0);
    expect(socket.done).toBe(true);
    expect(session.currentTunnel).toBeNull();
    expect(calls.disconnected.map((d) => d.info.code)).toEqual([4408]);

    await session.stop();
  });

  test("29. a frame queued behind a phase violation is not processed", async () => {
    const { session, dialer, calls } = makeRig();
    session.start();
    const attempt = await connectToReady(session, dialer);

    // WELCOME is a handshaking shape: sent as one chunk with a following
    // RESULT, it closes the tunnel with 1002, and the RESULT queued behind
    // the violation must never reach onResult.
    attempt.hub.send(makeWelcome());
    attempt.hub.send(makeOpResult(1));

    await waitFor("stopped", () => session.state === "stopped");
    expect(calls.disconnected).toHaveLength(1);
    expect(calls.disconnected[0]?.info.code).toBe(1002);
    expect(calls.disconnected[0]?.info.reason).toBe("phase_violation:WELCOME@ready");
    await sleep(20); // the read loop gets every chance to misdispatch the RESULT
    expect(calls.results).toHaveLength(0);

    await session.stop();
  });

  test("30. the fallback runs until the welcome, then the negotiated heartbeat re-arms the kernel", async () => {
    // Fallback heartbeat 60 s: no keepalive inbound may arrive before the
    // welcome. The welcome negotiates 20 ms, so pongs (and thus
    // lastActivityAt advances) must start right after it.
    const { session, dialer } = makeRig({ heartbeatMs: 60_000 });
    session.start();
    await waitFor("dial attempt", () => dialer.attempts.length === 1);
    const attempt = attemptAt(dialer, 0);
    await waitFor("hello sent", () => attempt.received.some((m) => m.type === MESSAGE_TYPE.HELLO));
    const tunnel = session.currentTunnel;
    if (tunnel === null) throw new Error("no current tunnel");

    const beforeWelcome = tunnel.lastActivityAt;
    await sleep(80);
    expect(tunnel.lastActivityAt).toBe(beforeWelcome); // the 60 s fallback never fired

    const reconfigureCalls: Array<{ heartbeatMs?: number; deadWindowMs?: number }> = [];
    const original = tunnel.reconfigureTiming.bind(tunnel);
    tunnel.reconfigureTiming = (timing) => {
      reconfigureCalls.push(timing);
      original(timing);
    };

    attempt.hub.send({ ...makeWelcome(), heartbeatMs: 20 });
    await waitFor("attest sent", () =>
      attempt.received.some((m) => m.type === MESSAGE_TYPE.ATTEST),
    );

    // No explicit deadWindowMs option: the window derives as 3x the heartbeat.
    expect(reconfigureCalls).toEqual([{ heartbeatMs: 20, deadWindowMs: 60 }]);

    // The re-armed 20 ms heartbeat now produces inbound pongs.
    const afterWelcome = tunnel.lastActivityAt;
    await waitFor(
      "pongs flow at the negotiated cadence",
      () => tunnel.lastActivityAt > afterWelcome,
      500,
    );

    await session.stop();
  });

  test("31. an explicit deadWindowMs is preserved and floored above the negotiated heartbeat", async () => {
    const { session, dialer } = makeRig({ heartbeatMs: 60_000, deadWindowMs: 120_000 });
    session.start();
    await waitFor("dial attempt", () => dialer.attempts.length === 1);
    const attempt = attemptAt(dialer, 0);
    await waitFor("hello sent", () => attempt.received.some((m) => m.type === MESSAGE_TYPE.HELLO));
    const tunnel = session.currentTunnel;
    if (tunnel === null) throw new Error("no current tunnel");

    const reconfigureCalls: Array<{ heartbeatMs?: number; deadWindowMs?: number }> = [];
    const original = tunnel.reconfigureTiming.bind(tunnel);
    tunnel.reconfigureTiming = (timing) => {
      reconfigureCalls.push(timing);
      original(timing);
    };

    // The explicit 120 s window wins over the 3x derivation (60 ms).
    attempt.hub.send({ ...makeWelcome(), heartbeatMs: 20 });
    await waitFor("attest sent", () =>
      attempt.received.some((m) => m.type === MESSAGE_TYPE.ATTEST),
    );
    expect(reconfigureCalls).toEqual([{ heartbeatMs: 20, deadWindowMs: 120_000 }]);

    await session.stop();

    // A negotiated heartbeat above the explicit window floors the window at
    // heartbeat + 1 instead of dropping healthy peers between pings.
    const rig2 = makeRig({ heartbeatMs: 60_000, deadWindowMs: 120_000 });
    rig2.session.start();
    await waitFor("second dial attempt", () => rig2.dialer.attempts.length === 1);
    const attempt2 = attemptAt(rig2.dialer, 0);
    await waitFor("second hello sent", () =>
      attempt2.received.some((m) => m.type === MESSAGE_TYPE.HELLO),
    );
    const tunnel2 = rig2.session.currentTunnel;
    if (tunnel2 === null) throw new Error("no current tunnel");
    const calls2: Array<{ heartbeatMs?: number; deadWindowMs?: number }> = [];
    const original2 = tunnel2.reconfigureTiming.bind(tunnel2);
    tunnel2.reconfigureTiming = (timing) => {
      calls2.push(timing);
      original2(timing);
    };
    attempt2.hub.send({ ...makeWelcome(), heartbeatMs: 200_000 });
    await waitFor("second attest sent", () =>
      attempt2.received.some((m) => m.type === MESSAGE_TYPE.ATTEST),
    );
    expect(calls2).toEqual([{ heartbeatMs: 200_000, deadWindowMs: 200_001 }]);

    await rig2.session.stop();
  });

  test("32. a reconnect starts from the fallback and applies the new negotiated value", async () => {
    const { session, dialer } = makeRig({
      heartbeatMs: 60_000,
      reconnect: { nextDelayMs: () => 0 },
    });
    session.start();
    const first = await connectToReady(session, dialer);
    const tunnel1 = session.currentTunnel;
    if (tunnel1 === null) throw new Error("no current tunnel");

    first.hub.close(1000, "hub shutdown");

    await waitFor("second attempt", () => dialer.attempts.length === 2);
    await waitFor(
      "second tunnel",
      () => session.currentTunnel !== null && session.currentTunnel !== tunnel1,
    );
    const tunnel2 = session.currentTunnel;
    if (tunnel2 === null) throw new Error("no current tunnel on attempt 2");

    const calls2: Array<{ heartbeatMs?: number; deadWindowMs?: number }> = [];
    const original2 = tunnel2.reconfigureTiming.bind(tunnel2);
    tunnel2.reconfigureTiming = (timing) => {
      calls2.push(timing);
      original2(timing);
    };

    const attempt2 = attemptAt(dialer, 1);
    await waitFor("second hello sent", () =>
      attempt2.received.some((m) => m.type === MESSAGE_TYPE.HELLO),
    );
    // Before the welcome the fresh tunnel runs on the fallback: no call yet.
    expect(calls2).toHaveLength(0);

    attempt2.hub.send({ ...makeWelcome(), heartbeatMs: 25_000 });
    await waitFor("second attest sent", () =>
      attempt2.received.some((m) => m.type === MESSAGE_TYPE.ATTEST),
    );
    expect(calls2).toEqual([{ heartbeatMs: 25_000, deadWindowMs: 75_000 }]);

    await session.stop();
  });

  test("33. an invalid timing option fails the attempt instead of arming a broken window", async () => {
    const { session, calls } = makeRig({
      heartbeatMs: 100,
      deadWindowMs: 50,
      reconnect: { nextDelayMs: () => null },
    });
    session.start();

    await waitFor("stopped", () => session.state === "stopped");
    expect(calls.disconnected).toHaveLength(1);
    expect(calls.disconnected[0]?.info.code).toBe(1006);
    expect(calls.disconnected[0]?.info.reason).toContain("deadWindowMs");

    await session.stop();
  });
});
