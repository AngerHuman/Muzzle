/**
 * ExclaveSession <-> HubServer end-to-end tests: both real hosts over one
 * in-memory transport bridge — every `dial` hands a fresh `MemorySocketPair`
 * to the hub listener as a new accept, so both protocol halves run their real
 * state machines with no Bun sockets and no TLS.
 *
 * Timing is wall-clock: every wait polls with a deadline instead of sleeping a
 * fixed amount (same style as `exclave.test.ts` / `hub.test.ts`).
 */

import { describe, expect, test } from "bun:test";
import { MESSAGE_TYPE } from "@muzzle/wire";
import {
  createExclaveSession,
  type ExclaveDialer,
  type ExclaveSession,
  type ExclaveSessionOptions,
  type ExclaveSessionState,
} from "./exclave";
import {
  type AcceptedSocket,
  createHubServer,
  type ExclaveId,
  type HubAuthPort,
  type HubListener,
  type HubNotifyPort,
  type HubOpsPort,
  type HubServer,
  type HubServerOptions,
} from "./hub";
import { MemorySocketPair } from "./test-socket";
import type {
  Attest,
  CertNext,
  Drain,
  DrainAck,
  Enroll,
  EnrollResult,
  ErrorMessage,
  Event,
  EventAck,
  Hello,
  Op,
  OpResult,
  Ready,
  Renew,
  SocketHooks,
  Tunnel,
  TunnelCloseInfo,
  Welcome,
} from "./types";

// ---------------------------------------------------------------------------
// Timing helpers (same contract as exclave.test.ts / hub.test.ts)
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
    min: 1,
    max: 1,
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
    version: 1,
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

function makeReady(): Ready {
  return {
    type: MESSAGE_TYPE.READY,
    capabilities: [],
    sudoEnabled: false,
    expiresAt: "2026-01-01T01:00:00Z",
  };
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
// Transport bridge: one in-memory pair per dial, accepted by the hub listener
// ---------------------------------------------------------------------------

interface Link {
  readonly listener: HubListener;
  readonly dialer: ExclaveDialer;
  readonly dials: number;
}

function createLink(): Link {
  let onAccepted: ((accepted: AcceptedSocket) => void) | null = null;
  let dials = 0;
  const listener: HubListener = {
    listen(cb) {
      onAccepted = cb;
      return Promise.resolve({ close: async () => {} });
    },
  };
  const dialer: ExclaveDialer = {
    async dial() {
      dials++;
      const pair = new MemorySocketPair();
      let hubHooks: SocketHooks | null = null;
      let hubAttached!: () => void;
      const hubAttachedPromise = new Promise<void>((resolve) => {
        hubAttached = resolve;
      });
      const accepted: AcceptedSocket = {
        socket: pair.socketB,
        peer: { fingerprint: `fp-${dials}` },
        attach(hooks) {
          hubHooks = hooks;
          hubAttached();
        },
      };
      onAccepted?.(accepted);
      // Only the hub's attach must have happened when the dial resolves:
      // MemorySocket drops data on a socket that has no hooks yet, so the
      // HELLO would be lost otherwise. The client's attach comes later — the
      // session calls it after the dial returns, once it built the tunnel —
      // so waiting for both here would deadlock.
      await hubAttachedPromise;
      return {
        socket: pair.socketA,
        attach(clientHooks) {
          if (hubHooks === null) throw new Error("hub attached after client");
          pair.connect(clientHooks, hubHooks);
        },
      };
    },
  };
  return {
    listener,
    dialer,
    get dials() {
      return dials;
    },
  };
}

// ---------------------------------------------------------------------------
// Harness: the hub with fake, counted ports
// ---------------------------------------------------------------------------

interface Counters {
  resolvePeer: number;
  onHello: number;
  onAttest: number;
  onEnroll: number;
  onRenew: number;
  onOp: number;
  onEventAck: number;
  onDrainAck: number;
}

interface HubRig {
  server: HubServer;
  counters: Counters;
  dispatchedOps: Array<{ id: ExclaveId; tunnel: Tunnel; op: Op }>;
  eventAcks: Array<{ id: ExclaveId; ack: EventAck }>;
  drainAcks: Array<{ id: ExclaveId; ack: DrainAck }>;
  admittedCalls: Array<{ id: ExclaveId; tunnel: Tunnel; ready: Ready }>;
  evictedCalls: Array<{ id: ExclaveId; oldTunnel: Tunnel; newTunnel: Tunnel }>;
  closedCalls: Array<{ id: ExclaveId; tunnel: Tunnel; info: TunnelCloseInfo }>;
}

interface HubOverrides {
  auth?: Partial<HubAuthPort>;
  /** When set, every dispatched op is answered with this result on its tunnel. */
  answerOp?: (op: Op) => OpResult | null;
  /** Replaces the default op handler (which answers immediately). */
  onOp?: (id: ExclaveId, tunnel: Tunnel, op: Op) => void | Promise<void>;
  server?: Partial<HubServerOptions>;
}

function makeHub(link: Link, overrides: HubOverrides = {}): HubRig {
  const counters: Counters = {
    resolvePeer: 0,
    onHello: 0,
    onAttest: 0,
    onEnroll: 0,
    onRenew: 0,
    onOp: 0,
    onEventAck: 0,
    onDrainAck: 0,
  };
  const dispatchedOps: HubRig["dispatchedOps"] = [];
  const eventAcks: HubRig["eventAcks"] = [];
  const drainAcks: HubRig["drainAcks"] = [];
  const admittedCalls: HubRig["admittedCalls"] = [];
  const evictedCalls: HubRig["evictedCalls"] = [];
  const closedCalls: HubRig["closedCalls"] = [];

  const auth: HubAuthPort = {
    resolvePeer: async (peer) => {
      counters.resolvePeer++;
      const impl = overrides.auth?.resolvePeer;
      return impl !== undefined ? impl(peer) : { ok: true, exclaveId: "exclave-1" };
    },
    onHello: async (id, hello, tunnel) => {
      counters.onHello++;
      const impl = overrides.auth?.onHello;
      return impl !== undefined ? impl(id, hello, tunnel) : { ok: true, welcome: makeWelcome() };
    },
    onAttest: async (id, attest) => {
      counters.onAttest++;
      const impl = overrides.auth?.onAttest;
      return impl !== undefined ? impl(id, attest) : { ok: true, ready: makeReady() };
    },
  };
  const onEnrollImpl = overrides.auth?.onEnroll;
  if (onEnrollImpl !== undefined) {
    auth.onEnroll = async (peer, enroll) => {
      counters.onEnroll++;
      return onEnrollImpl(peer, enroll);
    };
  }
  const onRenewImpl = overrides.auth?.onRenew;
  if (onRenewImpl !== undefined) {
    auth.onRenew = async (id, renew) => {
      counters.onRenew++;
      return onRenewImpl(id, renew);
    };
  }

  const ops: HubOpsPort = {
    onOp: (id, tunnel, op) => {
      counters.onOp++;
      dispatchedOps.push({ id, tunnel, op });
      if (overrides.onOp !== undefined) return overrides.onOp(id, tunnel, op);
      const result = overrides.answerOp?.(op);
      if (result !== null && result !== undefined) tunnel.send(result);
    },
    onEventAck: (id, ack) => {
      counters.onEventAck++;
      eventAcks.push({ id, ack });
    },
    onDrainAck: (id, ack) => {
      counters.onDrainAck++;
      drainAcks.push({ id, ack });
    },
  };

  const notify: HubNotifyPort = {
    onAdmitted: (id, tunnel, ready) => {
      admittedCalls.push({ id, tunnel, ready });
    },
    onEvicted: (id, oldTunnel, newTunnel) => {
      evictedCalls.push({ id, oldTunnel, newTunnel });
    },
    onClosed: (id, tunnel, info) => {
      closedCalls.push({ id, tunnel, info });
    },
  };

  const server = createHubServer({
    listener: link.listener,
    auth,
    ops,
    notify,
    ...overrides.server,
  });

  return {
    server,
    counters,
    dispatchedOps,
    eventAcks,
    drainAcks,
    admittedCalls,
    evictedCalls,
    closedCalls,
  };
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
  /** Handler event names in call order, for ordering assertions. */
  order: string[];
}

interface SessionRig {
  session: ExclaveSession;
  calls: Calls;
}

type SessionOverrides = Omit<Partial<ExclaveSessionOptions>, "dialer" | "handlers">;

function makeSession(link: Link, overrides: SessionOverrides = {}): SessionRig {
  const calls: Calls = {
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
    order: [],
  };
  const session = createExclaveSession({
    dialer: link.dialer,
    buildHello: () => makeHello(),
    buildAttest: () => makeAttest(),
    ...overrides,
    handlers: {
      onStateChange: (state) => {
        calls.states.push(state);
      },
      onConnected: (tunnel, ready, gen) => {
        calls.connecteds.push({ tunnel, ready, gen });
        calls.order.push("connected");
      },
      onDisconnected: (info, gen) => {
        calls.disconnected.push({ info, gen });
        calls.order.push("disconnected");
      },
      onWelcome: (welcome, gen) => {
        calls.welcomes.push({ welcome, gen });
        calls.order.push("welcome");
      },
      onReady: (ready, gen) => {
        calls.readys.push({ ready, gen });
        calls.order.push("ready");
      },
      onResult: (result) => {
        calls.results.push(result);
        calls.order.push("result");
      },
      onOpError: (error) => {
        calls.opErrors.push(error);
        calls.order.push("opError");
      },
      onEvent: (event) => {
        calls.events.push(event);
        calls.order.push("event");
      },
      onDrain: (drain) => {
        calls.drains.push(drain);
        calls.order.push("drain");
      },
      onEnrollResult: (result) => {
        calls.enrollResults.push(result);
        calls.order.push("enrollResult");
      },
    },
  });
  return { session, calls };
}

/** Stops every session and shuts the hub down, so the suite never hangs. */
async function dispose(hub: HubRig, ...sessions: ExclaveSession[]): Promise<void> {
  for (const session of sessions) await session.stop();
  await hub.server.close();
}

/** The hub's onHello decision, for the hanging-handshake tests below. */
type HelloDecision = Awaited<ReturnType<HubAuthPort["onHello"]>>;

function hangingHello(): () => Promise<HelloDecision> {
  return () => new Promise<HelloDecision>(() => {});
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("hosts e2e: ExclaveSession <-> HubServer over a MemorySocketPair link", () => {
  test("1. full lifecycle: connect, op/result, event/ack, drain/close, notifications", async () => {
    const link = createLink();
    const hub = makeHub(link, { answerOp: (op) => makeOpResult(op.opId) });
    const rig = makeSession(link);
    await hub.server.listen();
    rig.session.start();

    await waitFor("connected", () => rig.session.state === "connected");
    expect(rig.session.phase).toBe("ready");

    // The session sends an op; the hub dispatches it and answers on its tunnel.
    expect(rig.session.send(makeOp(1))).toBe(true);
    await waitFor("op dispatched", () => hub.counters.onOp === 1);
    expect(hub.dispatchedOps[0]?.id).toBe("exclave-1");
    expect(hub.dispatchedOps[0]?.op.opId).toBe(1);
    await waitFor("result arrives", () => rig.calls.results.length === 1);
    expect(rig.calls.results[0]?.opId).toBe(1);

    // The hub sends an event; the session acks it and the hub records the ack.
    hub.server.getTunnel("exclave-1")?.send(makeEvent(42));
    await waitFor("event arrives", () => rig.calls.events.length === 1);
    expect(rig.calls.events[0]?.eventId).toBe(42);
    await waitFor("event acked", () => hub.counters.onEventAck === 1);
    expect(hub.eventAcks[0]?.ack.eventId).toBe(42);

    // Drain: the session acks, the hub closes 1000, the session stops (no policy).
    expect(hub.server.drain("exclave-1", { deadlineMs: 2000, reason: "maintenance" })).toBe(true);
    await waitFor("drain arrives", () => rig.calls.drains.length === 1);
    expect(rig.calls.drains[0]?.reason).toBe("maintenance");
    expect(rig.session.phase).toBe("draining");
    await waitFor("drain acked", () => hub.counters.onDrainAck === 1);
    await waitFor("stopped", () => rig.session.state === "stopped");
    expect(rig.calls.disconnected).toHaveLength(1);
    expect(rig.calls.disconnected[0]?.info.code).toBe(1000);

    // Notifications fired exactly once.
    expect(hub.admittedCalls).toHaveLength(1);
    expect(hub.admittedCalls[0]?.id).toBe("exclave-1");
    expect(hub.closedCalls).toHaveLength(1);
    expect(hub.closedCalls[0]?.info.code).toBe(1000);

    await dispose(hub, rig.session);
  });

  test("2. auto-renew: RENEW reaches the hub, CERT_NEXT reaches the handler", async () => {
    const link = createLink();
    const hub = makeHub(link, {
      auth: { onRenew: async () => ({ ok: true, certNext: makeCertNext() }) },
    });
    const certNexts: CertNext[] = [];
    const rig = makeSession(link, {
      autoRenew: {
        shouldRenew: () => true,
        renewDelayMs: 5,
        buildRenew: () => makeRenew(),
        onCertNext: async (certNext) => {
          certNexts.push(certNext);
        },
      },
    });
    await hub.server.listen();
    rig.session.start();

    await waitFor("connected", () => rig.session.state === "connected");
    await waitFor("renew dispatched", () => hub.counters.onRenew === 1);
    await waitFor("certNext dispatched", () => certNexts.length === 1);
    expect(certNexts[0]).toMatchObject({ type: MESSAGE_TYPE.CERT_NEXT });
    // The session survives the renewal.
    expect(rig.session.state).toBe("connected");

    await dispose(hub, rig.session);
  });

  test("3. enroll e2e: ENROLL in, ENROLL_RESULT out, session stops, registry empty", async () => {
    const link = createLink();
    const hub = makeHub(link, {
      auth: {
        resolvePeer: async () => ({ ok: true, exclaveId: null }),
        onEnroll: async () => ({ ok: true, result: makeEnrollResult() }),
      },
    });
    const rig = makeSession(link, { enroll: () => makeEnroll() });
    await hub.server.listen();
    rig.session.start();

    await waitFor("enroll dispatched", () => hub.counters.onEnroll === 1);
    await waitFor("enroll result dispatched", () => rig.calls.enrollResults.length === 1);
    expect(rig.calls.enrollResults[0]).toMatchObject({
      type: MESSAGE_TYPE.ENROLL_RESULT,
      agentId: "agent-1",
    });
    await waitFor("stopped", () => rig.session.state === "stopped");

    expect(rig.calls.disconnected).toHaveLength(1);
    expect(rig.calls.disconnected[0]?.info.code).toBe(1000);
    expect(hub.server.tunnels.size).toBe(0);
    // The final ENROLL_RESULT reached its handler before onDisconnected.
    const relevant = rig.calls.order.filter(
      (event) => event === "enrollResult" || event === "disconnected",
    );
    expect(relevant).toEqual(["enrollResult", "disconnected"]);

    await dispose(hub, rig.session);
  });

  test("4. reconnect: the hub closes the tunnel, gen 2 reconnects, two admissions", async () => {
    const link = createLink();
    // A slow identity lookup makes the bridge's attach wait load-bearing: the
    // hub wires its side later than the dial, like a real TLS accept will.
    const hub = makeHub(link, {
      auth: {
        resolvePeer: async () => {
          await sleep(1);
          return { ok: true, exclaveId: "exclave-1" };
        },
      },
    });
    const rig = makeSession(link, { reconnect: { nextDelayMs: () => 0 } });
    await hub.server.listen();
    rig.session.start();

    await waitFor("connected", () => rig.session.state === "connected");
    expect(rig.session.connectGen).toBe(1);
    expect(link.dials).toBe(1);

    hub.server.getTunnel("exclave-1")?.close(1000, "hub shutdown");

    await waitFor("gen 2", () => rig.session.connectGen === 2);
    await waitFor("reconnected", () => rig.session.state === "connected");
    expect(link.dials).toBe(2);
    expect(hub.admittedCalls).toHaveLength(2);
    expect(hub.server.getTunnel("exclave-1")).toBe(hub.admittedCalls[1]?.tunnel);
    // The old tunnel was closed before the new one was admitted: no eviction.
    expect(hub.evictedCalls).toHaveLength(0);
    expect(rig.calls.states).toContain("backoff");
    expect(rig.calls.disconnected).toHaveLength(1);
    expect(rig.calls.disconnected[0]?.info.code).toBe(1000);

    await dispose(hub, rig.session);
  });

  test("5. eviction: a second session with the same exclaveId supersedes the first", async () => {
    const link = createLink();
    const hub = makeHub(link);
    const a = makeSession(link, { reconnect: { nextDelayMs: () => null } });
    const b = makeSession(link);
    await hub.server.listen();

    a.session.start();
    await waitFor("A connected", () => a.session.state === "connected");
    b.session.start();
    await waitFor("B connected", () => b.session.state === "connected");

    await waitFor("eviction notified", () => hub.evictedCalls.length === 1);
    expect(hub.evictedCalls[0]?.id).toBe("exclave-1");
    expect(hub.evictedCalls[0]?.oldTunnel).toBe(hub.admittedCalls[0]?.tunnel);
    expect(hub.evictedCalls[0]?.newTunnel).toBe(hub.admittedCalls[1]?.tunnel);
    expect(hub.server.getTunnel("exclave-1")).toBe(hub.admittedCalls[1]?.tunnel);
    expect(hub.admittedCalls).toHaveLength(2);

    // A lost the slot with 4410 and stopped (its policy forbids reconnect).
    await waitFor("A stopped", () => a.session.state === "stopped");
    expect(a.calls.disconnected).toHaveLength(1);
    expect(a.calls.disconnected[0]?.info.code).toBe(4410);
    expect(b.session.state).toBe("connected");

    await dispose(hub, a.session, b.session);
  });

  test("6. session handshake timeout: a hanging onHello stops the session with 4408", async () => {
    const link = createLink();
    const hub = makeHub(link, { auth: { onHello: hangingHello() } });
    const rig = makeSession(link, { handshakeTimeoutMs: 20 });
    await hub.server.listen();
    rig.session.start();

    await waitFor("stopped", () => rig.session.state === "stopped");
    expect(rig.calls.disconnected).toHaveLength(1);
    expect(rig.calls.disconnected[0]?.info.code).toBe(4408);
    // The session's own timer fired, not the hub's.
    expect(rig.calls.disconnected[0]?.info.initiatedBy).toBe("local");

    await dispose(hub, rig.session);
  });

  test("7. hub handshake timeout: the hub's 4408 close reaches the session", async () => {
    const link = createLink();
    const hub = makeHub(link, {
      auth: { onHello: hangingHello() },
      server: { handshakeTimeoutMs: 20 },
    });
    const rig = makeSession(link, { handshakeTimeoutMs: 1000 });
    await hub.server.listen();
    rig.session.start();

    await waitFor("stopped", () => rig.session.state === "stopped");
    expect(rig.calls.disconnected).toHaveLength(1);
    expect(rig.calls.disconnected[0]?.info.code).toBe(4408);
    // The close came from the hub, not from the session's own (1000 ms) timer.
    expect(rig.calls.disconnected[0]?.info.initiatedBy).toBe("peer");

    await dispose(hub, rig.session);
  });

  test("8. final error before close: onOpError precedes onDisconnected", async () => {
    const link = createLink();
    const hub = makeHub(link);
    const rig = makeSession(link);
    await hub.server.listen();
    rig.session.start();

    await waitFor("connected", () => rig.session.state === "connected");

    const hubTunnel = hub.server.getTunnel("exclave-1");
    expect(hubTunnel).toBeDefined();
    hubTunnel?.send(makeErrorMessage());
    hubTunnel?.close(1000, "done");

    await waitFor("disconnected", () => rig.calls.order.includes("disconnected"));
    const relevant = rig.calls.order.filter(
      (event) => event === "opError" || event === "disconnected",
    );
    expect(relevant).toEqual(["opError", "disconnected"]);
    expect(rig.calls.opErrors).toHaveLength(1);
    expect(rig.session.state).toBe("stopped");

    await dispose(hub, rig.session);
  });

  test("9. maxInflight gates a third op until a slot frees", async () => {
    const link = createLink();
    const started: number[] = [];
    const gates: Array<() => void> = [];
    const hub = makeHub(link, {
      onOp: (_id, _tunnel, op) =>
        new Promise<void>((resolve) => {
          started.push(op.opId);
          gates.push(resolve);
        }),
    });
    const rig = makeSession(link);
    await hub.server.listen();
    rig.session.start();
    await waitFor("connected", () => rig.session.state === "connected");

    expect(rig.session.send(makeOp(1))).toBe(true);
    expect(rig.session.send(makeOp(2))).toBe(true);
    expect(rig.session.send(makeOp(3))).toBe(true);

    // The welcome allows two in flight; the third waits for a slot.
    await waitFor("two ops start", () => started.length === 2);
    await sleep(20);
    expect(started).toEqual([1, 2]);

    gates[0]?.();
    await waitFor("the third op starts", () => started.length === 3);
    expect(started).toEqual([1, 2, 3]);

    gates[1]?.();
    gates[2]?.();
    await dispose(hub, rig.session);
  });

  test("10. a hello rejection reaches the session as an error and a terminal close", async () => {
    const link = createLink();
    const hub = makeHub(link, {
      auth: {
        onHello: async () => ({
          ok: false,
          code: 4401,
          errorCode: "bad_nonce",
          reason: "nonce expired",
        }),
      },
    });
    const rig = makeSession(link);
    await hub.server.listen();
    rig.session.start();

    await waitFor("the error arrives", () => rig.calls.opErrors.length === 1);
    expect(rig.calls.opErrors[0]).toMatchObject({ opId: null, code: "bad_nonce" });

    await waitFor("stopped", () => rig.session.state === "stopped");
    expect(rig.calls.disconnected[0]?.info.code).toBe(4401);
    expect(rig.calls.readys).toHaveLength(0);
    expect(hub.server.tunnels.size).toBe(0);
    expect(hub.admittedCalls).toHaveLength(0);

    await dispose(hub, rig.session);
  });
});
