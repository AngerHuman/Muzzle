/**
 * HubServer integration tests: the host drives the hub half of the protocol
 * over the in-memory socket pair, with fake listener/auth/ops/notify ports.
 *
 * Timing is wall-clock: every wait polls with a deadline instead of sleeping a
 * fixed amount (same style as `tunnel.test.ts`).
 */

import { describe, expect, test } from "bun:test";
import {
  decodeFrame,
  EventAck,
  MESSAGE_TYPE,
  WireFrameReader,
  type WireMessage as WireFrameUnion,
} from "@muzzle/wire";
import { MemorySocket, MemorySocketPair } from "../test/test-socket";
import type {
  AcceptedSocket,
  ExclaveId,
  HubAuthPort,
  HubListener,
  HubNotifyPort,
  HubOpsPort,
  HubServer,
  HubServerOptions,
} from "./hub";
import { createHubServer } from "./hub";
import { createTunnel } from "./tunnel";
import type {
  Attest,
  ByteSocket,
  DrainAck,
  Enroll,
  EnrollResult,
  Hello,
  Op,
  Ready,
  Tunnel,
  TunnelCloseInfo,
  Welcome,
  WireMessage,
} from "./types";

// ---------------------------------------------------------------------------
// Timing helpers (same contract as tunnel.test.ts)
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

/**
 * Counts only interval timers: the polling helpers above use setTimeout, so
 * patching just setInterval/clearInterval keeps the counts free of poll
 * noise while still proving the keepalive pair is re-armed and disarmed.
 */
function patchIntervals(): { counts: { created: number; cleared: number }; restore: () => void } {
  const counts = { created: 0, cleared: 0 };
  const origSI = globalThis.setInterval;
  const origCI = globalThis.clearInterval;
  globalThis.setInterval = ((handler: Bun.TimerHandler, ms?: number) => {
    counts.created++;
    return origSI(handler, ms);
  }) as unknown as typeof globalThis.setInterval;
  globalThis.clearInterval = ((handle?: number | Timer) => {
    if (handle !== undefined) counts.cleared++;
    origCI(handle);
  }) as unknown as typeof globalThis.clearInterval;
  return {
    counts,
    restore: () => {
      globalThis.setInterval = origSI;
      globalThis.clearInterval = origCI;
    },
  };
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

function makeWelcome(limits?: Partial<Welcome["limits"]>): Welcome {
  const welcome: Welcome = {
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
  if (limits !== undefined) welcome.limits = { ...welcome.limits, ...limits };
  return welcome;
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

function makeOp(opId: number): Op {
  return {
    type: MESSAGE_TYPE.OP,
    opId,
    method: "test.method",
    params: { i: opId },
    deadlineMs: 5000,
  };
}

function makeDrainAck(): DrainAck {
  return { type: MESSAGE_TYPE.DRAIN_ACK, inFlight: 0 };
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

// ---------------------------------------------------------------------------
// Harness: one accepted connection over a MemorySocketPair
// ---------------------------------------------------------------------------

interface Conn {
  accepted: AcceptedSocket;
  socketA: MemorySocket;
  received: WireMessage[];
  /** The client half; defined once the hub has attached and started it. */
  client: Tunnel | undefined;
}

function makeConn(): Conn {
  const pair = new MemorySocketPair();
  const received: WireMessage[] = [];
  const accepted: AcceptedSocket = {
    socket: pair.socketA,
    peer: { fingerprint: "fp" },
    attach(hooks) {
      const handle = createTunnel({ socket: pair.socketB });
      conn.client = handle.tunnel;
      pair.connect(hooks, handle.hooks);
      handle.tunnel.start();
      void (async () => {
        for await (const message of handle.tunnel.listen()) {
          received.push(message);
          // Mirror the exclave session (`exclave.ts`): an EVENT is acked
          // right away, so hub tests observe the onEventAck dispatch for free.
          if (message.type === MESSAGE_TYPE.EVENT) {
            handle.tunnel.send(EventAck.build({ eventId: message.eventId }));
          }
        }
      })();
    },
  };
  const conn: Conn = {
    accepted,
    socketA: pair.socketA,
    received,
    client: undefined,
  };
  return conn;
}

/** Waits until the hub has attached the client half and returns it. */
async function clientOf(conn: Conn): Promise<Tunnel> {
  await waitFor("client attached", () => conn.client !== undefined);
  const client = conn.client;
  if (client === undefined) throw new Error("client tunnel missing");
  return client;
}

/** Full handshake: HELLO → WELCOME → ATTEST → READY. Returns the client half. */
async function handshakeToReady(conn: Conn): Promise<Tunnel> {
  const client = await clientOf(conn);
  client.send(makeHello());
  await waitFor("welcome arrives", () =>
    conn.received.some((m) => m.type === MESSAGE_TYPE.WELCOME),
  );
  client.send(makeAttest());
  await waitFor("ready arrives", () => conn.received.some((m) => m.type === MESSAGE_TYPE.READY));
  return client;
}

// ---------------------------------------------------------------------------
// Harness: the server with fake, counted ports
// ---------------------------------------------------------------------------

interface Counters {
  resolvePeer: number;
  onHello: number;
  onAttest: number;
  onEnroll: number;
  onRenew: number;
  onOp: number;
  onEphemeralOp: number;
  onEventAck: number;
  onDrainAck: number;
}

interface TestHub {
  server: HubServer;
  counters: Counters;
  admittedCalls: Array<{ id: ExclaveId; tunnel: Tunnel; ready: Ready }>;
  evictedCalls: Array<{ id: ExclaveId; oldTunnel: Tunnel; newTunnel: Tunnel }>;
  conflictCalls: Array<{ id: ExclaveId; existingTunnel: Tunnel; challenger: Tunnel }>;
  closedCalls: Array<{ id: ExclaveId; tunnel: Tunnel; info: TunnelCloseInfo }>;
  admissionFailedCalls: Array<{ id: ExclaveId; tunnel: Tunnel }>;
  conns: Conn[];
  accept(): Conn;
  readonly listenerCloseCalls: number;
}

interface TestHubOverrides {
  auth?: Partial<HubAuthPort>;
  ops?: Partial<HubOpsPort>;
  notify?: Partial<HubNotifyPort>;
  server?: Partial<HubServerOptions>;
}

function createTestHub(overrides: TestHubOverrides = {}): TestHub {
  const counters: Counters = {
    resolvePeer: 0,
    onHello: 0,
    onAttest: 0,
    onEnroll: 0,
    onRenew: 0,
    onOp: 0,
    onEphemeralOp: 0,
    onEventAck: 0,
    onDrainAck: 0,
  };
  const admittedCalls: TestHub["admittedCalls"] = [];
  const evictedCalls: TestHub["evictedCalls"] = [];
  const conflictCalls: TestHub["conflictCalls"] = [];
  const closedCalls: TestHub["closedCalls"] = [];
  const admissionFailedCalls: TestHub["admissionFailedCalls"] = [];
  const conns: Conn[] = [];
  const listenerState = { closeCalls: 0 };

  let captured: ((accepted: AcceptedSocket) => void) | null = null;
  const listener: HubListener = {
    listen(onAccepted) {
      captured = onAccepted;
      return Promise.resolve({
        close: () => {
          listenerState.closeCalls++;
          return Promise.resolve();
        },
      });
    },
  };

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
    onAttest: async (id, attest, tunnel) => {
      counters.onAttest++;
      const impl = overrides.auth?.onAttest;
      return impl !== undefined ? impl(id, attest, tunnel) : { ok: true, ready: makeReady() };
    },
  };
  if (overrides.auth?.onEnroll !== undefined) {
    const impl = overrides.auth.onEnroll;
    auth.onEnroll = async (peer, enroll) => {
      counters.onEnroll++;
      return impl(peer, enroll);
    };
  }
  if (overrides.auth?.onRenew !== undefined) {
    const impl = overrides.auth.onRenew;
    auth.onRenew = async (id, renew) => {
      counters.onRenew++;
      return impl(id, renew);
    };
  }

  const ops: HubOpsPort = {
    onOp: (id, tunnel, op) => {
      counters.onOp++;
      return overrides.ops?.onOp?.(id, tunnel, op);
    },
    onEventAck: (id, ack) => {
      counters.onEventAck++;
      overrides.ops?.onEventAck?.(id, ack);
    },
    onDrainAck: (id, ack) => {
      counters.onDrainAck++;
      overrides.ops?.onDrainAck?.(id, ack);
    },
  };
  if (overrides.ops?.onEphemeralOp !== undefined) {
    const impl = overrides.ops.onEphemeralOp;
    ops.onEphemeralOp = (id, tunnel, op) => {
      counters.onEphemeralOp++;
      return impl(id, tunnel, op);
    };
  }
  if (overrides.ops?.onOpCancel !== undefined) {
    const impl = overrides.ops.onOpCancel;
    ops.onOpCancel = (id, cancel) => impl(id, cancel);
  }

  const notify: HubNotifyPort = {
    onAdmitted: (id, tunnel, ready, peer) => {
      admittedCalls.push({ id, tunnel, ready });
      overrides.notify?.onAdmitted?.(id, tunnel, ready, peer);
    },
    onEvicted: (id, oldTunnel, newTunnel) => {
      evictedCalls.push({ id, oldTunnel, newTunnel });
      overrides.notify?.onEvicted?.(id, oldTunnel, newTunnel);
    },
    onConflict: (id, existingTunnel, challenger, peer) => {
      conflictCalls.push({ id, existingTunnel, challenger });
      overrides.notify?.onConflict?.(id, existingTunnel, challenger, peer);
    },
    onClosed: (id, tunnel, info) => {
      closedCalls.push({ id, tunnel, info });
      overrides.notify?.onClosed?.(id, tunnel, info);
    },
    onAdmissionFailed: (id, tunnel, peer) => {
      admissionFailedCalls.push({ id, tunnel });
      overrides.notify?.onAdmissionFailed?.(id, tunnel, peer);
    },
  };

  const server = createHubServer({
    listener,
    auth,
    ops,
    notify,
    ...overrides.server,
  });

  function accept(): Conn {
    if (captured === null) throw new Error("accept() before server.listen()");
    const conn = makeConn();
    conns.push(conn);
    captured(conn.accepted);
    return conn;
  }

  return {
    server,
    counters,
    admittedCalls,
    evictedCalls,
    conflictCalls,
    closedCalls,
    admissionFailedCalls,
    conns,
    accept,
    get listenerCloseCalls() {
      return listenerState.closeCalls;
    },
  };
}

/** Hard-closes every client half and shuts the server down. */
async function teardown(hub: TestHub): Promise<void> {
  for (const conn of hub.conns) {
    conn.client?.close(1000, "test done", { hard: true });
  }
  await hub.server.close();
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("createHubServer", () => {
  test("1. resolvePeer reject is a zero-state close", async () => {
    const hub = createTestHub({
      auth: {
        resolvePeer: async () => ({ ok: false, code: 4403, reason: "unknown fingerprint" }),
      },
    });
    await hub.server.listen();
    const conn = hub.accept();

    await waitFor("the socket is terminated", () => conn.socketA.done);
    expect(hub.server.tunnels.size).toBe(0);
    expect(hub.counters.resolvePeer).toBe(1);
    expect(hub.counters.onHello).toBe(0);
    expect(hub.counters.onAttest).toBe(0);
    expect(hub.admittedCalls).toHaveLength(0);
    expect(hub.closedCalls).toHaveLength(0);
    expect(conn.client).toBeUndefined();
    expect(conn.received).toHaveLength(0);

    await teardown(hub);
    expect(hub.listenerCloseCalls).toBe(1);
  });

  test("1c. a stalled resolvePeer is bounded and closes the socket (T3)", async () => {
    const hub = createTestHub({
      auth: {
        // Never settles: the bound must fire and reject the socket.
        resolvePeer: () => new Promise(() => {}),
      },
      server: { resolvePeerTimeoutMs: 50 },
    });
    await hub.server.listen();
    const conn = hub.accept();

    await waitFor("the socket is terminated", () => conn.socketA.done);
    expect(hub.server.tunnels.size).toBe(0);
    expect(hub.counters.onHello).toBe(0);
    expect(hub.admittedCalls).toHaveLength(0);
    expect(hub.admissionFailedCalls).toHaveLength(0);

    await teardown(hub);
  });

  test("1d. a resolvePeer that settles after its bound cannot admit (T3)", async () => {
    let finish!: (value: { ok: true; exclaveId: string }) => void;
    const hub = createTestHub({
      auth: {
        resolvePeer: () =>
          new Promise<{ ok: true; exclaveId: string }>((resolve) => {
            finish = resolve;
          }),
      },
      server: { resolvePeerTimeoutMs: 50 },
    });
    await hub.server.listen();
    const conn = hub.accept();

    await waitFor("the socket is terminated", () => conn.socketA.done);
    // The late resolution must not create a tunnel or revive the dead socket.
    finish({ ok: true, exclaveId: "exclave-1" });
    await sleep(20);
    expect(hub.server.tunnels.size).toBe(0);
    expect(hub.counters.onHello).toBe(0);
    expect(hub.admittedCalls).toHaveLength(0);

    await teardown(hub);
  });

  test("1b. resolvePeer reject sends a BYE with its code", async () => {
    let captured: ((accepted: AcceptedSocket) => void) | null = null;
    const listener: HubListener = {
      listen(onAccepted) {
        captured = onAccepted;
        return Promise.resolve({ close: async () => {} });
      },
    };
    const auth: HubAuthPort = {
      resolvePeer: async () => ({ ok: false, code: 4403, reason: "revoked" }),
      onHello: async () => {
        throw new Error("not reached");
      },
      onAttest: async () => {
        throw new Error("not reached");
      },
    };
    const server = createHubServer({
      listener,
      auth,
      ops: { onOp: () => {} },
      handshakeTimeoutMs: 100,
    });
    await server.listen();

    const pair = new MemorySocketPair();
    const reader = new WireFrameReader();
    const frames: WireFrameUnion[] = [];
    pair.connect(
      { onData() {}, onDrain() {}, onClose() {}, onError() {} },
      {
        onData(chunk) {
          for (const frame of reader.push(chunk)) frames.push(decodeFrame(frame));
        },
        onDrain() {},
        onClose() {},
        onError() {},
      },
    );
    const acceptCallback = captured as ((accepted: AcceptedSocket) => void) | null;
    if (acceptCallback === null) throw new Error("listener did not capture the callback");
    acceptCallback({
      socket: pair.socketA,
      peer: { fingerprint: "fp" },
      attach() {
        throw new Error("a rejected peer must not be attached");
      },
    });

    await waitFor("the bye arrives", () => frames.some((m) => m.type === MESSAGE_TYPE.BYE));
    expect(frames.find((m) => m.type === MESSAGE_TYPE.BYE)).toMatchObject({
      code: 4403,
      reason: "revoked",
    });

    await server.close();
  });

  test("2. null exclaveId without onEnroll is a zero-state close", async () => {
    const hub = createTestHub({
      auth: { resolvePeer: async () => ({ ok: true, exclaveId: null }) },
    });
    await hub.server.listen();
    const conn = hub.accept();

    await waitFor("the socket is terminated", () => conn.socketA.done);
    expect(hub.server.tunnels.size).toBe(0);
    expect(hub.counters.resolvePeer).toBe(1);
    expect(hub.closedCalls).toHaveLength(0);

    await teardown(hub);
  });

  test("3. hello -> welcome -> attest -> ready admits the tunnel", async () => {
    const hub = createTestHub();
    await hub.server.listen();
    const conn = hub.accept();

    const client = await handshakeToReady(conn);

    expect(hub.counters.onHello).toBe(1);
    expect(hub.counters.onAttest).toBe(1);
    const tunnel = hub.server.getTunnel("exclave-1");
    expect(tunnel).toBeDefined();
    expect(hub.server.tunnels.has("exclave-1")).toBe(true);
    expect(hub.server.getTunnel("nope")).toBeUndefined();
    expect(hub.admittedCalls).toHaveLength(1);
    expect(hub.admittedCalls[0]?.id).toBe("exclave-1");
    expect(hub.admittedCalls[0]?.tunnel).toBe(tunnel);
    expect(client.state).toBe("open");

    await teardown(hub);
  });

  test("4. onHello reject: error message, close code, empty registry", async () => {
    const hub = createTestHub({
      auth: {
        onHello: async () => ({
          ok: false,
          code: 4401,
          errorCode: "bad_nonce",
          reason: "nonce expired",
          retryAfterMs: 500,
        }),
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await clientOf(conn);

    client.send(makeHello());
    await waitFor("the error arrives", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.ERROR),
    );
    const error = conn.received.find((m) => m.type === MESSAGE_TYPE.ERROR);
    expect(error).toMatchObject({ opId: null, code: "bad_nonce", retryable: true });

    const info = await client.closed;
    expect(info.code).toBe(4401);
    expect(info.reason).toBe("nonce expired");
    expect(info.retryAfterMs).toBe(500);
    expect(info.initiatedBy).toBe("peer");

    expect(hub.server.tunnels.size).toBe(0);
    expect(hub.admittedCalls).toHaveLength(0);
    expect(hub.closedCalls).toHaveLength(0);

    await teardown(hub);
  });

  test("5. onAttest reject closes the tunnel and keeps the registry empty", async () => {
    const hub = createTestHub({
      auth: {
        onAttest: async () => ({ ok: false, code: 4403, reason: "posture rejected" }),
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await clientOf(conn);

    client.send(makeHello());
    await waitFor("welcome arrives", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.WELCOME),
    );
    client.send(makeAttest());

    await waitFor("the attest error arrives", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.ERROR),
    );
    expect(conn.received.find((m) => m.type === MESSAGE_TYPE.ERROR)).toMatchObject({
      opId: null,
      code: "attest_rejected",
      retryable: false,
    });

    const info = await client.closed;
    expect(info.code).toBe(4403);
    expect(info.reason).toBe("posture rejected");
    expect(hub.counters.onAttest).toBe(1);
    expect(hub.server.tunnels.size).toBe(0);
    expect(hub.admittedCalls).toHaveLength(0);

    await teardown(hub);
  });

  test("6. ATTEST before HELLO closes with 1002", async () => {
    const hub = createTestHub();
    await hub.server.listen();
    const conn = hub.accept();
    const client = await clientOf(conn);

    client.send(makeAttest());
    const info = await client.closed;
    expect(info.code).toBe(1002);
    expect(hub.counters.onAttest).toBe(0);
    expect(hub.counters.onHello).toBe(0);

    await teardown(hub);
  });

  test("7. enroll-only connection: ENROLL resolves, result is sent, tunnel closes 1000", async () => {
    const hub = createTestHub({
      auth: {
        resolvePeer: async () => ({ ok: true, exclaveId: null }),
        onEnroll: async () => ({ ok: true, result: makeEnrollResult() }),
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await clientOf(conn);

    client.send(makeEnroll());
    await waitFor("the enroll result arrives", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.ENROLL_RESULT),
    );

    const info = await client.closed;
    expect(info.code).toBe(1000);
    expect(info.reason).toBe("enrolled");

    expect(hub.counters.onEnroll).toBe(1);
    expect(hub.server.tunnels.size).toBe(0);
    expect(hub.admittedCalls).toHaveLength(0);
    expect(hub.closedCalls).toHaveLength(0);

    await teardown(hub);
  });

  test("8. enroll-only connection rejects HELLO with 1002", async () => {
    const hub = createTestHub({
      auth: {
        resolvePeer: async () => ({ ok: true, exclaveId: null }),
        onEnroll: async () => ({ ok: true, result: makeEnrollResult() }),
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await clientOf(conn);

    client.send(makeHello());
    const info = await client.closed;
    expect(info.code).toBe(1002);
    expect(hub.counters.onEnroll).toBe(0);
    expect(hub.counters.onHello).toBe(0);

    await teardown(hub);
  });

  test("9. evict-old: a second tunnel supersedes the first", async () => {
    const hub = createTestHub();
    await hub.server.listen();

    const first = hub.accept();
    const firstClient = await handshakeToReady(first);
    const firstTunnel = hub.server.getTunnel("exclave-1");
    expect(firstTunnel).toBeDefined();

    const second = hub.accept();
    await handshakeToReady(second);

    const secondTunnel = hub.server.getTunnel("exclave-1");
    expect(secondTunnel).toBeDefined();
    expect(secondTunnel).not.toBe(firstTunnel);

    expect(hub.evictedCalls).toHaveLength(1);
    expect(hub.evictedCalls[0]?.id).toBe("exclave-1");
    expect(hub.evictedCalls[0]?.oldTunnel).toBe(firstTunnel);
    expect(hub.evictedCalls[0]?.newTunnel).toBe(secondTunnel);

    const info = await firstClient.closed;
    expect(info.code).toBe(4410);
    expect(info.reason).toBe("superseded");
    expect(info.initiatedBy).toBe("peer");

    // The old tunnel's cleanup must not drop the new one from the registry.
    await waitFor("the old tunnel's close notification", () => hub.closedCalls.length === 1);
    expect(hub.closedCalls[0]?.info.code).toBe(4410);
    expect(hub.server.getTunnel("exclave-1")).toBe(secondTunnel);
    expect(hub.admittedCalls).toHaveLength(2);

    await teardown(hub);
  });

  test("10. reject-new: the challenger is refused with 4409 and a retry hint", async () => {
    const hub = createTestHub({
      server: { slotPolicy: "reject-new" },
    });
    await hub.server.listen();

    const incumbent = hub.accept();
    const incumbentClient = await handshakeToReady(incumbent);
    const incumbentTunnel = hub.server.getTunnel("exclave-1");
    expect(incumbentTunnel).toBeDefined();

    const challenger = hub.accept();
    const challengerClient = await clientOf(challenger);
    challengerClient.send(makeHello());
    await waitFor("the challenger's welcome arrives", () =>
      challenger.received.some((m) => m.type === MESSAGE_TYPE.WELCOME),
    );
    challengerClient.send(makeAttest());

    const info = await challengerClient.closed;
    expect(info.code).toBe(4409);
    expect(info.reason).toBe("session_conflict");
    expect(info.retryAfterMs).toBe(1000);

    expect(hub.server.getTunnel("exclave-1")).toBe(incumbentTunnel);
    expect(incumbentClient.state).toBe("open");
    expect(incumbentTunnel?.state).toBe("open");
    expect(hub.evictedCalls).toHaveLength(0);
    expect(hub.admittedCalls).toHaveLength(1);

    await teardown(hub);
  });

  test("11. OP dispatches while ready; after drain it gets a retryable error", async () => {
    const hub = createTestHub();
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    client.send(makeOp(1));
    await waitFor("the op is dispatched", () => hub.counters.onOp === 1);

    expect(hub.server.drain("unknown", { deadlineMs: 5000, reason: "nobody" })).toBe(false);
    expect(hub.server.drain("exclave-1", { deadlineMs: 5000, reason: "maintenance" })).toBe(true);
    await waitFor("the client sees DRAIN", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.DRAIN),
    );

    client.send(makeOp(2));
    await waitFor("the draining error arrives", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.ERROR),
    );
    const error = conn.received.find((m) => m.type === MESSAGE_TYPE.ERROR);
    expect(error).toMatchObject({
      opId: 2,
      code: "draining",
      message: "tunnel is draining",
      retryable: true,
    });

    // The refused op was not dispatched, and the tunnel lives until DRAIN_ACK.
    expect(hub.counters.onOp).toBe(1);
    expect(hub.server.getTunnel("exclave-1")?.state).toBe("open");
    expect(client.state).toBe("open");

    // A raced renewal is tolerated and refused the same way, with a null opId.
    client.send({ type: MESSAGE_TYPE.RENEW, newCertPem: "pem", nonce: "nonce" });
    await waitFor("the renew error arrives", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.ERROR && m.opId === null),
    );
    expect(
      conn.received.find((m) => m.type === MESSAGE_TYPE.ERROR && m.opId === null),
    ).toMatchObject({ code: "draining", retryable: true });

    // Drain is a one-way trip.
    expect(hub.server.drain("exclave-1", { deadlineMs: 5000, reason: "again" })).toBe(false);

    await teardown(hub);
  });

  test("12. drain -> DRAIN -> DRAIN_ACK closes the tunnel as drained", async () => {
    const hub = createTestHub();
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    expect(hub.server.drain("exclave-1", { deadlineMs: 5000, reason: "shutdown" })).toBe(true);
    await waitFor("the client sees DRAIN", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.DRAIN),
    );

    client.send(makeDrainAck());
    await waitFor("the drain ack is dispatched", () => hub.counters.onDrainAck === 1);

    const info = await client.closed;
    expect(info.code).toBe(1000);
    expect(info.reason).toBe("drained");
    expect(info.initiatedBy).toBe("peer");

    expect(hub.server.tunnels.size).toBe(0);
    await waitFor("the close notification", () => hub.closedCalls.length === 1);
    expect(hub.closedCalls[0]?.info.code).toBe(1000);

    await teardown(hub);
  });

  test("13. maxInflight serialises ops: the second waits for the first", async () => {
    const gates: Array<() => void> = [];
    let started = 0;
    const hub = createTestHub({
      auth: {
        onHello: async () => ({ ok: true, welcome: makeWelcome({ maxInflight: 1 }) }),
      },
      ops: {
        onOp: () => {
          started++;
          return new Promise<void>((resolve) => {
            gates.push(resolve);
          });
        },
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    client.send(makeOp(1));
    await waitFor("the first op starts", () => started === 1);

    client.send(makeOp(2));
    await sleep(20);
    expect(started).toBe(1); // slot 1 is taken: op 2 has not started

    gates[0]?.();
    await waitFor("the second op starts", () => started === 2);

    gates[1]?.();
    await teardown(hub);
  });

  test("13b. a duplicate in-flight opId is rejected at receive (T17)", async () => {
    const gates: Array<() => void> = [];
    const hub = createTestHub({
      ops: {
        onOp: () =>
          new Promise<void>((resolve) => {
            gates.push(resolve);
          }),
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    client.send(makeOp(7));
    await waitFor("the first op is dispatched", () => hub.counters.onOp === 1);

    // The same opId while the first is in flight: one structured error, no
    // second dispatch — two handlers answering one opId would miscorrelate.
    client.send(makeOp(7));
    await waitFor("the duplicate error arrives", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.ERROR && m.opId === 7),
    );
    expect(hub.counters.onOp).toBe(1);
    expect(conn.received.find((m) => m.type === MESSAGE_TYPE.ERROR && m.opId === 7)).toMatchObject({
      code: "bad_request",
      retryable: false,
    });

    // Once the first op settles, the opId is free again.
    gates[0]?.();
    await sleep(20);
    client.send(makeOp(7));
    await waitFor("the reused opId dispatches after settle", () => hub.counters.onOp === 2);
    gates[1]?.();

    await teardown(hub);
  });

  test("13c. OP_CANCEL dispatches to the ops port; an unwired port ignores it (T21)", async () => {
    const cancels: number[] = [];
    const hub = createTestHub({
      ops: {
        onOpCancel: (_id, cancel) => {
          cancels.push(cancel.opId);
        },
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    client.send({ type: MESSAGE_TYPE.OP_CANCEL, opId: 42 });
    await waitFor("the cancel is dispatched", () => cancels.length === 1);
    expect(cancels).toEqual([42]);
    // The tunnel stays up: a cancel is not a phase violation once ready.
    expect(client.state).toBe("open");

    await teardown(hub);
  });

  test("13d. OP_CANCEL with an unwired ops port is ignored, and pre-READY it is a phase violation (T21)", async () => {
    // Unwired port: the frame is ignored, the tunnel stays up.
    const hub = createTestHub();
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);
    client.send({ type: MESSAGE_TYPE.OP_CANCEL, opId: 7 });
    await sleep(20);
    expect(client.state).toBe("open");
    await teardown(hub);

    // Pre-READY: a cancel references an op that cannot exist yet.
    const hub2 = createTestHub();
    await hub2.server.listen();
    const conn2 = hub2.accept();
    const client2 = await clientOf(conn2);
    client2.send({ type: MESSAGE_TYPE.OP_CANCEL, opId: 7 });
    const info = await client2.closed;
    expect(info.code).toBe(1002);
    await teardown(hub2);
  });

  test("13e. OP_CANCEL splices a still-queued op so it never reaches the handler (T21 follow-up)", async () => {
    const gates: Array<() => void> = [];
    let started = 0;
    const cancels: number[] = [];
    const hub = createTestHub({
      auth: {
        onHello: async () => ({ ok: true, welcome: makeWelcome({ maxInflight: 1 }) }),
      },
      ops: {
        onOp: () => {
          started++;
          return new Promise<void>((resolve) => {
            gates.push(resolve);
          });
        },
        onOpCancel: (_id, cancel) => {
          cancels.push(cancel.opId);
        },
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    // Op 1 takes the only inflight slot; op 2 waits in the queue.
    client.send(makeOp(1));
    await waitFor("the first op starts", () => started === 1);
    client.send(makeOp(2));
    await sleep(20);
    expect(started).toBe(1);

    // Cancel the QUEUED op: the kernel splices it out (the port has no
    // invocation to claim yet) and answers it exactly once.
    client.send({ type: MESSAGE_TYPE.OP_CANCEL, opId: 2 });
    await waitFor("the cancelled answer arrives", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.ERROR && m.opId === 2),
    );
    expect(conn.received.find((m) => m.type === MESSAGE_TYPE.ERROR && m.opId === 2)).toMatchObject({
      code: "cancelled",
      retryable: false,
    });
    expect(cancels).toEqual([2]);

    // The slot opens: op 2 was spliced, so nothing new dispatches.
    gates[0]?.();
    await sleep(20);
    expect(started).toBe(1);

    // The spliced opId is free again immediately.
    client.send(makeOp(2));
    await waitFor("the reused opId dispatches", () => started === 2);
    gates[1]?.();

    await teardown(hub);
  });

  test("14. close racing resolvePeer leaves no tunnel behind", async () => {
    let release!: (value: { ok: true; exclaveId: string }) => void;
    const hub = createTestHub({
      auth: {
        resolvePeer: () =>
          new Promise<{ ok: true; exclaveId: string }>((resolve) => {
            release = resolve;
          }),
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    await sleep(0); // let handleAccepted reach resolvePeer

    const closing = hub.server.close();
    release({ ok: true, exclaveId: "exclave-1" });
    await closing;

    await waitFor("the socket is terminated", () => conn.socketA.done);
    expect(hub.server.tunnels.size).toBe(0);
    expect(conn.client).toBeUndefined();
    expect(hub.admittedCalls).toHaveLength(0);
  });

  test("15. a drain deadline closes a peer that never acks", async () => {
    const hub = createTestHub();
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    expect(hub.server.drain("exclave-1", { deadlineMs: 20, reason: "shutdown" })).toBe(true);
    const info = await client.closed;
    // The initiator terminates at the deadline, so the peer sees no BYE.
    expect(info.code).toBe(1006);

    await waitFor("the tunnel leaves the registry", () => hub.server.tunnels.size === 0);
    await teardown(hub);
  });

  test("16. a second HELLO closes with 1002 instead of restarting the handshake", async () => {
    const hub = createTestHub();
    await hub.server.listen();
    const conn = hub.accept();
    const client = await clientOf(conn);

    client.send(makeHello());
    await waitFor("welcome arrives", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.WELCOME),
    );
    client.send(makeHello());

    const info = await client.closed;
    expect(info.code).toBe(1002);
    expect(info.reason).toBe("hello_after_welcome");
    expect(hub.counters.onHello).toBe(1);

    await teardown(hub);
  });

  test("17. acks are handled while the inflight window is full", async () => {
    let release!: () => void;
    const hub = createTestHub({
      auth: {
        onHello: async () => ({ ok: true, welcome: makeWelcome({ maxInflight: 1 }) }),
      },
      ops: {
        onOp: () =>
          new Promise<void>((resolve) => {
            release = resolve;
          }),
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    client.send(makeOp(1));
    await waitFor("the op starts", () => hub.counters.onOp === 1);

    // The window is full, but acks must not queue behind the op.
    client.send({ type: MESSAGE_TYPE.EVENT_ACK, eventId: 7 });
    await waitFor("the ack runs while the op is gated", () => hub.counters.onEventAck === 1);

    expect(hub.server.drain("exclave-1", { deadlineMs: 5000, reason: "x" })).toBe(true);
    client.send(makeDrainAck());
    await waitFor("the drain ack runs too", () => hub.counters.onDrainAck === 1);

    // The drain ack no longer closes on its own while an op is inflight:
    // the close is deferred until the gated op settles.
    release();
    const info = await client.closed;
    expect(info.code).toBe(1000);
    expect(info.reason).toBe("drained");

    await teardown(hub);
  });

  test("18. a silent peer is closed with 4408 at the handshake deadline", async () => {
    const hub = createTestHub({ server: { handshakeTimeoutMs: 20 } });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await clientOf(conn);

    const info = await client.closed;
    expect(info.code).toBe(4408);
    expect(info.reason).toBe("handshake timeout");
    expect(hub.server.tunnels.size).toBe(0);

    await teardown(hub);
  });

  test("19. renew gets certNext, and a missing renew port gets an error", async () => {
    const hub = createTestHub({
      auth: {
        onRenew: async () => ({
          ok: true,
          certNext: {
            type: MESSAGE_TYPE.CERT_NEXT,
            notAfter: "2026-02-01T00:00:00Z",
            overlapUntil: "2026-01-15T00:00:00Z",
          },
        }),
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    client.send({ type: MESSAGE_TYPE.RENEW, newCertPem: "pem", nonce: "nonce" });
    await waitFor("certNext arrives", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.CERT_NEXT),
    );
    expect(hub.counters.onRenew).toBe(1);
    await teardown(hub);

    const bare = createTestHub();
    await bare.server.listen();
    const bareConn = bare.accept();
    const bareClient = await handshakeToReady(bareConn);

    bareClient.send({ type: MESSAGE_TYPE.RENEW, newCertPem: "pem", nonce: "nonce" });
    await waitFor("the unsupported error arrives", () =>
      bareConn.received.some((m) => m.type === MESSAGE_TYPE.ERROR),
    );
    expect(bareConn.received.find((m) => m.type === MESSAGE_TYPE.ERROR)).toMatchObject({
      opId: null,
      code: "renew_unsupported",
      retryable: false,
    });

    await teardown(bare);
  });

  test("20. server close closes a live tunnel with 1001 and notifies once", async () => {
    const hub = createTestHub();
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    await hub.server.close();
    const info = await client.closed;
    expect(info.code).toBe(1001);
    await waitFor("the close notification", () => hub.closedCalls.length === 1);
    expect(hub.server.tunnels.size).toBe(0);

    await teardown(hub);
  });

  test("21. a throwing notification does not kill the tunnel", async () => {
    const hub = createTestHub({
      notify: {
        onAdmitted: () => {
          throw new Error("boom");
        },
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    client.send(makeOp(1));
    await waitFor("the tunnel still dispatches ops", () => hub.counters.onOp === 1);

    await teardown(hub);
  });

  test("22. an enroll rejection sends an error and closes 4401", async () => {
    const hub = createTestHub({
      auth: {
        resolvePeer: async () => ({ ok: true, exclaveId: null }),
        onEnroll: async () => ({ ok: false, errorCode: "bad_token", reason: "token expired" }),
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await clientOf(conn);

    client.send(makeEnroll());
    await waitFor("the enroll error arrives", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.ERROR),
    );
    expect(conn.received.find((m) => m.type === MESSAGE_TYPE.ERROR)).toMatchObject({
      opId: null,
      code: "bad_token",
      retryable: false,
    });

    const info = await client.closed;
    expect(info.code).toBe(4401);
    expect(info.reason).toBe("token expired");
    expect(hub.server.tunnels.size).toBe(0);

    await teardown(hub);
  });

  test("23. a throwing resolvePeer terminates the socket with no state", async () => {
    const hub = createTestHub({
      auth: {
        resolvePeer: async () => {
          throw new Error("identity store down");
        },
      },
    });
    await hub.server.listen();
    const conn = hub.accept();

    await waitFor("the socket is terminated", () => conn.socketA.done);
    expect(hub.server.tunnels.size).toBe(0);
    expect(conn.client).toBeUndefined();
    expect(hub.admittedCalls).toHaveLength(0);

    await teardown(hub);
  });

  test("24. DRAIN_ACK defers the close until inflight and queued ops settle", async () => {
    const started: number[] = [];
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const hub = createTestHub({
      auth: {
        onHello: async () => ({ ok: true, welcome: makeWelcome({ maxInflight: 1 }) }),
      },
      ops: {
        onOp: (_id, tunnel, op) => {
          started.push(op.opId);
          // The port answers with a RESULT before the op settles: the result
          // must reach the peer even though the tunnel is draining.
          tunnel.send({
            type: MESSAGE_TYPE.RESULT,
            opId: op.opId,
            result: { ok: true },
            durationMs: 0,
          });
          return op.opId === 1 ? gate : Promise.resolve();
        },
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    client.send(makeOp(1));
    await waitFor("the first op starts", () => started.length === 1);
    client.send(makeOp(2)); // accepted but queued: the inflight window is full
    // FIFO sync point: once the ack is processed, op 2 has certainly been
    // accepted by the read loop, so the following drain cannot race it.
    client.send({ type: MESSAGE_TYPE.EVENT_ACK, eventId: 99 });
    await waitFor("the ack passed op 2", () => hub.counters.onEventAck === 1);

    expect(hub.server.drain("exclave-1", { deadlineMs: 5000, reason: "shutdown" })).toBe(true);
    await waitFor("the client sees DRAIN", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.DRAIN),
    );

    client.send(makeDrainAck());
    await waitFor("the drain ack runs while op 1 is gated", () => hub.counters.onDrainAck === 1);

    // The ack alone must not close: op 1 is inflight and op 2 is queued.
    expect(client.state).toBe("open");
    expect(hub.server.getTunnel("exclave-1")).toBeDefined();
    expect(hub.closedCalls).toHaveLength(0);
    expect(started).toEqual([1]);
    // The gated op's RESULT already went out.
    expect(conn.received.some((m) => m.type === MESSAGE_TYPE.RESULT && m.opId === 1)).toBe(true);

    // Op 1 settles: op 2 (accepted before the drain) is dispatched, and only
    // once it settles does the deferred close happen.
    release();
    await waitFor("the queued op starts", () => started.length === 2);
    const info = await client.closed;
    expect(info.code).toBe(1000);
    expect(info.reason).toBe("drained");
    expect(info.initiatedBy).toBe("peer");
    expect(conn.received.some((m) => m.type === MESSAGE_TYPE.RESULT && m.opId === 2)).toBe(true);
    await waitFor("the close notification", () => hub.closedCalls.length === 1);

    await teardown(hub);
  });

  test("25. a full op queue answers with a retryable overloaded error", async () => {
    const started: number[] = [];
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const hub = createTestHub({
      auth: {
        onHello: async () => ({ ok: true, welcome: makeWelcome({ maxInflight: 1 }) }),
      },
      ops: {
        onOp: (_id, _tunnel, op) => {
          started.push(op.opId);
          return op.opId === 1 ? gate : Promise.resolve();
        },
      },
      server: { maxQueuedOps: 1 },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    client.send(makeOp(1));
    await waitFor("the first op starts", () => started.length === 1);

    client.send(makeOp(2)); // fits the cap of one: queued behind op 1
    client.send(makeOp(3)); // queue full: overloaded, never dispatched

    await waitFor("the overloaded error arrives", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.ERROR && m.opId === 3),
    );
    expect(conn.received.find((m) => m.type === MESSAGE_TYPE.ERROR && m.opId === 3)).toMatchObject({
      opId: 3,
      code: "overloaded",
      message: "op queue is full",
      retryable: true,
    });
    expect(hub.counters.onOp).toBe(1); // only op 1 reached the port
    expect(client.state).toBe("open");

    release();
    await waitFor("the queued op starts once the slot frees", () => started.length === 2);
    expect(hub.counters.onOp).toBe(2); // op 3 was refused at the door
    await sleep(20);
    expect(started).toEqual([1, 2]); // op 3 never dispatches

    await teardown(hub);
  });

  test("26. maxQueuedOps: 0 still dispatches while a slot is free", async () => {
    const hub = createTestHub({
      auth: {
        onHello: async () => ({ ok: true, welcome: makeWelcome({ maxInflight: 2 }) }),
      },
      server: { maxQueuedOps: 0 },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    client.send(makeOp(1));
    client.send(makeOp(2));

    await waitFor("both ops dispatch", () => hub.counters.onOp === 2);
    expect(conn.received.some((m) => m.type === MESSAGE_TYPE.ERROR)).toBe(false);
    expect(client.state).toBe("open");

    await teardown(hub);
  });

  test("27. an unsolicited drainAck in ready is a protocol error", async () => {
    const hub = createTestHub();
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    client.send(makeDrainAck());

    const info = await client.closed;
    expect(info.code).toBe(1002);
    expect(info.reason).toBe("drain_ack_unexpected");
    expect(hub.counters.onDrainAck).toBe(0);

    await teardown(hub);
  });

  test("28. a function slot policy can reject a challenger and report the conflict", async () => {
    const hub = createTestHub({
      server: { slotPolicy: () => "reject-new" },
    });
    await hub.server.listen();

    const incumbent = hub.accept();
    const incumbentClient = await handshakeToReady(incumbent);
    const incumbentTunnel = hub.server.getTunnel("exclave-1");
    expect(incumbentTunnel).toBeDefined();

    const challenger = hub.accept();
    const challengerClient = await clientOf(challenger);
    challengerClient.send(makeHello());
    await waitFor("the challenger's welcome arrives", () =>
      challenger.received.some((m) => m.type === MESSAGE_TYPE.WELCOME),
    );
    challengerClient.send(makeAttest());

    const info = await challengerClient.closed;
    expect(info.code).toBe(4409);
    expect(hub.conflictCalls).toHaveLength(1);
    expect(hub.conflictCalls[0]?.existingTunnel).toBe(incumbentTunnel);
    expect(hub.conflictCalls[0]?.challenger).not.toBe(incumbentTunnel);
    expect(hub.server.getTunnel("exclave-1")).toBe(incumbentTunnel);
    expect(incumbentClient.state).toBe("open");

    await teardown(hub);
  });

  test("29. a tunnel that dies while attest is pending is never admitted", async () => {
    let releaseAttest!: (value: { ok: true; ready: Ready }) => void;
    const attestGate = new Promise<{ ok: true; ready: Ready }>((resolve) => {
      releaseAttest = resolve;
    });
    let hubTunnel: Tunnel | undefined;
    const hub = createTestHub({
      auth: {
        onHello: async (_id, _hello, tunnel) => {
          hubTunnel = tunnel;
          return { ok: true, welcome: makeWelcome() };
        },
        onAttest: () => attestGate,
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await clientOf(conn);

    client.send(makeHello());
    await waitFor("welcome arrives", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.WELCOME),
    );
    client.send(makeAttest());
    await waitFor("the hub waits on attest", () => hub.counters.onAttest === 1);

    // The peer dies while the attest decision is still pending.
    client.close(1000, "gone", { hard: true });
    await waitFor("the hub tunnel is dead", () => hubTunnel?.state === "closed");

    releaseAttest({ ok: true, ready: makeReady() });
    await sleep(20); // let the read loop reach admit()

    // The dead tunnel must not take the slot, and the host must not hear of
    // an admission that never happened. F01: onAdmissionFailed fires from
    // cleanup so the domain discards staged handshake state.
    expect(hub.admittedCalls).toHaveLength(0);
    expect(hub.closedCalls).toHaveLength(0);
    expect(hub.admissionFailedCalls).toHaveLength(1);
    expect(hub.server.tunnels.size).toBe(0);

    await teardown(hub);
  });

  test("30. a frame queued behind a phase violation is not dispatched", async () => {
    const hub = createTestHub();
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    // RESULT is a hub-to-exclave shape: sent as one chunk with a following
    // OP, it closes the tunnel with 1002, and the OP queued behind the
    // violation must never reach the ops port.
    client.send({ type: MESSAGE_TYPE.RESULT, opId: 1, result: { ok: true }, durationMs: 0 });
    client.send(makeOp(1));

    const info = await client.closed;
    expect(info.code).toBe(1002);
    expect(info.reason).toBe("phase_violation:RESULT@ready");
    expect(info.initiatedBy).toBe("peer");

    await sleep(20); // the read loop gets every chance to misdispatch the OP
    expect(hub.counters.onOp).toBe(0);

    await teardown(hub);
  });

  test("31. sendEvent in ready allocates eventIds 1, 2 and every event is acked", async () => {
    const acks: Array<{ id: ExclaveId; eventId: number }> = [];
    const hub = createTestHub({
      ops: {
        onEventAck: (id, ack) => {
          acks.push({ id, eventId: ack.eventId });
        },
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    await handshakeToReady(conn);

    expect(hub.server.sendEvent("exclave-1", { kind: "sudo.requested", payload: { n: 1 } })).toBe(
      1,
    );
    expect(hub.server.sendEvent("exclave-1", { kind: "sudo.requested", payload: { n: 2 } })).toBe(
      2,
    );

    await waitFor(
      "both events arrive",
      () => conn.received.filter((m) => m.type === MESSAGE_TYPE.EVENT).length === 2,
    );
    const events = conn.received.filter((m) => m.type === MESSAGE_TYPE.EVENT);
    expect(events[0]).toMatchObject({ eventId: 1, kind: "sudo.requested", payload: { n: 1 } });
    expect(events[1]).toMatchObject({ eventId: 2, kind: "sudo.requested", payload: { n: 2 } });

    // The harness client acks every Event like the exclave session does; the
    // acks reach the ops port inline, in order.
    await waitFor("both acks are dispatched", () => acks.length === 2);
    expect(acks).toEqual([
      { id: "exclave-1", eventId: 1 },
      { id: "exclave-1", eventId: 2 },
    ]);
    expect(hub.counters.onEventAck).toBe(2);

    await teardown(hub);
  });

  test("32. sendEvent is delivered while draining", async () => {
    const hub = createTestHub();
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    expect(hub.server.drain("exclave-1", { deadlineMs: 5000, reason: "maintenance" })).toBe(true);
    await waitFor("the client sees DRAIN", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.DRAIN),
    );

    // A draining peer still needs nudges (the future `sudo.revoke` case).
    expect(hub.server.sendEvent("exclave-1", { kind: "sudo.revoke", payload: null })).toBe(1);
    await waitFor("the event arrives while draining", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.EVENT),
    );
    expect(conn.received.find((m) => m.type === MESSAGE_TYPE.EVENT)).toMatchObject({
      eventId: 1,
      kind: "sudo.revoke",
    });

    // The drain itself completes as usual: DRAIN_ACK closes the tunnel.
    client.send(makeDrainAck());
    const info = await client.closed;
    expect(info.code).toBe(1000);
    expect(info.reason).toBe("drained");

    await teardown(hub);
  });

  test("33. sendEvent returns null in handshaking and for an unknown exclave", async () => {
    const hub = createTestHub();
    await hub.server.listen();
    const conn = hub.accept();
    const client = await clientOf(conn);

    // No admitted tunnel yet: nothing is eligible, known id or not.
    expect(hub.server.sendEvent("exclave-1", { kind: "nudge", payload: null })).toBeNull();
    expect(hub.server.sendEvent("nope", { kind: "nudge", payload: null })).toBeNull();

    // After the welcome the tunnel is still handshaking: events wait for
    // admission (an EVENT must never reach a pre-admission peer).
    client.send(makeHello());
    await waitFor("welcome arrives", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.WELCOME),
    );
    expect(hub.server.sendEvent("exclave-1", { kind: "nudge", payload: null })).toBeNull();

    client.send(makeAttest());
    await waitFor("ready arrives", () => conn.received.some((m) => m.type === MESSAGE_TYPE.READY));
    expect(hub.server.sendEvent("exclave-1", { kind: "nudge", payload: null })).toBe(1);

    await teardown(hub);
  });

  test("34. after eviction the replacement tunnel's eventIds start at 1", async () => {
    const hub = createTestHub();
    await hub.server.listen();

    const first = hub.accept();
    await handshakeToReady(first);
    expect(hub.server.sendEvent("exclave-1", { kind: "nudge", payload: null })).toBe(1);
    expect(hub.server.sendEvent("exclave-1", { kind: "nudge", payload: null })).toBe(2);
    await waitFor(
      "the first tunnel's events arrive",
      () => first.received.filter((m) => m.type === MESSAGE_TYPE.EVENT).length === 2,
    );

    const second = hub.accept();
    await handshakeToReady(second);
    expect(hub.evictedCalls).toHaveLength(1);

    // The counter is keyed by the tunnel object (WeakMap): the fresh tunnel
    // has no history, so its sequence starts over at 1.
    expect(hub.server.sendEvent("exclave-1", { kind: "nudge", payload: null })).toBe(1);
    await waitFor("the replacement's event arrives", () =>
      second.received.some((m) => m.type === MESSAGE_TYPE.EVENT),
    );
    expect(second.received.find((m) => m.type === MESSAGE_TYPE.EVENT)).toMatchObject({
      eventId: 1,
      kind: "nudge",
    });

    await teardown(hub);
  });

  test("35. sendEvent returns null once the tunnel's socket is gone", async () => {
    const hub = createTestHub();
    await hub.server.listen();
    const conn = hub.accept();
    const client = await handshakeToReady(conn);

    // A hard close kills the hub tunnel synchronously (the peer's onClose is
    // delivered inline), while the registry cleanup runs later on the
    // `closed` promise: the exclave is still "admitted", but the write
    // cannot happen anymore.
    client.close(1000, "gone", { hard: true });
    expect(hub.server.getTunnel("exclave-1")).toBeDefined();
    expect(hub.server.sendEvent("exclave-1", { kind: "nudge", payload: null })).toBeNull();

    await waitFor("the tunnel leaves the registry", () => hub.server.tunnels.size === 0);
    expect(hub.server.sendEvent("exclave-1", { kind: "nudge", payload: null })).toBeNull();

    await teardown(hub);
  });

  test("36. sendEvent returns null on an oversize payload and keeps the tunnel alive", async () => {
    const hub = createTestHub();
    await hub.server.listen();
    const conn = hub.accept();
    await handshakeToReady(conn);

    // The `Event` body is capped at 8 KiB: the pre-encode fails here in
    // sendEvent, so the caller gets null and the kernel never sees an
    // unencodable frame — a healthy tunnel is NOT hard-closed (1011) over
    // one oversized event (T20 frame budget).
    const tunnel = hub.server.getTunnel("exclave-1");
    expect(tunnel).toBeDefined();
    expect(
      hub.server.sendEvent("exclave-1", { kind: "nudge", payload: "x".repeat(9 * 1024) }),
    ).toBeNull();

    // The tunnel stays open and keeps serving: a compact event still goes out.
    expect(tunnel?.state).toBe("open");
    expect(hub.server.sendEvent("exclave-1", { kind: "nudge", payload: null })).toBe(1);

    await teardown(hub);
  });

  test("37. F01: a failed READY write never admits the tunnel and fires onAdmissionFailed", async () => {
    // A socket wrapper that throws on the next write once armed. Arming
    // inside onAttest makes the READY write fail deterministically while the
    // tunnel is still open — exercising the `!tunnel.send(ready)` branch in
    // admit(), not the `tunnel.state !== "open"` early return.
    class ArmedFailSocket implements ByteSocket {
      private armed = false;
      constructor(private readonly inner: ByteSocket) {}
      arm(): void {
        this.armed = true;
      }
      write(chunk: Uint8Array): number | boolean {
        if (this.armed) {
          this.armed = false;
          throw new Error("simulated socket failure on READY write");
        }
        return this.inner.write(chunk);
      }
      end(): void {
        this.inner.end();
      }
      terminate(): void {
        this.inner.terminate();
      }
    }

    let captured: ((accepted: AcceptedSocket) => void) | null = null;
    const listener: HubListener = {
      listen(onAccepted) {
        captured = onAccepted;
        return Promise.resolve({ close: async () => {} });
      },
    };

    const pair = new MemorySocketPair();
    const failSocket = new ArmedFailSocket(pair.socketA);
    const admitted: Tunnel[] = [];
    const admissionFailed: Tunnel[] = [];
    let client: Tunnel | undefined;
    const received: WireMessage[] = [];

    const auth: HubAuthPort = {
      resolvePeer: async () => ({ ok: true, exclaveId: "exclave-1" }),
      onHello: async () => ({ ok: true, welcome: makeWelcome() }),
      onAttest: async () => {
        // Arm the socket: the next hub write (the READY frame) will throw,
        // so tunnel.send(ready) returns false while the tunnel is open.
        failSocket.arm();
        return { ok: true, ready: makeReady() };
      },
    };

    const server = createHubServer({
      listener,
      auth,
      ops: { onOp: () => {} },
      notify: {
        onAdmitted: (_id, tunnel) => {
          admitted.push(tunnel);
        },
        onAdmissionFailed: (_id, tunnel) => {
          admissionFailed.push(tunnel);
        },
      },
    });
    await server.listen();

    const acceptCallback = captured as ((accepted: AcceptedSocket) => void) | null;
    if (acceptCallback === null) throw new Error("listener did not capture the callback");
    acceptCallback({
      socket: failSocket,
      peer: { fingerprint: "fp" },
      attach(hooks) {
        // Same wiring as the shared harness: the client tunnel is created
        // here, inside attach(), with the peer socket.
        const handle = createTunnel({ socket: pair.socketB });
        client = handle.tunnel;
        pair.connect(hooks, handle.hooks);
        handle.tunnel.start();
        void (async () => {
          for await (const msg of handle.tunnel.listen()) {
            received.push(msg);
          }
        })();
      },
    });

    await waitFor("client attached", () => client !== undefined);
    const c = client as Tunnel;
    c.send(makeHello());
    await waitFor("welcome arrives", () => received.some((m) => m.type === MESSAGE_TYPE.WELCOME));
    c.send(makeAttest());

    // The READY write throws inside the kernel's writer → send() returns
    // false → admit() returns false without admitting → cleanup fires
    // onAdmissionFailed so the domain discards staged handshake state.
    await waitFor("onAdmissionFailed fires", () => admissionFailed.length === 1);

    expect(admitted).toHaveLength(0);
    expect(server.tunnels.size).toBe(0);
    expect(server.getTunnel("exclave-1")).toBeUndefined();

    c.close(1000, "test done", { hard: true });
    await server.close();
  });

  test("37b. F01: a failed READY write on evict-old does NOT evict the incumbent", async () => {
    // The evict-old branch must send READY before displacing the live tunnel:
    // a dead challenger socket must not kill a healthy incumbent session.
    class ArmedFailSocket implements ByteSocket {
      private armed = false;
      constructor(private readonly inner: ByteSocket) {}
      arm(): void {
        this.armed = true;
      }
      write(chunk: Uint8Array): number | boolean {
        if (this.armed) {
          this.armed = false;
          throw new Error("simulated socket failure on READY write");
        }
        return this.inner.write(chunk);
      }
      end(): void {
        this.inner.end();
      }
      terminate(): void {
        this.inner.terminate();
      }
    }

    let captured: ((accepted: AcceptedSocket) => void) | null = null;
    const listener: HubListener = {
      listen(onAccepted) {
        captured = onAccepted;
        return Promise.resolve({ close: async () => {} });
      },
    };

    const admitted: Tunnel[] = [];
    const evicted: Array<{ oldTunnel: Tunnel; newTunnel: Tunnel }> = [];
    const admissionFailed: Tunnel[] = [];
    let armNextAttest = false;
    const failSockets: ArmedFailSocket[] = [];

    const auth: HubAuthPort = {
      resolvePeer: async () => ({ ok: true, exclaveId: "exclave-1" }),
      onHello: async () => ({ ok: true, welcome: makeWelcome() }),
      onAttest: async () => {
        if (armNextAttest) {
          armNextAttest = false;
          failSockets[failSockets.length - 1]?.arm();
        }
        return { ok: true, ready: makeReady() };
      },
    };

    const server = createHubServer({
      listener,
      auth,
      ops: { onOp: () => {} },
      notify: {
        onAdmitted: (_id, tunnel) => {
          admitted.push(tunnel);
        },
        onEvicted: (_id, oldTunnel, newTunnel) => {
          evicted.push({ oldTunnel, newTunnel });
        },
        onAdmissionFailed: (_id, tunnel) => {
          admissionFailed.push(tunnel);
        },
      },
      slotPolicy: "evict-old",
    });
    await server.listen();

    const acceptCallback = captured as ((accepted: AcceptedSocket) => void) | null;
    if (acceptCallback === null) throw new Error("listener did not capture the callback");
    const accept = acceptCallback;

    function acceptClient(): {
      client: Promise<Tunnel>;
      received: WireMessage[];
    } {
      const pair = new MemorySocketPair();
      const failSocket = new ArmedFailSocket(pair.socketA);
      failSockets.push(failSocket);
      const received: WireMessage[] = [];
      let resolveClient!: (t: Tunnel) => void;
      const client = new Promise<Tunnel>((resolve) => {
        resolveClient = resolve;
      });
      accept({
        socket: failSocket,
        peer: { fingerprint: "fp" },
        attach(hooks) {
          const handle = createTunnel({ socket: pair.socketB });
          pair.connect(hooks, handle.hooks);
          handle.tunnel.start();
          resolveClient(handle.tunnel);
          void (async () => {
            for await (const msg of handle.tunnel.listen()) {
              received.push(msg);
            }
          })();
        },
      });
      return { client, received };
    }

    // The incumbent connects and is admitted normally.
    const incumbent = acceptClient();
    const incumbentClient = await incumbent.client;
    incumbentClient.send(makeHello());
    await waitFor("incumbent welcome", () =>
      incumbent.received.some((m) => m.type === MESSAGE_TYPE.WELCOME),
    );
    incumbentClient.send(makeAttest());
    await waitFor("incumbent admitted", () => admitted.length === 1);
    const incumbentTunnel = server.getTunnel("exclave-1");
    expect(incumbentTunnel).toBeDefined();

    // The challenger connects; its READY write is armed to fail.
    armNextAttest = true;
    const challenger = acceptClient();
    const challengerClient = await challenger.client;
    challengerClient.send(makeHello());
    await waitFor("challenger welcome", () =>
      challenger.received.some((m) => m.type === MESSAGE_TYPE.WELCOME),
    );
    challengerClient.send(makeAttest());

    // The challenger's READY write fails: onAdmissionFailed fires for it.
    await waitFor("challenger admission failed", () => admissionFailed.length === 1);

    // The incumbent must NOT have been evicted: the READY write is the commit
    // point, and it failed before old.close(4410) could run.
    expect(evicted).toHaveLength(0);
    expect(admitted).toHaveLength(1); // only the incumbent
    expect(server.getTunnel("exclave-1")).toBe(incumbentTunnel);
    expect(incumbentTunnel?.state).toBe("open");
    expect(incumbentClient.state).toBe("open");

    incumbentClient.close(1000, "test done", { hard: true });
    challengerClient.close(1000, "test done", { hard: true });
    await server.close();
  });

  test("38. F01: onAdmissionFailed fires for a handshake timeout (never admitted)", async () => {
    const hub = createTestHub({ server: { handshakeTimeoutMs: 20 } });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await clientOf(conn);

    // The peer stays silent: the handshake deadline closes the tunnel.
    const info = await client.closed;
    expect(info.code).toBe(4408);

    await waitFor("onAdmissionFailed fires", () => hub.admissionFailedCalls.length === 1);
    expect(hub.admissionFailedCalls[0]?.id).toBe("exclave-1");
    expect(hub.admittedCalls).toHaveLength(0);
    expect(hub.closedCalls).toHaveLength(0);
    expect(hub.server.tunnels.size).toBe(0);

    await teardown(hub);
  });

  test("39. F01: onAdmissionFailed fires for the ephemeral pre-HELLO op path", async () => {
    const hub = createTestHub({
      server: { ephemeralOps: ["sudo.execdDownloadToken"] },
      ops: {
        onEphemeralOp: (_id, tunnel, op) => {
          tunnel.send({ type: MESSAGE_TYPE.RESULT, opId: op.opId, result: {}, durationMs: 1 });
        },
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await clientOf(conn);

    client.send({ ...makeOp(1), method: "sudo.execdDownloadToken" });
    const info = await client.closed;
    expect(info.code).toBe(1000);

    // The ephemeral tunnel resolved an identity but never admitted: cleanup
    // fires onAdmissionFailed so the domain discards staged state.
    await waitFor("onAdmissionFailed fires", () => hub.admissionFailedCalls.length === 1);
    expect(hub.admittedCalls).toHaveLength(0);
    expect(hub.closedCalls).toHaveLength(0);

    await teardown(hub);
  });

  test("40. F01: reject-new fires onConflict and onAdmissionFailed (both discard staged state)", async () => {
    const hub = createTestHub({
      server: { slotPolicy: "reject-new" },
    });
    await hub.server.listen();

    const incumbent = hub.accept();
    await handshakeToReady(incumbent);

    const challenger = hub.accept();
    const challengerClient = await clientOf(challenger);
    challengerClient.send(makeHello());
    await waitFor("the challenger's welcome arrives", () =>
      challenger.received.some((m) => m.type === MESSAGE_TYPE.WELCOME),
    );
    challengerClient.send(makeAttest());

    const info = await challengerClient.closed;
    expect(info.code).toBe(4409);

    // onConflict fires from admit() (the slot arbitration rejection).
    expect(hub.conflictCalls).toHaveLength(1);
    // onAdmissionFailed fires from cleanup() (the tunnel never admitted).
    // Both notifications let the domain discard staged state idempotently.
    await waitFor("onAdmissionFailed fires", () => hub.admissionFailedCalls.length === 1);
    expect(hub.admittedCalls).toHaveLength(1); // only the incumbent
    expect(hub.server.getTunnel("exclave-1")).toBeDefined();

    await teardown(hub);
  });

  test("41. F01: a phase violation during handshake fires onAdmissionFailed", async () => {
    const hub = createTestHub();
    await hub.server.listen();
    const conn = hub.accept();
    const client = await clientOf(conn);

    // ATTEST before HELLO is a phase violation: the tunnel closes 1002
    // without ever being admitted.
    client.send(makeAttest());
    const info = await client.closed;
    expect(info.code).toBe(1002);

    await waitFor("onAdmissionFailed fires", () => hub.admissionFailedCalls.length === 1);
    expect(hub.admittedCalls).toHaveLength(0);
    expect(hub.closedCalls).toHaveLength(0);
    expect(hub.server.tunnels.size).toBe(0);

    await teardown(hub);
  });

  test("42. the hub re-arms the kernel timers after the WELCOME write succeeds", async () => {
    const reconfigureCalls: Array<{ heartbeatMs?: number; deadWindowMs?: number }> = [];
    const hub = createTestHub({
      // Fallback heartbeat 60 s; no deadWindowMs option, so the negotiated
      // window derives as 3x the welcome heartbeat.
      server: { heartbeatMs: 60_000 },
      auth: {
        onHello: async (_id, _hello, tunnel) => {
          const original = tunnel.reconfigureTiming.bind(tunnel);
          tunnel.reconfigureTiming = (timing) => {
            reconfigureCalls.push(timing);
            original(timing);
          };
          return { ok: true, welcome: makeWelcome() };
        },
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await clientOf(conn);

    const patch = patchIntervals();
    try {
      const createdBefore = patch.counts.created;
      const clearedBefore = patch.counts.cleared;
      client.send(makeHello());
      await waitFor("welcome arrives", () =>
        conn.received.some((m) => m.type === MESSAGE_TYPE.WELCOME),
      );

      // makeWelcome carries heartbeatMs 15_000 → window derives to 45_000.
      expect(reconfigureCalls).toEqual([{ heartbeatMs: 15_000, deadWindowMs: 45_000 }]);
      // The re-arm cleared the fallback pair and armed exactly one new pair:
      // no double intervals, no leaked timer.
      expect(patch.counts.created - createdBefore).toBe(2);
      expect(patch.counts.cleared - clearedBefore).toBe(2);
    } finally {
      patch.restore();
    }

    await teardown(hub);
  });

  test("43. a failed WELCOME write does not re-arm the kernel timers", async () => {
    // A socket wrapper that throws on the next write once armed. Arming
    // inside onHello makes the WELCOME write itself fail deterministically
    // while the tunnel is still open — exercising the
    // `!tunnel.send(result.welcome)` branch, where the reconfigure must NOT
    // run (the peer never saw the negotiated heartbeat).
    class ArmedFailSocket implements ByteSocket {
      private armed = false;
      constructor(private readonly inner: ByteSocket) {}
      arm(): void {
        this.armed = true;
      }
      write(chunk: Uint8Array): number | boolean {
        if (this.armed) {
          this.armed = false;
          throw new Error("simulated socket failure on WELCOME write");
        }
        return this.inner.write(chunk);
      }
      end(): void {
        this.inner.end();
      }
      terminate(): void {
        this.inner.terminate();
      }
    }

    const reconfigureCalls: Array<{ heartbeatMs?: number; deadWindowMs?: number }> = [];
    const pair = new MemorySocketPair();
    const failSocket = new ArmedFailSocket(pair.socketA);
    let captured: ((accepted: AcceptedSocket) => void) | null = null;
    const listener: HubListener = {
      listen(onAccepted) {
        captured = onAccepted;
        return Promise.resolve({ close: async () => {} });
      },
    };
    let client: Tunnel | undefined;
    const received: WireMessage[] = [];
    const auth: HubAuthPort = {
      resolvePeer: async () => ({ ok: true, exclaveId: "exclave-1" }),
      onHello: async (_id, _hello, tunnel) => {
        const original = tunnel.reconfigureTiming.bind(tunnel);
        tunnel.reconfigureTiming = (timing) => {
          reconfigureCalls.push(timing);
          original(timing);
        };
        failSocket.arm();
        return { ok: true, welcome: makeWelcome() };
      },
      onAttest: async () => ({ ok: true, ready: makeReady() }),
    };
    const server = createHubServer({ listener, auth, ops: { onOp: () => {} } });
    await server.listen();

    const acceptCallback = captured as ((accepted: AcceptedSocket) => void) | null;
    if (acceptCallback === null) throw new Error("listener did not capture the callback");
    acceptCallback({
      socket: failSocket,
      peer: { fingerprint: "fp" },
      attach(hooks) {
        const handle = createTunnel({ socket: pair.socketB });
        client = handle.tunnel;
        pair.connect(hooks, handle.hooks);
        handle.tunnel.start();
        void (async () => {
          for await (const msg of handle.tunnel.listen()) received.push(msg);
        })();
      },
    });

    await waitFor("client attached", () => client !== undefined);
    const c = client as Tunnel;
    c.send(makeHello());

    // The WELCOME write throws inside the writer → send returns false → the
    // kernel hard-closes 1006 and the read loop breaks without re-arming.
    await waitFor("the client tunnel closes", () => c.state === "closed", 1000);
    const info = await c.closed;
    expect(info.code).toBe(1006);
    expect(reconfigureCalls).toHaveLength(0);
    expect(received.some((m) => m.type === MESSAGE_TYPE.WELCOME)).toBe(false);

    await server.close();
  });

  test("44. a terminal close clears every keepalive timer, including the re-armed pair", async () => {
    const patch = patchIntervals();
    try {
      const hub = createTestHub();
      await hub.server.listen();
      const conn = hub.accept();
      const client = await handshakeToReady(conn);

      // Armed so far: the client pair (2), the hub fallback pair (2) and the
      // re-armed hub pair (2) — the re-arm cleared the fallback pair (2).
      expect(patch.counts.created).toBe(6);
      expect(patch.counts.cleared).toBe(2);

      client.close(1000, "test done", { hard: true });
      await waitFor(
        "both sides closed",
        () => client.state === "closed" && hub.closedCalls.length === 1,
      );
      await hub.server.close();

      // Every interval armed in this window was disarmed on the terminal
      // transition: no keepalive timer outlives the close.
      expect(patch.counts.created).toBe(patch.counts.cleared);
    } finally {
      patch.restore();
    }
  });
});

// ---------------------------------------------------------------------------
// Ephemeral pre-HELLO ops (the installer's one-shot token mint)
// ---------------------------------------------------------------------------

describe("ephemeral pre-HELLO ops", () => {
  const EPHEMERAL_OPS = ["sudo.execdDownloadToken"];

  function makeEphemeralOp(method = "sudo.execdDownloadToken"): Op {
    return { ...makeOp(1), method };
  }

  /** The one answer frame a host port sends on the raw tunnel. */
  function answerResult(tunnel: Tunnel, opId: number): void {
    tunnel.send({ type: MESSAGE_TYPE.RESULT, opId, result: { token: "t" }, durationMs: 1 });
  }

  /** A listening hub with the ephemeral method whitelisted and one client connection accepted. */
  async function ephemeralClient(overrides: TestHubOverrides = {}) {
    const hub = createTestHub({
      ...overrides,
      server: { ephemeralOps: EPHEMERAL_OPS, ...overrides.server },
    });
    await hub.server.listen();
    const conn = hub.accept();
    return { hub, conn, client: await clientOf(conn) };
  }

  test("a whitelisted first-frame OP dispatches once, without admission, and closes 1000", async () => {
    const seen: Array<{ id: ExclaveId; method: string }> = [];
    const { hub, conn, client } = await ephemeralClient({
      ops: {
        onEphemeralOp: (id, tunnel, op) => {
          seen.push({ id, method: op.method });
          answerResult(tunnel, op.opId);
        },
      },
    });

    client.send(makeEphemeralOp());
    const info = await client.closed;
    expect(info.code).toBe(1000);

    expect(seen).toEqual([{ id: "exclave-1", method: "sudo.execdDownloadToken" }]);
    // No handshake ran (so no attest/op either), nothing was admitted, no slot taken.
    expect(hub.counters.onHello).toBe(0);
    expect(hub.admittedCalls).toHaveLength(0);
    expect(hub.server.tunnels.size).toBe(0);
    // The single answer frame arrived before the clean close.
    expect(conn.received.some((m) => m.type === MESSAGE_TYPE.RESULT)).toBe(true);

    await teardown(hub);
  });

  test("a whitelisted OP after HELLO (before ATTEST) is still a phase violation", async () => {
    const { hub, conn, client } = await ephemeralClient({ ops: { onEphemeralOp: () => {} } });

    client.send(makeHello());
    await waitFor("welcome arrives", () =>
      conn.received.some((m) => m.type === MESSAGE_TYPE.WELCOME),
    );
    client.send(makeEphemeralOp());

    const info = await client.closed;
    expect(info.code).toBe(1002);
    expect(hub.counters.onEphemeralOp).toBe(0);

    await teardown(hub);
  });

  test("a whitelisted method without an onEphemeralOp port closes hard (no BYE reaches the peer)", async () => {
    // The method is whitelisted but the host never wired the port: a
    // misconfiguration, answered with a hard port-failure close. A hard close
    // sends no BYE, so the peer sees the transport close (1006), not the code.
    const { hub, client } = await ephemeralClient();

    client.send(makeEphemeralOp());
    const info = await client.closed;
    expect(info.code).toBe(1006);
    expect(hub.counters.onEphemeralOp).toBe(0);
    expect(hub.counters.onHello).toBe(0);

    await teardown(hub);
  });

  test("frames behind the ephemeral OP are never read: one op per connection", async () => {
    const { hub, client } = await ephemeralClient({
      ops: { onEphemeralOp: (_id, tunnel, op) => answerResult(tunnel, op.opId) },
    });

    client.send(makeEphemeralOp());
    client.send(makeHello());

    const info = await client.closed;
    expect(info.code).toBe(1000);
    expect(hub.counters.onEphemeralOp).toBe(1);
    expect(hub.counters.onHello).toBe(0);

    await teardown(hub);
  });

  test("an ephemeral op does not contend for the session slot while the agent tunnel is live", async () => {
    // reject-new is the strictest policy: a second *admitted* connection would
    // be refused 4409. The ephemeral op never enters admission, so no conflict
    // or eviction arbitration runs at all and the agent tunnel keeps the slot.
    const hub = createTestHub({
      server: { ephemeralOps: EPHEMERAL_OPS, slotPolicy: "reject-new" },
      ops: { onEphemeralOp: (_id, tunnel, op) => answerResult(tunnel, op.opId) },
    });
    await hub.server.listen();

    const agent = hub.accept();
    await handshakeToReady(agent);
    expect(hub.server.getTunnel("exclave-1")).toBeDefined();

    const installer = hub.accept();
    const installerClient = await clientOf(installer);
    installerClient.send(makeEphemeralOp());

    const info = await installerClient.closed;
    expect(info.code).toBe(1000);
    expect(hub.counters.onEphemeralOp).toBe(1);
    expect(hub.conflictCalls).toHaveLength(0);
    expect(hub.evictedCalls).toHaveLength(0);
    expect(hub.server.getTunnel("exclave-1")).toBeDefined();

    await teardown(hub);
  });

  test("the normal handshake and op dispatch are unchanged with ephemeralOps configured", async () => {
    const { hub, conn } = await ephemeralClient({ ops: { onEphemeralOp: () => {} } });
    const client = await handshakeToReady(conn);

    client.send(makeOp(1));
    await waitFor("the op dispatches", () => hub.counters.onOp === 1);
    expect(hub.counters.onEphemeralOp).toBe(0);
    expect(hub.admittedCalls).toHaveLength(1);

    await teardown(hub);
  });

  test("a port failure during the ephemeral op closes the hub side 1011 hard", async () => {
    let hubTunnel: Tunnel | undefined;
    const hub = createTestHub({
      server: { ephemeralOps: EPHEMERAL_OPS },
      ops: {
        onEphemeralOp: (_id, tunnel) => {
          hubTunnel = tunnel;
          throw new Error("port exploded");
        },
      },
    });
    await hub.server.listen();
    const conn = hub.accept();
    const client = await clientOf(conn);

    client.send(makeEphemeralOp());
    // The hub-side tunnel records the 1011; the hard close sends no BYE, so
    // the peer only sees the transport close.
    await waitFor("the port ran", () => hubTunnel !== undefined);
    const hubInfo = await (hubTunnel as Tunnel).closed;
    expect(hubInfo.code).toBe(1011);
    const info = await client.closed;
    expect(info.code).toBe(1006);

    await teardown(hub);
  });
});
