/**
 * ExclaveSession <-> HubServer over real loopback TCP through the Bun
 * adapters. The in-memory e2e covers protocol behaviour; this one proves the
 * transport seam: `Bun.listen` accept, `Bun.connect` dial, buffering until
 * attach, and a reconnect after the hub closes the tunnel.
 */

import { describe, expect, test } from "bun:test";
import {
  makeAttest,
  makeHello,
  makeOp,
  makeOpResult,
  makeReady,
  makeWelcome,
} from "../test/frames";
import { createTestCertificates, hasOpenssl } from "../test/test-certs";
import { type BunDialerOptions, createBunDialer, createBunListener } from "./bun";
import { createExclaveSession, type ExclaveSession, type ExclaveSessionState } from "./exclave";
import {
  createHubServer,
  type HubAuthPort,
  type HubNotifyPort,
  type HubOpsPort,
  type HubServer,
} from "./hub";
import type { Drain, DrainAck, EventAck, Op, OpResult, Tunnel } from "./types";

const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

async function waitFor(label: string, predicate: () => boolean, timeoutMs = 3000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error(`waitFor: ${label} timed out`);
    await sleep(2);
  }
}

interface HubRig {
  server: HubServer;
  ops: Op[];
  results: OpResult[];
  admitted: Tunnel[];
  drainAcks: DrainAck[];
}

function makeHub(
  listener: ReturnType<typeof createBunListener>,
  expectedFingerprint?: string,
): HubRig {
  const ops: Op[] = [];
  const results: OpResult[] = [];
  const admitted: Tunnel[] = [];
  const drainAcks: DrainAck[] = [];

  const auth: HubAuthPort = {
    resolvePeer: async (peer) =>
      expectedFingerprint === undefined || peer.fingerprint === expectedFingerprint
        ? { ok: true, exclaveId: "exclave-1" }
        : { ok: false, code: 4401, reason: "unknown client certificate" },
    onHello: async () => ({ ok: true, welcome: makeWelcome() }),
    onAttest: async () => ({ ok: true, ready: makeReady() }),
  };
  const opsPort: HubOpsPort = {
    onOp(_id, tunnel, op) {
      ops.push(op);
      tunnel.send(makeOpResult(op.opId));
    },
    onEventAck(_id, ack: EventAck) {
      void ack;
    },
    onDrainAck(_id, ack) {
      drainAcks.push(ack);
    },
  };
  const notify: HubNotifyPort = {
    onAdmitted(_id, tunnel) {
      admitted.push(tunnel);
    },
  };

  return {
    server: createHubServer({
      listener,
      auth,
      ops: opsPort,
      notify,
      handshakeTimeoutMs: 500,
    }),
    ops,
    results,
    admitted,
    drainAcks,
  };
}

interface Calls {
  states: ExclaveSessionState[];
  results: OpResult[];
  drains: Drain[];
  disconnected: number[];
}

function makeSession(
  port: number,
  reconnect = false,
  dialerOptions: Omit<BunDialerOptions, "port"> = {},
): { session: ExclaveSession; calls: Calls } {
  const calls: Calls = { states: [], results: [], drains: [], disconnected: [] };
  const dialer = createBunDialer({ port, ...dialerOptions });
  const session = createExclaveSession({
    dialer,
    handshakeTimeoutMs: 500,
    reconnect: reconnect ? { nextDelayMs: () => 0 } : undefined,
    buildHello: () => makeHello(),
    buildAttest: () => makeAttest(),
    handlers: {
      onStateChange: (state) => {
        calls.states.push(state);
      },
      onDisconnected: (info) => {
        calls.disconnected.push(info.code);
      },
      onResult: (result) => {
        calls.results.push(result);
      },
      onDrain: (drain) => {
        calls.drains.push(drain);
      },
    },
  });
  return { session, calls };
}

describe("hosts over real Bun loopback TCP", () => {
  test("lifecycle: connect, op/result, drain, close", async () => {
    const listener = createBunListener({ port: 0 });
    const hub = makeHub(listener);
    await hub.server.listen();
    const port = listener.port;
    if (port === null) throw new Error("listener did not bind");

    const { session, calls } = makeSession(port);
    try {
      session.start();
      await waitFor("connected", () => session.state === "connected");
      expect(session.phase).toBe("ready");

      expect(session.send(makeOp(1))).toBe(true);
      await waitFor("the hub dispatches the op", () => hub.ops.length === 1);
      await waitFor("the result reaches the session", () => calls.results.length === 1);
      expect(calls.results[0]?.opId).toBe(1);

      expect(hub.server.drain("exclave-1", { deadlineMs: 2000, reason: "maintenance" })).toBe(true);
      await waitFor("the drain reaches the session", () => calls.drains.length === 1);
      await waitFor("the hub sees the drain ack", () => hub.drainAcks.length === 1);
      await waitFor("stopped", () => session.state === "stopped");
      expect(calls.disconnected).toEqual([1000]);
      expect(calls.states).toContain("connected");
    } finally {
      await session.stop();
      await hub.server.close();
    }
  });

  test("reconnect: a closed tunnel is replaced through a second dial", async () => {
    const listener = createBunListener({ port: 0 });
    const hub = makeHub(listener);
    await hub.server.listen();
    const port = listener.port;
    if (port === null) throw new Error("listener did not bind");

    const { session } = makeSession(port, true);
    try {
      session.start();
      await waitFor("connected", () => session.state === "connected");
      expect(session.connectGen).toBe(1);

      hub.server.getTunnel("exclave-1")?.close(1000, "hub restart");

      await waitFor("gen 2", () => session.connectGen === 2);
      await waitFor("reconnected", () => session.state === "connected");
      expect(hub.admitted.length).toBeGreaterThanOrEqual(2);
      expect(hub.server.getTunnel("exclave-1")).toBe(hub.admitted[hub.admitted.length - 1]);
    } finally {
      await session.stop();
      await hub.server.close();
    }
  });

  test.skipIf(!hasOpenssl)(
    "mTLS: the hub resolves the client certificate fingerprint",
    async () => {
      const certs = createTestCertificates();
      const listener = createBunListener({
        port: 0,
        tls: {
          cert: certs.serverCert,
          key: certs.serverKey,
          ca: certs.clientCert,
          requestCert: true,
          rejectUnauthorized: true,
        },
      });
      const hub = makeHub(listener, certs.clientPin);
      await hub.server.listen();
      const port = listener.port;
      if (port === null) {
        certs.cleanup();
        throw new Error("listener did not bind");
      }

      const { session, calls } = makeSession(port, false, {
        tls: {
          cert: certs.clientCert,
          key: certs.clientKey,
          ca: certs.serverCert,
          rejectUnauthorized: false,
        },
        pins: [certs.serverPin],
      });

      try {
        session.start();
        await waitFor("connected through mTLS", () => session.state === "connected");
        expect(session.phase).toBe("ready");

        session.send(makeOp(1));
        await waitFor("the op crosses mTLS", () => calls.results.length === 1);
        expect(calls.results[0]?.opId).toBe(1);
      } finally {
        await session.stop();
        await hub.server.close();
        certs.cleanup();
      }
    },
  );
});
