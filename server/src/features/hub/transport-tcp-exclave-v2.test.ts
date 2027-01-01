/**
 * Step 6: the v2 exclave TCP transport over `@muzzle/tunnel`.
 *
 * These tests build the adapter directly — in-memory DB, a real `Hub`, an
 * ephemeral port — instead of the full `startMuzzleServer`: the pre-auth caps
 * and the lifecycle are transport concerns, and `onAccept` runs BEFORE the TLS
 * handshake, so plain-TCP clients exercise the cap gate without speaking the
 * wire protocol at all. The full-handshake test is the only one that needs
 * the real `createTunnelHubPorts` ports (and a client certificate).
 */

import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import {
  type BunTlsOptionsWithSigalgs,
  fingerprintOfPem,
  TLS_SIGALGS_WITH_MLDSA,
} from "@muzzle/protocol/x509";
import {
  decodeFrame,
  encodeWireMessage,
  MESSAGE_TYPE,
  WireFrameReader,
  type WireMessage,
} from "@muzzle/wire";
import {
  createHubCore,
  insertExclaveRow,
  makeWireAttest,
  makeWireHello,
} from "../../../test/hub-test-support";
import type { ServerConfig } from "../../core/config";
import { generateSelfSignedCert } from "../../core/tls";
import type { Auth } from "../auth";
import type { ExclaveOpsHandler } from "./ports";
import type { Hub } from "./service";
import { ExclaveTcpTransport, type ExclaveTcpTransportDeps } from "./transport-tcp-exclave";

/**
 * The op handler is irrelevant to the caps and the lifecycle: the cap gate
 * runs before any op exists, and the handshake test only checks the domain
 * outcomes (presence + session row), which the ports own.
 */
const FAKE_OPS: ExclaveOpsHandler = {
  describe: () => ({
    capabilities: [],
    limits: {
      maxOpFrameBytes: 131_072,
      maxConcurrentOps: 4,
      opsPerWindow: 20,
      windowMs: 10_000,
      sessionStaleMs: 60_000,
    },
  }),
  handle: async () => ({ status: "ok", errorCode: null }),
};

interface Harness {
  db: Database;
  config: ServerConfig;
  auth: Auth;
  hub: Hub;
  transport: ExclaveTcpTransport;
  serverCertPem: string;
  /** Idempotent: a second `shutdown()` is a no-op on an already-stopped transport. */
  stop(): Promise<void>;
}

function makeHarness(
  overrides: Partial<ServerConfig> = {},
  opsHandler: ExclaveOpsHandler = FAKE_OPS,
  /** Step 0.3 hooks under test: sudo resolver and event-ack subscriber. */
  hooks: Pick<ExclaveTcpTransportDeps, "resolveSudoEnabled" | "onEventAck"> = {},
): Harness {
  // The historical single-argument loadConfig call read process.env; the
  // explicit env keeps that behavior.
  const core = createHubCore({
    overrides: { port: 0, exclaveTcpPort: 0, dbPath: ":memory:", ...overrides },
    env: process.env,
  });
  const { config, db } = core;
  const auth = core.auth;
  const hub = core.hub;
  if (auth === undefined || hub === undefined) {
    throw new Error("makeHarness requires the core's Auth and Hub");
  }
  // The cert algorithm is irrelevant to the adapter (any valid pair works);
  // ed25519 keeps the test keygen fast.
  const cert = generateSelfSignedCert({
    cn: "muzzle-server",
    days: 30,
    sans: ["DNS:localhost", "IP:127.0.0.1"],
    algorithm: "ed25519",
  });
  const transport = new ExclaveTcpTransport({
    auth,
    db,
    hub,
    serverCertPem: cert.certPem,
    serverKeyPem: cert.keyPem,
    host: "127.0.0.1",
    port: 0,
    maxOpFrameBytes: config.opsFrameBytes,
    sessionStaleMs: config.sessionStaleMs,
    maxConnections: config.exclaveMaxConnections,
    maxPerIp: config.exclaveMaxPerIp,
    config,
    ops: opsHandler,
    ...hooks,
  });
  return {
    db,
    config,
    auth,
    hub,
    transport,
    serverCertPem: cert.certPem,
    stop: async () => {
      await transport.shutdown();
      core.cleanup();
    },
  };
}

/** The mTLS identity row: the exclaves table is the certificate registry. */
function seedExclaveRow(db: Database, id: string, certFingerprint: string): void {
  // This suite's own column shape (naming/token/base-url); the raw SQL lives
  // in the shared helper to keep the file free of deep feature imports.
  insertExclaveRow(db, {
    id,
    certFingerprint,
    name: id,
    tokenHash: "token-hash",
    tokenPrefix: "tok",
    baseUrl: "http://127.0.0.1",
    artifactPath: null,
  });
}

function countRows(db: Database, table: "exclaves" | "sessions"): number {
  const row = db.query(`SELECT COUNT(*) AS count FROM ${table}`).get() as { count: number } | null;
  return row?.count ?? 0;
}

interface RawConnection {
  socket: Bun.Socket<undefined>;
  /** Resolves when the server closes the socket (cap refusal or shutdown). */
  closed: Promise<void>;
  close(): void;
}

/**
 * Plain-TCP connect, no TLS: the server's `onAccept` (and therefore the cap
 * gate) runs on `open`, before any handshake byte, so a raw client is enough
 * to exercise it.
 */
function rawConnect(port: number): Promise<RawConnection> {
  return new Promise((resolve) => {
    let closedResolve!: () => void;
    const closed = new Promise<void>((resolveClosed) => {
      closedResolve = resolveClosed;
    });
    Bun.connect({
      hostname: "127.0.0.1",
      port,
      socket: {
        open(socket) {
          resolve({
            socket,
            closed,
            close() {
              try {
                socket.end();
              } catch {
                // Already gone.
              }
            },
          });
        },
        data() {},
        close() {
          closedResolve();
        },
        error() {},
      },
    });
  });
}

interface WireConnection {
  messages: WireMessage[];
  closed: Promise<void>;
  send(message: WireMessage): void;
  close(): void;
  waitFor(type: number, timeoutMs?: number): Promise<WireMessage>;
}

/** mTLS connect with a client certificate; frames are decoded with the wire reader. */
function tlsConnect(
  port: number,
  clientCert: { certPem: string; keyPem: string },
  serverCertPem: string,
  answerDrain = true,
  answerPings = true,
): Promise<WireConnection> {
  const messages: WireMessage[] = [];
  const reader = new WireFrameReader();
  let socketRef: Bun.Socket<undefined> | undefined;
  let closedResolve!: () => void;
  const closed = new Promise<void>((resolve) => {
    closedResolve = resolve;
  });

  const connection: WireConnection = {
    messages,
    closed,
    send(message) {
      socketRef?.write(encodeWireMessage(message));
    },
    close() {
      try {
        socketRef?.end();
      } catch {
        // Already gone.
      }
    },
    async waitFor(type: number, timeoutMs = 2_000): Promise<WireMessage> {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        const found = messages.find((message) => message.type === type);
        if (found !== undefined) return found;
        await Bun.sleep(5);
      }
      throw new Error(
        `Timed out waiting for wire type ${type}; got [${messages.map((m) => m.type).join(", ")}]`,
      );
    },
  };

  return new Promise((resolve) => {
    // Bun's runtime honours `sigalgs` but its TLSOptions type lacks it; the
    // shared intersection type keeps the literal checked.
    const tls: BunTlsOptionsWithSigalgs = {
      cert: clientCert.certPem,
      key: clientCert.keyPem,
      ca: serverCertPem,
      serverName: "127.0.0.1",
      sigalgs: TLS_SIGALGS_WITH_MLDSA,
    };
    Bun.connect({
      hostname: "127.0.0.1",
      port,
      tls,
      socket: {
        open(socket) {
          socketRef = socket;
          resolve(connection);
        },
        data(_socket, chunk) {
          for (const frame of reader.push(chunk)) {
            const message = decodeFrame(frame);
            messages.push(message);
            // Answer a DRAIN right away so a shutdown settles without the
            // deadline timer; the in-flight ops still gate the close.
            // (`answerDrain: false` keeps the tunnel in the drain window.)
            if (answerDrain && message.type === MESSAGE_TYPE.DRAIN) {
              connection.send({ type: MESSAGE_TYPE.DRAIN_ACK, inFlight: 0 });
            }
            // A live idle client answers the kernel keepalive; presence is
            // refreshed from that inbound frame, not from the server's ping.
            if (answerPings && message.type === MESSAGE_TYPE.PING) {
              connection.send({ type: MESSAGE_TYPE.PONG, ts: Date.now(), echo: message.ts });
            }
            // Mirror the kernel's exclave side, which acks every Event right
            // away (its read loop must not block on subscribers): the server's
            // `onEventAck` port fires from this inbound ack.
            if (message.type === MESSAGE_TYPE.EVENT) {
              connection.send({ type: MESSAGE_TYPE.EVENT_ACK, eventId: message.eventId });
            }
          }
        },
        close() {
          closedResolve();
        },
        error() {},
      },
    });
  });
}

function makeHello(): WireMessage {
  return makeWireHello({
    tenant: "test-tenant",
    agentId: "agent-1",
    instanceId: "instance-1",
    bootId: "boot-1",
    nonce: "nonce-1",
  });
}

function makeAttest(): WireMessage {
  // This suite pins its historical hardcoded version instead of the shared
  // helper's PRODUCT_VERSION default.
  return makeWireAttest({ binaryVersion: "1.0.0" });
}

async function waitForCondition(check: () => boolean, timeoutMs = 2_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (check()) return;
    await Bun.sleep(5);
  }
  throw new Error("Timed out waiting for a condition");
}

/**
 * Test-only view of the transport's private admission gate and its canonical
 * accepted-peer set: the derived open counts have no public getter
 * (`capRefusals` covers refusals only), so the reservation tests read the
 * set directly.
 */
interface TransportGateInternals {
  onAccept(peer: { remoteAddress: string }): boolean;
  onClosed(peer: { remoteAddress: string }): void;
  acceptedPeers: Set<{ remoteAddress: string }>;
}

function gateInternals(transport: ExclaveTcpTransport): TransportGateInternals {
  return transport as unknown as TransportGateInternals;
}

/** Completes the v2 handshake (HELLO → WELCOME → ATTEST → READY) on a live connection. */
async function handshaken(conn: WireConnection): Promise<void> {
  conn.send(makeHello());
  await conn.waitFor(MESSAGE_TYPE.WELCOME);
  conn.send(makeAttest());
  await conn.waitFor(MESSAGE_TYPE.READY);
}

describe("ExclaveTcpTransport (v2, @muzzle/tunnel)", () => {
  test("start() binds an ephemeral port; shutdown() releases it and is idempotent", async () => {
    const h = makeHarness();
    try {
      expect(h.transport.port).toBeUndefined();
      expect(h.transport.capRefusals).toEqual({ maxConnections: 0, maxPerIp: 0 });

      const port = await h.transport.start();
      expect(port).toBeGreaterThan(0);
      expect(h.transport.port).toBe(port);

      await h.transport.shutdown();
      expect(h.transport.port).toBeUndefined();
      // A second shutdown must not throw: the hub server is already gone.
      await h.transport.shutdown();
    } finally {
      await h.stop();
    }
  });

  test("maxConnections refuses the second concurrent socket before its handshake", async () => {
    const h = makeHarness({ exclaveMaxConnections: 1, exclaveMaxPerIp: 100 });
    try {
      const port = await h.transport.start();
      const first = await rawConnect(port);
      const second = await rawConnect(port);
      // The refused socket is terminated at accept (no bye): the client sees
      // a bare close. Waiting for it also orders the assertion after the
      // server-side accept of the second socket.
      await second.closed;
      expect(h.transport.capRefusals).toEqual({ maxConnections: 1, maxPerIp: 0 });

      // The hub admitted nothing: neither the refused socket (terminated at
      // accept) nor the still-handshaking first one produced a tunnel, a
      // session row or a presence entry.
      expect(h.hub.connectedExclaveCount()).toBe(0);
      expect(countRows(h.db, "sessions")).toBe(0);

      first.close();
      await first.closed;
    } finally {
      await h.stop();
    }
  });

  test("maxPerIp refuses the second socket from the same IP, counted separately", async () => {
    const h = makeHarness({ exclaveMaxConnections: 100, exclaveMaxPerIp: 1 });
    try {
      const port = await h.transport.start();
      const first = await rawConnect(port);
      const second = await rawConnect(port);
      await second.closed;
      expect(h.transport.capRefusals).toEqual({ maxConnections: 0, maxPerIp: 1 });

      first.close();
      await first.closed;
    } finally {
      await h.stop();
    }
  });

  test("onClosed releases an accepted peer exactly once; the derived caps stay exact", async () => {
    const h = makeHarness({ exclaveMaxConnections: 3, exclaveMaxPerIp: 2 });
    try {
      const gate = gateInternals(h.transport);
      const peerA = { remoteAddress: "203.0.113.7" };
      const peerB = { remoteAddress: "203.0.113.7" };
      expect(gate.onAccept(peerA)).toBe(true);
      expect(gate.onAccept(peerB)).toBe(true);
      // The per-IP cap (2) refuses a third socket from the same IP.
      expect(gate.onAccept({ remoteAddress: "203.0.113.7" })).toBe(false);
      expect(h.transport.capRefusals).toEqual({ maxConnections: 0, maxPerIp: 1 });

      // A duplicate close report is idempotent: the set still holds exactly
      // one peer, so the derived counts stay exact.
      gate.onClosed(peerA);
      gate.onClosed(peerA);
      expect(gate.acceptedPeers.size).toBe(1);

      // The freed slot admits new peers again…
      expect(gate.onAccept({ remoteAddress: "203.0.113.7" })).toBe(true);
      expect(gate.onAccept({ remoteAddress: "198.51.100.9" })).toBe(true);
      expect(gate.acceptedPeers.size).toBe(3);
      // …and the global cap (3) refuses a further concurrent peer.
      expect(gate.onAccept({ remoteAddress: "198.51.100.10" })).toBe(false);
      expect(h.transport.capRefusals).toEqual({ maxConnections: 1, maxPerIp: 1 });
    } finally {
      await h.stop();
    }
  });

  test("shutdown() clears the accepted-peer set and the gate refuses new peers", async () => {
    const h = makeHarness();
    try {
      const gate = gateInternals(h.transport);
      expect(gate.onAccept({ remoteAddress: "203.0.113.7" })).toBe(true);
      expect(gate.acceptedPeers.size).toBe(1);

      await h.transport.shutdown();
      // Every derived count drops with the set, and the drain-window gate
      // refuses anything new.
      expect(gate.acceptedPeers.size).toBe(0);
      expect(gate.onAccept({ remoteAddress: "203.0.113.8" })).toBe(false);
    } finally {
      await h.stop();
    }
  });

  test("cap slots release exactly once through the listener's stable peer reference", async () => {
    // Two global slots; every loopback socket shares one IP, so the global
    // cap binds at two concurrent sockets.
    const h = makeHarness({ exclaveMaxConnections: 2, exclaveMaxPerIp: 100 });
    try {
      const port = await h.transport.start();
      const gate = gateInternals(h.transport);

      const first = await rawConnect(port);
      await waitForCondition(() => gate.acceptedPeers.size === 1);
      const second = await rawConnect(port);
      await waitForCondition(() => gate.acceptedPeers.size === 2);

      // Both slots taken: a third socket is refused at accept.
      const refused = await rawConnect(port);
      await refused.closed;
      expect(h.transport.capRefusals).toEqual({ maxConnections: 1, maxPerIp: 0 });

      // Closing the first socket reports the SAME peer reference the
      // listener passed to onAccept, so the set delete lands exactly once.
      first.close();
      await first.closed;
      await waitForCondition(() => gate.acceptedPeers.size === 1);

      // Exactly one slot freed: one new socket is admitted…
      const third = await rawConnect(port);
      await waitForCondition(() => gate.acceptedPeers.size === 2);
      // …and the global cap refuses the next one (no double-decrement).
      const refusedAgain = await rawConnect(port);
      await refusedAgain.closed;
      expect(h.transport.capRefusals).toEqual({ maxConnections: 2, maxPerIp: 0 });

      second.close();
      third.close();
      await Promise.all([second.closed, third.closed]);
    } finally {
      await h.stop();
    }
  });

  test("shutdown() with an active connection does not throw and closes the listener", async () => {
    const h = makeHarness();
    const port = await h.transport.start();
    const active = await rawConnect(port);

    await h.transport.shutdown();
    expect(h.transport.port).toBeUndefined();
    // The listener stop reaps the live socket; the client observes the close.
    await active.closed;

    await h.stop();
  });

  test("a full mTLS handshake admits exactly one tunnel with a session row", async () => {
    const h = makeHarness();
    try {
      const port = await h.transport.start();
      const clientCert = generateSelfSignedCert({
        cn: "exclave-alpha",
        days: 30,
        algorithm: "ed25519",
      });
      seedExclaveRow(h.db, "exclave-alpha", fingerprintOfPem(clientCert.certPem));

      const conn = await tlsConnect(port, clientCert, h.serverCertPem);
      await handshaken(conn);

      // The domain outcomes survive the tunnel swap: one connected exclave,
      // one open session row.
      expect(h.hub.connectedExclaveCount()).toBe(1);
      const open = h.db
        .query("SELECT COUNT(*) AS c FROM sessions WHERE disconnected_at IS NULL")
        .get() as { c: number } | null;
      expect(open?.c ?? 0).toBe(1);

      conn.close();
      await conn.closed;
      // The slot frees again: presence forgets the exclave.
      await waitForCondition(() => h.hub.connectedExclaveCount() === 0);
    } finally {
      await h.stop();
    }
  });

  // -------------------------------------------------------------------------
  // Step 0.3: the event plane (sendEvent / EventAck) and the sudo hook
  // -------------------------------------------------------------------------

  test("sendEvent delivers an Event; the client's EventAck triggers onEventAck", async () => {
    const acks: Array<{ exclaveId: string; eventId: number }> = [];
    const h = makeHarness({}, FAKE_OPS, {
      onEventAck: (exclaveId, eventId) => acks.push({ exclaveId, eventId }),
    });
    try {
      const port = await h.transport.start();
      const clientCert = generateSelfSignedCert({
        cn: "exclave-alpha",
        days: 30,
        algorithm: "ed25519",
      });
      seedExclaveRow(h.db, "exclave-alpha", fingerprintOfPem(clientCert.certPem));
      const conn = await tlsConnect(port, clientCert, h.serverCertPem);
      await handshaken(conn);

      // An exclave with no admitted tunnel: the nudge goes nowhere.
      expect(h.transport.sendEvent("exclave-ghost", "sudo.request", {})).toBeNull();

      const eventId = h.transport.sendEvent("exclave-alpha", "sudo.request", { requestId: 42 });
      expect(eventId).toBe(1);

      // The Event reaches the connected client, whole and addressed.
      const event = await conn.waitFor(MESSAGE_TYPE.EVENT);
      expect(event).toMatchObject({
        type: MESSAGE_TYPE.EVENT,
        eventId: 1,
        kind: "sudo.request",
        payload: { requestId: 42 },
      });

      // The client auto-acked it (the tlsConnect rig); the server-side hook ran.
      await waitForCondition(() => acks.length === 1);
      expect(acks[0]).toEqual({ exclaveId: "exclave-alpha", eventId: 1 });

      // Per-tunnel monotonic ids: the next event is 2.
      expect(h.transport.sendEvent("exclave-alpha", "sudo.revoke", {})).toBe(2);

      conn.close();
      await conn.closed;
      await waitForCondition(() => h.hub.connectedExclaveCount() === 0);
      // The exclave is disconnected: no admitted tunnel, no event id.
      expect(h.transport.sendEvent("exclave-alpha", "sudo.request", {})).toBeNull();
    } finally {
      await h.stop();
    }
  });

  test("resolveSudoEnabled flows through the transport into Ready.sudoEnabled", async () => {
    const h = makeHarness({}, FAKE_OPS, { resolveSudoEnabled: () => true });
    try {
      const port = await h.transport.start();
      const clientCert = generateSelfSignedCert({
        cn: "exclave-alpha",
        days: 30,
        algorithm: "ed25519",
      });
      seedExclaveRow(h.db, "exclave-alpha", fingerprintOfPem(clientCert.certPem));
      const conn = await tlsConnect(port, clientCert, h.serverCertPem);
      await handshaken(conn);

      const ready = conn.messages.find((message) => message.type === MESSAGE_TYPE.READY);
      expect(ready).toMatchObject({ type: MESSAGE_TYPE.READY, sudoEnabled: true });

      conn.close();
      await conn.closed;
    } finally {
      await h.stop();
    }
  });

  test("the hub heartbeat pings refresh presence and the session row without ops", async () => {
    // A 40 ms domain heartbeat: several pings land inside the test window.
    const h = makeHarness({ heartbeatIntervalMs: 40 });
    try {
      const port = await h.transport.start();
      const clientCert = generateSelfSignedCert({
        cn: "exclave-alpha",
        days: 30,
        algorithm: "ed25519",
      });
      seedExclaveRow(h.db, "exclave-alpha", fingerprintOfPem(clientCert.certPem));
      const conn = await tlsConnect(port, clientCert, h.serverCertPem);
      await handshaken(conn);

      // No op ever runs: only the domain ping (Heartbeat → connection.ping →
      // hub.heartbeat) can move the session row's heartbeat, and the exclave
      // presence is derived from the same liveness write. Before the fix the
      // v2 adapter's ping was a no-op, so an idle exclave aged out of its row.
      await waitForCondition(() => {
        const row = h.db
          .query(
            `SELECT connected_at, last_heartbeat_at FROM sessions
             WHERE exclave_id = 'exclave-alpha'`,
          )
          .get() as { connected_at: string; last_heartbeat_at: string } | null;
        return row !== null && row.last_heartbeat_at > row.connected_at;
      });
      expect(h.hub.getPresence("exclave-alpha")).toMatchObject({ connected: true });

      conn.close();
      await conn.closed;
    } finally {
      await h.stop();
    }
  });

  test("shutdown drains the admitted tunnel: an in-flight op's RESULT leaves before the BYE", async () => {
    let opStarted = false;
    let releaseOp!: () => void;
    const gate = new Promise<void>((resolve) => {
      releaseOp = resolve;
    });
    const slowOps: ExclaveOpsHandler = {
      ...FAKE_OPS,
      handle: async (conn, payload) => {
        opStarted = true;
        await gate;
        // Like the real handler, the frame goes out BEFORE the outcome is
        // returned; the drain must not cut it.
        conn.send({ type: "ok", opId: payload.opId, result: {} });
        return { status: "ok", errorCode: null };
      },
    };
    const h = makeHarness({}, slowOps);
    try {
      const port = await h.transport.start();
      const clientCert = generateSelfSignedCert({
        cn: "exclave-alpha",
        days: 30,
        algorithm: "ed25519",
      });
      seedExclaveRow(h.db, "exclave-alpha", fingerprintOfPem(clientCert.certPem));
      const conn = await tlsConnect(port, clientCert, h.serverCertPem);
      await handshaken(conn);

      // An op in flight when the shutdown starts: the DRAIN must not cut it.
      conn.send({
        type: MESSAGE_TYPE.OP,
        opId: 1,
        method: "secrets.list",
        params: {},
        deadlineMs: 5_000,
      });
      await waitForCondition(() => opStarted);

      const shuttingDown = h.transport.shutdown();
      // The client auto-acked the DRAIN (tlsConnect); the close waits for the
      // op to settle, so its RESULT still leaves on the tunnel.
      releaseOp();
      await shuttingDown;
      await conn.closed;

      const types = conn.messages.map((message) => message.type);
      const drainAt = types.indexOf(MESSAGE_TYPE.DRAIN);
      const resultAt = types.indexOf(MESSAGE_TYPE.RESULT);
      const byeAt = types.indexOf(MESSAGE_TYPE.BYE);
      expect(drainAt).toBeGreaterThanOrEqual(0);
      expect(resultAt).toBeGreaterThan(drainAt);
      expect(byeAt).toBeGreaterThan(resultAt);
    } finally {
      await h.stop();
    }
  });

  test("a tunnel that stops answering pings dies on sessionTimeoutMs, not the 45 s default", async () => {
    // heartbeat 100 ms and deadWindowMs = sessionTimeoutMs 400 ms: the
    // silent client must be reaped within ~1 s. Without the transport
    // passing `deadWindowMs` the kernel keeps its 45 s default and the
    // socket outlives any sane test window.
    const h = makeHarness({ heartbeatIntervalMs: 100, sessionTimeoutMs: 400 });
    try {
      const port = await h.transport.start();
      const clientCert = generateSelfSignedCert({
        cn: "exclave-alpha",
        days: 30,
        algorithm: "ed25519",
      });
      seedExclaveRow(h.db, "exclave-alpha", fingerprintOfPem(clientCert.certPem));
      const conn = await tlsConnect(port, clientCert, h.serverCertPem, true, false);
      await handshaken(conn);

      // The client never answers the kernel PINGs: the server must close the
      // dead tunnel inside the window.
      let closed = false;
      void conn.closed.then(() => {
        closed = true;
      });
      await waitForCondition(() => closed, 2_000);
      expect(closed).toBe(true);
    } finally {
      await h.stop();
    }
  });

  // The drain window alone is 5 s (the tunnel never acks the DRAIN), so the
  // default 5 s test timeout would fire mid-shutdown.
  test("a socket arriving during the drain window is refused without a handshake", async () => {
    const h = makeHarness();
    try {
      const port = await h.transport.start();
      const clientCert = generateSelfSignedCert({
        cn: "exclave-alpha",
        days: 30,
        algorithm: "ed25519",
      });
      seedExclaveRow(h.db, "exclave-alpha", fingerprintOfPem(clientCert.certPem));
      // The admitted tunnel never answers the DRAIN: the shutdown holds the
      // 5 s drain window open, so the listener is still up while it runs.
      const conn = await tlsConnect(port, clientCert, h.serverCertPem, false);
      await handshaken(conn);

      const shuttingDown = h.transport.shutdown();
      // The pre-auth gate already reports the shutdown: the new socket is
      // terminated at accept — no TLS handshake, no hub involvement. The
      // refusal is immediate; without the flag the socket would survive
      // the whole 5 s drain window until the listener stop.
      const late = await rawConnect(port);
      let lateClosedAt = 0;
      void late.closed.then(() => {
        lateClosedAt = Date.now();
      });
      await waitForCondition(() => lateClosedAt > 0, 1_000);

      await shuttingDown;
      await conn.closed;
    } finally {
      await h.stop();
    }
  }, 10_000);
});
