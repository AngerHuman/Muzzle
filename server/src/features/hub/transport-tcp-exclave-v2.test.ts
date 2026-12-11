/**
 * Step 6: the v2 exclave TCP transport over `@muzzle/tunnel`.
 *
 * These tests build the adapter directly — in-memory DB, a real `Hub`, an
 * ephemeral port — instead of the full `startMuzzleServer`: the pre-auth caps
 * and the lifecycle are transport concerns, and `onAccept` runs BEFORE the TLS
 * handshake, so plain-TCP clients exercise the cap gate without speaking the
 * wire protocol at all. The full-handshake test is the only one that needs
 * the real `createHubPortsV2` ports (and a client certificate).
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
import { loadConfig, type ServerConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { generateSelfSignedCert } from "../../core/tls";
import { Auth } from "../auth";
import type { ExclaveOpsHandler } from "./ports";
import { Hub } from "./service";
import { ExclaveTcpTransport } from "./transport-tcp-exclave";

/**
 * The op handler is irrelevant to the caps and the lifecycle: the cap gate
 * runs before any op exists, and the handshake test only checks the domain
 * outcomes (presence + session row), which the ports own.
 */
const FAKE_OPS: ExclaveOpsHandler = {
  describe: () => ({
    protocolVersion: 1,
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
  oversize: () => {},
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

function makeHarness(overrides: Partial<ServerConfig> = {}): Harness {
  const db = openDatabase(":memory:");
  const config = loadConfig({
    port: 0,
    exclaveTcpPort: 0,
    dbPath: ":memory:",
    ...overrides,
  });
  // The cert algorithm is irrelevant to the adapter (any valid pair works);
  // ed25519 keeps the test keygen fast.
  const cert = generateSelfSignedCert({
    cn: "muzzle-server",
    days: 30,
    sans: ["DNS:localhost", "IP:127.0.0.1"],
    algorithm: "ed25519",
  });
  const auth = new Auth(db, config);
  const hub = new Hub(db, config, FAKE_OPS);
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
    ops: FAKE_OPS,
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
      hub.shutdown();
      db.close();
    },
  };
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
            messages.push(decodeFrame(frame));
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
  return {
    type: MESSAGE_TYPE.HELLO,
    min: 1,
    max: 1,
    tenant: "test-tenant",
    agentId: "agent-1",
    instanceId: "instance-1",
    bootId: "boot-1",
    nonce: "nonce-1",
    resume: null,
    capabilities: [],
    clientTime: new Date().toISOString(),
  };
}

function makeAttest(): WireMessage {
  return { type: MESSAGE_TYPE.ATTEST, pins: [], posture: {}, binaryVersion: "1.0.0" };
}

async function waitForCondition(check: () => boolean, timeoutMs = 2_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (check()) return;
    await Bun.sleep(5);
  }
  throw new Error("Timed out waiting for a condition");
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
      // A raw insert keeps the test free of a deep feature import (the
      // architecture rule); the exclaves row is the mTLS identity registry.
      h.db
        .query(
          `INSERT INTO exclaves
            (id, name, token_hash, token_prefix, cert_fingerprint, base_url, target,
             artifact_path, artifact_size, downloads, created_at, revoked_at)
           VALUES (?, ?, ?, ?, ?, 'http://127.0.0.1', 'bun-linux-x64', NULL, 0, 0, ?, NULL)`,
        )
        .run(
          "exclave-alpha",
          "exclave-alpha",
          "token-hash",
          "tok",
          fingerprintOfPem(clientCert.certPem),
          new Date().toISOString(),
        );

      const conn = await tlsConnect(port, clientCert, h.serverCertPem);
      conn.send(makeHello());
      await conn.waitFor(MESSAGE_TYPE.WELCOME);
      conn.send(makeAttest());
      await conn.waitFor(MESSAGE_TYPE.READY);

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
});
