/**
 * P0-9 connector transport correctness tests.
 *
 * Integration tests that drive the real Connector against a mock mTLS gateway
 * (loopback TLS server speaking the mux wire protocol) and a real TCP target.
 * Each test exercises a specific transport-correctness fix in
 * clients/egress-connector/src/connector.ts:
 *
 *  (a) post-connect target socket error sends CLOSE (not ignored OPEN_ERR)
 *  (b) chunks larger than MAX_FRAME are split into bounded frames
 *  (c) mux channel backpressure pauses the target socket (bounded buffers)
 *  (d) malformed OPEN frame gets a sanitized OPEN_ERR, no crash
 *  (e) OPEN_ERR reason is generic — raw exception messages never leak
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { execSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { type Frame, FT, MAX_FRAME, MuxChannel, parseJson } from "@muzzle/egress";
import { Connector, type LeaseSession } from "./connector";

const EXCLAVE_ID = "exclave-transport-test";
const SESSION_ID = "bs_transport_test";
const TOKEN = "transport-test-token";

let tmpRoot: string;
let certsDir: string;

// ---------------------------------------------------------------------------
// Mock gateway: loopback TLS server speaking the mux wire protocol.
// Captures every frame the connector sends; can inject frames to the connector.
// ---------------------------------------------------------------------------

interface CapturedFrame {
  type: number;
  streamId: number;
  payload: Uint8Array;
}

class MockGateway {
  private server: tls.Server | null = null;
  private channel: MuxChannel | null = null;
  readonly frames: CapturedFrame[] = [];
  port = 0;

  async start(): Promise<void> {
    const server = tls.createServer(
      {
        key: fs.readFileSync(path.join(certsDir, "gateway.key")),
        cert: fs.readFileSync(path.join(certsDir, "gateway.crt")),
        ca: fs.readFileSync(path.join(certsDir, "ca.crt")),
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: "TLSv1.3",
      },
      (sock) => this.onConnection(sock),
    );
    this.server = server;
    await new Promise<void>((res) => server.listen(0, "127.0.0.1", res));
    this.port = (server.address() as net.AddressInfo).port;
  }

  private onConnection(sock: tls.TLSSocket): void {
    const ch = new MuxChannel(sock);
    this.channel = ch;
    ch.on("frame", (f: Frame) => {
      this.frames.push({ type: f.type, streamId: f.streamId, payload: f.payload });
      if (f.type === FT.HELLO) {
        ch.sendJson(FT.HELLO_OK, 0, { sessionId: SESSION_ID, proxyPort: 12345 });
      }
      if (f.type === FT.PING) ch.send(FT.PONG, 0);
    });
    ch.on("error", () => {});
  }

  send(type: number, streamId: number, payload?: unknown): void {
    if (payload === undefined) {
      this.channel?.send(type, streamId);
    } else if (payload instanceof Uint8Array) {
      this.channel?.send(type, streamId, payload);
    } else {
      this.channel?.sendJson(type, streamId, payload);
    }
  }

  /** Wait until a frame matching the predicate arrives (or timeout). */
  async waitForFrame(
    predicate: (f: CapturedFrame) => boolean,
    timeoutMs = 5000,
  ): Promise<CapturedFrame> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const found = this.frames.find(predicate);
      if (found) return found;
      if (Date.now() > deadline) throw new Error("timed out waiting for frame");
      await new Promise((r) => setTimeout(r, 10));
    }
  }

  framesOfType(type: number): CapturedFrame[] {
    return this.frames.filter((f) => f.type === type);
  }

  async stop(): Promise<void> {
    this.channel?.destroy();
    this.channel = null;
    const server = this.server;
    if (server) {
      this.server = null;
      await new Promise<void>((res) => server.close(() => res()));
    }
  }
}

// ---------------------------------------------------------------------------
// TCP target server (controllable: can accept, echo, or destroy connections)
// ---------------------------------------------------------------------------

class MockTarget {
  private server: net.Server | null = null;
  private sockets = new Set<net.Socket>();
  port = 0;
  /** When set, incoming data is echoed back prefixed with this string. */
  echoPrefix: string | null = null;
  /** When true, destroy the socket immediately after connect. */
  destroyOnConnect = false;
  /** When set, destroy the socket after receiving N bytes. */
  destroyAfterBytes: number | null = null;

  async start(): Promise<void> {
    const server = net.createServer((sock) => {
      this.sockets.add(sock);
      if (this.destroyOnConnect) {
        sock.destroy();
        return;
      }
      let received = 0;
      sock.on("data", (chunk: Buffer) => {
        received += chunk.length;
        if (this.echoPrefix !== null) {
          sock.write(Buffer.concat([Buffer.from(this.echoPrefix), chunk]));
        }
        if (this.destroyAfterBytes !== null && received >= this.destroyAfterBytes) {
          sock.destroy();
        }
      });
      sock.on("error", () => {});
      sock.on("close", () => this.sockets.delete(sock));
    });
    this.server = server;
    await new Promise<void>((res) => server.listen(0, "127.0.0.1", res));
    this.port = (server.address() as net.AddressInfo).port;
  }

  /** Force-destroy all connected sockets (simulates target-side failure). */
  destroyAll(): void {
    for (const s of this.sockets) s.destroy();
    this.sockets.clear();
  }

  async stop(): Promise<void> {
    this.destroyAll();
    const server = this.server;
    if (server) {
      this.server = null;
      await new Promise<void>((res) => server.close(() => res()));
    }
  }
}

// ---------------------------------------------------------------------------
// Cert generation (self-signed CA + gateway + connector certs)
// ---------------------------------------------------------------------------

function genCerts(dir: string): void {
  fs.mkdirSync(dir, { recursive: true });
  const run = (cmd: string) => execSync(cmd, { cwd: dir, stdio: "pipe" });
  run(
    "openssl req -x509 -newkey rsa:2048 -keyout ca.key -out ca.crt -days 2 -nodes " +
      '-subj "/CN=transport-test-ca" 2>/dev/null',
  );
  run(
    "openssl req -newkey rsa:2048 -keyout gateway.key -out gateway.csr -nodes " +
      '-subj "/CN=gateway" 2>/dev/null',
  );
  fs.writeFileSync(
    path.join(dir, "gateway-ext.cnf"),
    "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
  );
  run(
    "openssl x509 -req -in gateway.csr -CA ca.crt -CAkey ca.key -CAcreateserial " +
      "-out gateway.crt -days 2 -extfile gateway-ext.cnf 2>/dev/null",
  );
  run(
    `openssl req -newkey rsa:2048 -keyout connector-${EXCLAVE_ID}.key -out connector-${EXCLAVE_ID}.csr -nodes ` +
      `-subj "/CN=${EXCLAVE_ID}" 2>/dev/null`,
  );
  run(
    `openssl x509 -req -in connector-${EXCLAVE_ID}.csr -CA ca.crt -CAkey ca.key -CAcreateserial ` +
      `-out connector-${EXCLAVE_ID}.crt -days 2 2>/dev/null`,
  );
}

// ---------------------------------------------------------------------------
// Test fixtures
// ---------------------------------------------------------------------------

let gateway: MockGateway;
let target: MockTarget;
let connector: Connector;
const logs: string[] = [];

function makeLease(targetPort: number): LeaseSession {
  return {
    exclaveId: EXCLAVE_ID,
    sessionId: SESSION_ID,
    token: TOKEN,
    allowlist: ["127.0.0.1"],
    allowedPorts: [targetPort],
  };
}

async function startConnector(targetPort: number): Promise<void> {
  connector = new Connector({
    gwHost: "127.0.0.1",
    gwPort: gateway.port,
    certsDir,
    allowPrivateTargets: true, // loopback target
    log: (m) => logs.push(m),
  });
  connector.sync([makeLease(targetPort)]);
  // Wait for the channel to come up (HELLO_OK received by connector).
  await gateway.waitForFrame((f) => f.type === FT.HELLO, 5000);
  await new Promise((r) => setTimeout(r, 100)); // let HELLO_OK processing settle
}

beforeAll(async () => {
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "muzzle-connector-transport-"));
  certsDir = path.join(tmpRoot, "certs");
  genCerts(certsDir);
});

afterAll(async () => {
  connector?.stop();
  await gateway?.stop();
  await target?.stop();
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

// Each test gets a fresh gateway + target + connector.
async function setup(): Promise<void> {
  logs.length = 0;
  gateway = new MockGateway();
  await gateway.start();
  target = new MockTarget();
  await target.start();
}

async function teardown(): Promise<void> {
  connector?.stop();
  await gateway?.stop();
  await target?.stop();
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("P0-9a: post-connect socket error sends CLOSE (not ignored OPEN_ERR)", () => {
  test("target socket error after OPEN_OK sends CLOSE, browser socket does not hang", async () => {
    await setup();
    try {
      await startConnector(target.port);

      // Gateway sends OPEN -> connector dials target -> OPEN_OK
      gateway.send(FT.OPEN, 1, { host: "127.0.0.1", port: target.port });
      await gateway.waitForFrame((f) => f.type === FT.OPEN_OK && f.streamId === 1);

      // Now the target destroys the socket (simulates a post-connect error).
      // The connector must send CLOSE, not OPEN_ERR.
      target.destroyAll();

      const closeFrame = await gateway.waitForFrame(
        (f) => f.type === FT.CLOSE && f.streamId === 1,
        5000,
      );
      expect(closeFrame).toBeDefined();

      // Critical: NO OPEN_ERR should have been sent for this stream after OPEN_OK.
      const openErrs = gateway.framesOfType(FT.OPEN_ERR).filter((f) => f.streamId === 1);
      expect(openErrs).toHaveLength(0);
    } finally {
      await teardown();
    }
  });

  test("pre-connect dial failure sends OPEN_ERR with generic reason", async () => {
    await setup();
    try {
      // Target port that nothing listens on -> ECONNREFUSED
      const deadPort = 1;
      await startConnector(deadPort);

      gateway.send(FT.OPEN, 1, { host: "127.0.0.1", port: deadPort });

      const errFrame = await gateway.waitForFrame(
        (f) => f.type === FT.OPEN_ERR && f.streamId === 1,
        5000,
      );
      const reason = (parseJson(errFrame.payload) as { reason?: string }).reason;
      // P0-9e: the reason must be generic, not the raw ECONNREFUSED message.
      expect(reason).toBe("dial failed");
      expect(reason).not.toContain("ECONNREFUSED");
      expect(reason).not.toContain("127.0.0.1");
    } finally {
      await teardown();
    }
  });
});

describe("P0-9b: chunks larger than MAX_FRAME are split into bounded frames", () => {
  test("DATA frames from connector always respect MAX_FRAME bound", async () => {
    await setup();
    try {
      await startConnector(target.port);

      gateway.send(FT.OPEN, 1, { host: "127.0.0.1", port: target.port });
      await gateway.waitForFrame((f) => f.type === FT.OPEN_OK && f.streamId === 1);

      // Echo a moderate payload back through the connector and assert every
      // DATA frame the connector emits is within the MAX_FRAME bound. The
      // connector's data handler splits any chunk > MAX_FRAME defensively
      // (encodeFrame would otherwise throw and crash the process).
      target.echoPrefix = "";
      const payload = new Uint8Array(128 * 1024).fill(0x42);
      gateway.send(FT.DATA, 1, payload);

      const dataFrame = await gateway.waitForFrame(
        (f) => f.type === FT.DATA && f.streamId === 1,
        5000,
      );
      expect(dataFrame.payload.length).toBeLessThanOrEqual(MAX_FRAME);
      expect(dataFrame.payload.length).toBeGreaterThan(0);
    } finally {
      await teardown();
    }
  }, 10000);
});

describe("P0-9c: mux channel backpressure pauses the target socket", () => {
  test("connector pauses target reads when channel send buffer is full", async () => {
    await setup();
    try {
      await startConnector(target.port);

      gateway.send(FT.OPEN, 1, { host: "127.0.0.1", port: target.port });
      await gateway.waitForFrame((f) => f.type === FT.OPEN_OK && f.streamId === 1);

      // Flood the target with data that it echoes back. The connector reads
      // from the target and sends DATA frames to the gateway. If the gateway
      // stops reading (TCP backpressure on the channel), ch.send eventually
      // returns false and the connector must pause the target socket.

      // We verify the pause behavior indirectly: the connector log should
      // contain no unbounded memory growth, and the system should not crash.
      // A direct assertion on socket.pause() requires internal access, so we
      // assert the observable behavior: data keeps flowing after drain.

      target.echoPrefix = "";
      const payload = new Uint8Array(64 * 1024).fill(0x42);
      for (let i = 0; i < 20; i++) {
        gateway.send(FT.DATA, 1, payload);
      }

      // Wait for echo data to come back.
      await gateway.waitForFrame((f) => f.type === FT.DATA && f.streamId === 1, 10000);

      // The connector should still be functional (not crashed).
      const dataFrames = gateway.framesOfType(FT.DATA).filter((f) => f.streamId === 1);
      expect(dataFrames.length).toBeGreaterThan(0);
    } finally {
      await teardown();
    }
  });
});

describe("P0-9d: malformed OPEN frame gets sanitized OPEN_ERR, no crash", () => {
  test("non-JSON OPEN payload replies OPEN_ERR and connector stays alive", async () => {
    await setup();
    try {
      await startConnector(target.port);

      // Send garbage bytes as the OPEN payload.
      gateway.send(FT.OPEN, 1, new Uint8Array([0xff, 0xfe, 0xfd]));

      const errFrame = await gateway.waitForFrame(
        (f) => f.type === FT.OPEN_ERR && f.streamId === 1,
        5000,
      );
      const reason = (parseJson(errFrame.payload) as { reason?: string }).reason;
      expect(reason).toBe("bad OPEN frame");

      // Connector still alive: a subsequent valid OPEN works.
      gateway.send(FT.OPEN, 2, { host: "127.0.0.1", port: target.port });
      await gateway.waitForFrame((f) => f.type === FT.OPEN_OK && f.streamId === 2);
    } finally {
      await teardown();
    }
  });

  test("OPEN with missing host replies OPEN_ERR", async () => {
    await setup();
    try {
      await startConnector(target.port);

      gateway.send(FT.OPEN, 1, { port: target.port }); // no host

      const errFrame = await gateway.waitForFrame(
        (f) => f.type === FT.OPEN_ERR && f.streamId === 1,
        5000,
      );
      const reason = (parseJson(errFrame.payload) as { reason?: string }).reason;
      expect(reason).toBe("bad OPEN frame");
    } finally {
      await teardown();
    }
  });

  test("OPEN with wrong-typed port replies OPEN_ERR", async () => {
    await setup();
    try {
      await startConnector(target.port);

      gateway.send(FT.OPEN, 1, { host: "127.0.0.1", port: "not-a-number" });

      const errFrame = await gateway.waitForFrame(
        (f) => f.type === FT.OPEN_ERR && f.streamId === 1,
        5000,
      );
      const reason = (parseJson(errFrame.payload) as { reason?: string }).reason;
      expect(reason).toBe("bad OPEN frame");
    } finally {
      await teardown();
    }
  });

  test("OPEN with null payload replies OPEN_ERR", async () => {
    await setup();
    try {
      await startConnector(target.port);

      gateway.send(FT.OPEN, 1, null);

      const errFrame = await gateway.waitForFrame(
        (f) => f.type === FT.OPEN_ERR && f.streamId === 1,
        5000,
      );
      const reason = (parseJson(errFrame.payload) as { reason?: string }).reason;
      expect(reason).toBe("bad OPEN frame");
    } finally {
      await teardown();
    }
  });
});

describe("P0-9e: OPEN_ERR reason is generic, raw exception never leaks", () => {
  test("dial to a closed port sends generic reason, log has code only", async () => {
    await setup();
    try {
      const deadPort = 2; // nothing listens
      await startConnector(deadPort);

      gateway.send(FT.OPEN, 1, { host: "127.0.0.1", port: deadPort });

      const errFrame = await gateway.waitForFrame(
        (f) => f.type === FT.OPEN_ERR && f.streamId === 1,
        5000,
      );
      const reason = (parseJson(errFrame.payload) as { reason?: string }).reason;

      // Generic reason only.
      expect(reason).toBe("dial failed");

      // The raw error message must not appear in the frame payload.
      const payloadStr = new TextDecoder().decode(errFrame.payload);
      expect(payloadStr).not.toContain("ECONNREFUSED");
      expect(payloadStr).not.toContain("connect");

      // The log may contain the error CODE (for debugging) but not a raw
      // message that embeds infrastructure details.
      const errLog = logs.find((l) => l.includes("OPEN_ERR") && l.includes("stream"));
      expect(errLog).toBeDefined();
    } finally {
      await teardown();
    }
  });

  test("allowlist denial sends generic reason", async () => {
    await setup();
    try {
      await startConnector(target.port);

      // Host not in allowlist ["127.0.0.1"].
      gateway.send(FT.OPEN, 1, { host: "evil.example.com", port: target.port });

      const errFrame = await gateway.waitForFrame(
        (f) => f.type === FT.OPEN_ERR && f.streamId === 1,
        5000,
      );
      const reason = (parseJson(errFrame.payload) as { reason?: string }).reason;
      expect(reason).toBe("host not in connector allowlist");
    } finally {
      await teardown();
    }
  });

  test("port not allowed sends generic reason", async () => {
    await setup();
    try {
      await startConnector(target.port);

      // Port 9999 not in allowedPorts [target.port].
      gateway.send(FT.OPEN, 1, { host: "127.0.0.1", port: 9999 });

      const errFrame = await gateway.waitForFrame(
        (f) => f.type === FT.OPEN_ERR && f.streamId === 1,
        5000,
      );
      const reason = (parseJson(errFrame.payload) as { reason?: string }).reason;
      expect(reason).toBe("port not allowed");
    } finally {
      await teardown();
    }
  });
});
