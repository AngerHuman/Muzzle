/**
 * POC browser egress gateway tests (in-process, no docker): channel auth,
 * CONNECT policy, the tunneled data path through a test connector, and
 * revoke teardown.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { EgressGateway } from "../src/features/browser/gateway";
import {
  genBrowserCerts,
  genConnectorCert,
  rawConnect,
  TestConnector,
  tunnelHttp,
} from "./browser-helpers";

const EXCLAVE_ID = "exclave-gw-test";
const SESSION_ID = "bs_gw_test_session";

let dir: string;
let certsDir: string;
let gateway: EgressGateway;
let connector: TestConnector | null = null;
let targetServer: http.Server | null = null;
let targetPort = 0;

beforeEach(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "muzzle-gw-test-"));
  certsDir = path.join(dir, "certs");
  genBrowserCerts(certsDir, [EXCLAVE_ID]);
  gateway = new EgressGateway({
    certsDir,
    channelHost: "127.0.0.1",
    channelPort: 0,
    proxyHost: "127.0.0.1",
    log: () => {},
  });
  await gateway.start();
  // A plain-HTTP target the connector can dial (the gateway/connector are
  // protocol-agnostic byte pipes; HTTPS-only is a session policy).
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end(`target-ok:${req.url}`);
  });
  targetServer = server;
  await new Promise<void>((res) => server.listen(0, "127.0.0.1", res));
  targetPort = (server.address() as net.AddressInfo).port;
});

afterEach(async () => {
  connector?.destroy();
  connector = null;
  await gateway.stop();
  const server = targetServer;
  targetServer = null;
  if (server) {
    await new Promise<void>((res) => server.close(() => res()));
  }
  fs.rmSync(dir, { recursive: true, force: true });
});

async function registerSession(allowlist: string[], allowedPorts: number[]) {
  return await gateway.registerSession({
    sessionId: SESSION_ID,
    exclaveId: EXCLAVE_ID,
    allowlist,
    allowedPorts,
  });
}

async function connectConnector(token: string, allowlist: string[], allowedPorts: number[]) {
  const c = new TestConnector({
    exclaveId: EXCLAVE_ID,
    sessionId: SESSION_ID,
    token,
    allowlist,
    allowedPorts,
    certsDir,
    gwHost: "127.0.0.1",
    gwPort: gateway.channelPort,
  });
  await c.connect();
  connector = c;
  return c;
}

describe("egress channel auth", () => {
  test("a bad session token is rejected with HELLO_ERR", async () => {
    const { token } = await registerSession(["127.0.0.1"], [targetPort]);
    const bad = new TestConnector({
      exclaveId: EXCLAVE_ID,
      sessionId: SESSION_ID,
      token: `${token}-wrong`,
      allowlist: ["127.0.0.1"],
      allowedPorts: [targetPort],
      certsDir,
      gwHost: "127.0.0.1",
      gwPort: gateway.channelPort,
    });
    await expect(bad.connect()).rejects.toThrow(/HELLO rejected/);
    bad.destroy();
  });

  test("a cert CN that does not match the exclave id is rejected", async () => {
    const { token } = await registerSession(["127.0.0.1"], [targetPort]);
    // A connector cert for a DIFFERENT exclave id presents the wrong CN.
    genConnectorCert(certsDir, "exclave-other");
    const bad = new TestConnector({
      exclaveId: "exclave-other",
      sessionId: SESSION_ID,
      token,
      allowlist: ["127.0.0.1"],
      allowedPorts: [targetPort],
      certsDir,
      gwHost: "127.0.0.1",
      gwPort: gateway.channelPort,
    });
    await expect(bad.connect()).rejects.toThrow(/HELLO rejected/);
    bad.destroy();
  });

  test("an unknown session id is rejected", async () => {
    const bad = new TestConnector({
      exclaveId: EXCLAVE_ID,
      sessionId: "bs_nonexistent",
      token: "x",
      allowlist: ["127.0.0.1"],
      allowedPorts: [targetPort],
      certsDir,
      gwHost: "127.0.0.1",
      gwPort: gateway.channelPort,
    });
    await expect(bad.connect()).rejects.toThrow(/HELLO rejected/);
    bad.destroy();
  });
});

describe("CONNECT proxy policy", () => {
  test("non-CONNECT requests are refused with 405 (no open proxy)", async () => {
    const { proxyPort } = await registerSession(["127.0.0.1"], [targetPort]);
    const status = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        { host: "127.0.0.1", port: proxyPort, path: "http://example.com/", method: "GET" },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        },
      );
      req.on("error", reject);
      req.end();
    });
    expect(status).toBe(405);
  });

  test("CONNECT to a host outside the allowlist is refused with 403", async () => {
    const { proxyPort, token } = await registerSession(["127.0.0.1"], [targetPort]);
    await connectConnector(token, ["127.0.0.1"], [targetPort]);
    const result = await rawConnect(proxyPort, "evil.example", 443);
    expect(result.status).toBe(403);
  });

  test("CONNECT to a port outside the session policy is refused with 403", async () => {
    const { proxyPort, token } = await registerSession(["127.0.0.1"], [443]);
    await connectConnector(token, ["127.0.0.1"], [443]);
    const result = await rawConnect(proxyPort, "127.0.0.1", targetPort);
    expect(result.status).toBe(403);
  });

  test("CONNECT with no connector channel answers 502", async () => {
    const { proxyPort } = await registerSession(["127.0.0.1"], [targetPort]);
    const result = await rawConnect(proxyPort, "127.0.0.1", targetPort);
    expect(result.status).toBe(502);
  });

  test("the connector re-checks the allowlist independently of the gateway", async () => {
    // Gateway allowlist permits the host, the connector lease does not.
    const { proxyPort, token } = await registerSession(["127.0.0.1"], [targetPort]);
    await connectConnector(token, ["other.example"], [targetPort]);
    const result = await rawConnect(proxyPort, "127.0.0.1", targetPort);
    expect(result.status).toBe(502);
    expect(connector?.dials ?? []).toEqual([]);
  });
});

describe("tunneled data path", () => {
  test("CONNECT + request bytes reach the target through the mux channel", async () => {
    const { proxyPort, token } = await registerSession(["127.0.0.1"], [targetPort]);
    const c = await connectConnector(token, ["127.0.0.1"], [targetPort]);
    const { status, socket } = await rawConnect(proxyPort, "127.0.0.1", targetPort);
    expect(status).toBe(200);
    if (!socket) throw new Error("CONNECT did not establish a tunnel");
    const response = await tunnelHttp(
      socket,
      "GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    expect(response.status).toBe(200);
    expect(response.body).toContain("target-ok:/hello");
    expect(c.dials).toEqual([`127.0.0.1:${targetPort}`]);
    socket.destroy();
  });

  test("revoke tears down the proxy, the channel and live streams", async () => {
    const { proxyPort, token } = await registerSession(["127.0.0.1"], [targetPort]);
    await connectConnector(token, ["127.0.0.1"], [targetPort]);
    const { status, socket } = await rawConnect(proxyPort, "127.0.0.1", targetPort);
    expect(status).toBe(200);
    if (!socket) throw new Error("CONNECT did not establish a tunnel");
    expect(gateway.revokeSession(SESSION_ID, "test revoke")).toBe(true);
    // The tunneled socket is destroyed and the proxy port refuses new connects.
    await new Promise((r) => setTimeout(r, 100));
    expect(socket.destroyed).toBe(true);
    await expect(rawConnect(proxyPort, "127.0.0.1", targetPort)).rejects.toThrow();
    expect(gateway.getSession(SESSION_ID)).toBeUndefined();
  });
});
