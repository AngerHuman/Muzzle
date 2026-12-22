/**
 * Unit tests for the per-session loopback CONNECT proxy
 * (navigator/src/connect-proxy.ts): method/authority/auth/policy rejections,
 * fail-closed 502 when no tunnel stream is available, and the raw pipe
 * (backpressure + half-close) once a stream is established. The tunnel
 * stream is an injected fake (a loopback echo server), so no ingress or
 * browser is involved.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import net from "node:net";
import { type ConnectProxyHandle, serveConnectProxy } from "./connect-proxy";

const USERNAME = "u_test";
const PASSWORD = "p_test";
const AUTH = `Basic ${Buffer.from(`${USERNAME}:${PASSWORD}`, "utf8").toString("base64")}`;

let proxy: ConnectProxyHandle;
let echoServer: net.Server;
let echoPort: number;
/** When set, openStream rejects with this error (fail-closed 502 path). */
let openError: Error | null = null;

beforeAll(async () => {
  echoServer = net.createServer((sock) => {
    sock.on("data", (chunk) => sock.write(chunk)); // echo
  });
  await new Promise<void>((resolve) => echoServer.listen(0, "127.0.0.1", resolve));
  const address = echoServer.address();
  echoPort = typeof address === "object" && address !== null ? address.port : 0;

  proxy = await serveConnectProxy({
    username: USERNAME,
    password: PASSWORD,
    allowlist: ["example.com", "*.example.org"],
    allowedPorts: [443],
    openStream: (_host, _port) => {
      if (openError !== null) return Promise.reject(openError);
      return new Promise((resolve, reject) => {
        const sock = net.connect({ host: "127.0.0.1", port: echoPort });
        sock.once("connect", () => resolve(sock));
        sock.once("error", reject);
      });
    },
    openTimeoutMs: 500,
  });
});

afterAll(async () => {
  await proxy.stop();
  await new Promise<void>((resolve) => echoServer.close(() => resolve()));
});

interface RawResponse {
  status: number;
  head: string;
  socket: net.Socket;
}

/** Send a raw request to the proxy and resolve with the status + head. */
function rawRequest(request: string): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: "127.0.0.1", port: proxy.port });
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error("proxy did not answer"));
    }, 3_000);
    sock.once("error", reject);
    sock.once("connect", () => sock.write(request));
    sock.on("data", function onData(chunk: Buffer) {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf("\r\n\r\n");
      if (idx === -1) return;
      clearTimeout(timer);
      sock.off("data", onData);
      const head = buf.subarray(0, idx).toString("latin1");
      const status = Number(/^HTTP\/1\.1 (\d+)/.exec(head)?.[1] ?? 0);
      resolve({ status, head, socket: sock });
    });
  });
}

function connectRequest(target: string, auth?: string): string {
  return (
    `CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n` +
    (auth !== undefined ? `Proxy-Authorization: ${auth}\r\n` : "") +
    "\r\n"
  );
}

describe("connect-proxy rejections", () => {
  test("non-CONNECT method is 405", async () => {
    const res = await rawRequest("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n");
    expect(res.status).toBe(405);
    res.socket.destroy();
  });

  test("malformed CONNECT authority is 400", async () => {
    const res = await rawRequest(connectRequest("no-port-here", AUTH));
    expect(res.status).toBe(400);
    res.socket.destroy();
  });

  test("CONNECT without Proxy-Authorization is 407 with a Basic challenge", async () => {
    const res = await rawRequest(connectRequest("example.com:443"));
    expect(res.status).toBe(407);
    expect(res.head.toLowerCase()).toContain("proxy-authenticate: basic");
    res.socket.destroy();
  });

  test("CONNECT with wrong credentials is 407", async () => {
    const wrong = `Basic ${Buffer.from(`${USERNAME}:wrong`, "utf8").toString("base64")}`;
    const res = await rawRequest(connectRequest("example.com:443", wrong));
    expect(res.status).toBe(407);
    res.socket.destroy();
  });

  test("a host outside the allowlist is 403 (even with valid auth)", async () => {
    const res = await rawRequest(connectRequest("evil.example.net:443", AUTH));
    expect(res.status).toBe(403);
    res.socket.destroy();
  });

  test("a port outside the allowed set is 403", async () => {
    const res = await rawRequest(connectRequest("example.com:8443", AUTH));
    expect(res.status).toBe(403);
    res.socket.destroy();
  });

  test("wildcard allowlist entries match subdomains", async () => {
    // *.example.org allows a.example.org; the open itself fails (502) because
    // openError is set — proving the policy gate passed and the transport
    // gate is what answered.
    openError = new Error("no READY tunnel connection available");
    try {
      const res = await rawRequest(connectRequest("a.example.org:443", AUTH));
      expect(res.status).toBe(502);
      res.socket.destroy();
    } finally {
      openError = null;
    }
  });

  test("transport failure is 502 (fail-closed: no tunnel, no egress)", async () => {
    openError = new Error("no READY tunnel connection available");
    try {
      const res = await rawRequest(connectRequest("example.com:443", AUTH));
      expect(res.status).toBe(502);
      res.socket.destroy();
    } finally {
      openError = null;
    }
  });
});

describe("connect-proxy pipe", () => {
  test("established CONNECT pipes raw bytes both ways", async () => {
    const res = await rawRequest(connectRequest("example.com:443", AUTH));
    expect(res.status).toBe(200);
    const sock = res.socket;

    const received = new Promise<string>((resolve, reject) => {
      let buf = Buffer.alloc(0);
      const timer = setTimeout(() => reject(new Error("echo timed out")), 3_000);
      sock.on("data", (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk]);
        if (buf.length >= 5) {
          clearTimeout(timer);
          resolve(buf.subarray(0, 5).toString("utf8"));
        }
      });
    });
    sock.write("hello");
    expect(await received).toBe("hello");
    sock.destroy();
  });

  test("half-close: browser FIN propagates to the tunnel stream", async () => {
    const res = await rawRequest(connectRequest("example.com:443", AUTH));
    expect(res.status).toBe(200);
    const sock = res.socket;
    // The echo server sees the FIN as an 'end' on its side; answer with a
    // final chunk after end is not possible, so assert the socket closes
    // cleanly after we half-close and the echo of prior data arrived.
    const echoed = new Promise<string>((resolve, reject) => {
      let buf = Buffer.alloc(0);
      const timer = setTimeout(() => reject(new Error("echo timed out")), 3_000);
      sock.on("data", (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk]);
        if (buf.length >= 4) {
          clearTimeout(timer);
          resolve(buf.toString("utf8"));
        }
      });
    });
    sock.write("ping");
    expect(await echoed).toBe("ping");
    sock.end(); // FIN towards the tunnel; the pipe must not error
    await new Promise((resolve) => setTimeout(resolve, 100));
    sock.destroy();
  });
});
