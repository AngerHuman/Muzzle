/**
 * Test helpers for the POC browser feature: cert generation (openssl),
 * a minimal in-process test connector speaking the gateway mux protocol, and
 * a fake navigator control API server.
 *
 * The test connector is deliberately small (no backpressure escape hatch, no
 * reconnect): it proves the wire protocol and the allowlist re-check, which
 * is what the Hub-side tests need. The full connector lives in
 * clients/egress-connector and is exercised by the compose e2e suite
 * (e2e/browser.e2e.ts).
 */
import { execSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import tls from "node:tls";
import { type Frame, FT, hostAllowed, MuxChannel, parseJson } from "@muzzle/egress";

/** Generates CA + gateway + per-exclave connector certs into `dir` (openssl). */
export function genBrowserCerts(dir: string, exclaveIds: string[]): void {
  fs.mkdirSync(dir, { recursive: true });
  const run = (cmd: string) => execSync(cmd, { cwd: dir, stdio: "pipe" });
  run(
    "openssl req -x509 -newkey rsa:2048 -keyout ca.key -out ca.crt -days 2 -nodes " +
      '-subj "/CN=poc-browser-test-ca" 2>/dev/null',
  );
  run(
    "openssl req -newkey rsa:2048 -keyout gateway.key -out gateway.csr -nodes " +
      '-subj "/CN=gateway" 2>/dev/null',
  );
  // Process substitution is not available under execSync's /bin/sh: a real file.
  fs.writeFileSync(
    path.join(dir, "gateway-ext.cnf"),
    "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
  );
  run(
    "openssl x509 -req -in gateway.csr -CA ca.crt -CAkey ca.key -CAcreateserial " +
      "-out gateway.crt -days 2 -extfile gateway-ext.cnf 2>/dev/null",
  );
  for (const id of exclaveIds) {
    genConnectorCert(dir, id);
  }
}

/** Adds one connector client cert (CN = exclave id) to an existing certs dir. */
export function genConnectorCert(dir: string, exclaveId: string): void {
  const run = (cmd: string) => execSync(cmd, { cwd: dir, stdio: "pipe" });
  run(
    `openssl req -newkey rsa:2048 -keyout connector-${exclaveId}.key -out connector-${exclaveId}.csr -nodes ` +
      `-subj "/CN=${exclaveId}" 2>/dev/null`,
  );
  run(
    `openssl x509 -req -in connector-${exclaveId}.csr -CA ca.crt -CAkey ca.key -CAcreateserial ` +
      `-out connector-${exclaveId}.crt -days 2 2>/dev/null`,
  );
}

export interface TestConnectorOptions {
  exclaveId: string;
  sessionId: string;
  token: string;
  allowlist: string[];
  allowedPorts: number[];
  certsDir: string;
  gwHost: string;
  gwPort: number;
  log?: (m: string) => void;
}

/**
 * Minimal test connector: one mTLS channel to the gateway for one session,
 * HELLO auth, OPEN -> TCP dial with allowlist re-check, DATA/CLOSE forwarding.
 */
export class TestConnector {
  private channel: MuxChannel | null = null;
  private targets = new Map<number, net.Socket>();
  private closed = false;
  readonly log: (m: string) => void;
  /** Dialed host:port list, for assertions. */
  readonly dials: string[] = [];

  constructor(private readonly opts: TestConnectorOptions) {
    this.log = opts.log ?? (() => {});
  }

  connect(): Promise<void> {
    return new Promise((resolve, reject) => {
      const sock = tls.connect(
        {
          host: this.opts.gwHost,
          port: this.opts.gwPort,
          key: fs.readFileSync(
            path.join(this.opts.certsDir, `connector-${this.opts.exclaveId}.key`),
          ),
          cert: fs.readFileSync(
            path.join(this.opts.certsDir, `connector-${this.opts.exclaveId}.crt`),
          ),
          ca: fs.readFileSync(path.join(this.opts.certsDir, "ca.crt")),
          servername: "localhost",
          minVersion: "TLSv1.3",
        },
        () => {
          const ch = new MuxChannel(sock);
          this.channel = ch;
          ch.sendJson(FT.HELLO, 0, {
            exclaveId: this.opts.exclaveId,
            sessionId: this.opts.sessionId,
            token: this.opts.token,
            version: 2,
          });
          ch.on("frame", (f: Frame) => this.onFrame(ch, f));
          ch.on("close", () => {
            this.channel = null;
          });
          ch.on("error", () => {});
          // Resolved on HELLO_OK (or rejected on HELLO_ERR) in onFrame.
          this.resolveConnect = resolve;
          this.rejectConnect = reject;
        },
      );
      sock.on("error", reject);
    });
  }

  private resolveConnect: (() => void) | null = null;
  private rejectConnect: ((e: Error) => void) | null = null;

  private onFrame(ch: MuxChannel, f: Frame): void {
    switch (f.type) {
      case FT.HELLO_OK:
        this.resolveConnect?.();
        return;
      case FT.HELLO_ERR: {
        const raw: unknown = parseJson(f.payload);
        const reason =
          typeof raw === "object" && raw !== null && "reason" in raw
            ? String((raw as { reason: unknown }).reason)
            : "unknown";
        this.rejectConnect?.(new Error(`HELLO rejected: ${reason}`));
        ch.destroy();
        return;
      }
      case FT.OPEN: {
        const raw: unknown = parseJson(f.payload);
        const host =
          typeof raw === "object" && raw !== null && "host" in raw
            ? String((raw as { host: unknown }).host)
            : "";
        const port =
          typeof raw === "object" && raw !== null && "port" in raw
            ? Number((raw as { port: unknown }).port)
            : 0;
        this.handleOpen(ch, f.streamId, host, port);
        return;
      }
      case FT.DATA: {
        this.targets.get(f.streamId)?.write(f.payload);
        return;
      }
      case FT.CLOSE: {
        this.targets.get(f.streamId)?.destroy();
        this.targets.delete(f.streamId);
        return;
      }
      case FT.PING:
        ch.send(FT.PONG, 0);
        return;
      case FT.REVOKE:
        this.destroy();
        return;
      default:
        return;
    }
  }

  private handleOpen(ch: MuxChannel, streamId: number, host: string, port: number): void {
    // Defense in depth, same as the production connector: re-check here too.
    if (!hostAllowed(this.opts.allowlist, host) || !this.opts.allowedPorts.includes(port)) {
      this.log(`DENY OPEN ${host}:${port}`);
      ch.sendJson(FT.OPEN_ERR, streamId, { reason: "not allowed by connector" });
      return;
    }
    this.dials.push(`${host}:${port}`);
    const sock = net.connect({ host, port });
    sock.once("connect", () => {
      this.targets.set(streamId, sock);
      ch.send(FT.OPEN_OK, streamId);
    });
    sock.on("data", (chunk: Uint8Array) => ch.send(FT.DATA, streamId, chunk));
    sock.on("close", () => {
      if (this.targets.has(streamId)) {
        ch.sendJson(FT.CLOSE, streamId, { reason: "target closed" });
        this.targets.delete(streamId);
      }
    });
    sock.on("error", (e) => {
      ch.sendJson(FT.OPEN_ERR, streamId, { reason: e.message });
      this.targets.delete(streamId);
    });
  }

  destroy(): void {
    if (this.closed) return;
    this.closed = true;
    for (const sock of this.targets.values()) sock.destroy();
    this.targets.clear();
    this.channel?.destroy();
    this.channel = null;
  }
}

/** Raw CONNECT through a proxy; resolves the status line code.
 *  P1-20: accepts optional per-session proxy credentials (Basic auth). */
export function rawConnect(
  proxyPort: number,
  host: string,
  port: number,
  proxyAuth?: { username: string; password: string },
): Promise<{ status: number; socket: net.Socket | null }> {
  return new Promise((resolve, reject) => {
    const sock = net.connect(proxyPort, "127.0.0.1");
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error("CONNECT timed out"));
    }, 5000);
    sock.on("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
    sock.on("connect", () => {
      const authHeader =
        proxyAuth !== undefined
          ? `Proxy-Authorization: Basic ${Buffer.from(
              `${proxyAuth.username}:${proxyAuth.password}`,
              "utf8",
            ).toString("base64")}\r\n`
          : "";
      sock.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n${authHeader}\r\n`);
    });
    sock.on("data", function onData(chunk: Buffer) {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf("\r\n\r\n");
      if (idx === -1) return;
      clearTimeout(timer);
      sock.off("data", onData);
      const status = Number(/^HTTP\/1\.1 (\d+)/.exec(buf.subarray(0, idx).toString())?.[1] ?? 0);
      if (status === 200) {
        resolve({ status, socket: sock });
      } else {
        sock.destroy();
        resolve({ status, socket: null });
      }
    });
  });
}

/** One HTTP request through an established CONNECT tunnel socket. */
export function tunnelHttp(
  socket: net.Socket,
  request: string,
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => reject(new Error("tunnel HTTP timed out")), 5000);
    socket.on("data", function onData(chunk: Buffer) {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf("\r\n\r\n");
      if (idx === -1) return;
      clearTimeout(timer);
      socket.off("data", onData);
      const head = buf.subarray(0, idx).toString();
      const status = Number(/^HTTP\/1\.1 (\d+)/.exec(head)?.[1] ?? 0);
      resolve({ status, body: buf.subarray(idx + 4).toString() });
    });
    socket.on("error", reject);
    socket.write(request);
  });
}

/**
 * Fake navigator control API: same routes and auth as the real navigator
 * (navigator/src/control-api.ts), but scriptable and recording every
 * request body for assertions. `failHealth` flips /health to 500.
 */
export interface FakeNavigator {
  url: string;
  port: number;
  requests: Array<{ method: string; path: string; body: unknown }>;
  fillBodies: Array<Record<string, unknown>>;
  openBodies: Array<Record<string, unknown>>;
  closeCalls: string[];
  failHealth: boolean;
  /** Per-session live URL, set by navigate and returned by the url route. */
  sessionUrls: Map<string, string>;
  stop: () => Promise<void>;
}

export async function startFakeNavigator(token: string): Promise<FakeNavigator> {
  const requests: FakeNavigator["requests"] = [];
  const fillBodies: Array<Record<string, unknown>> = [];
  const openBodies: Array<Record<string, unknown>> = [];
  const closeCalls: string[] = [];
  const state = { failHealth: false };
  const sessions = new Set<string>();
  const sessionUrls = new Map<string, string>();

  const server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    async fetch(req) {
      const url = new URL(req.url);
      const auth = req.headers.get("authorization");
      if (auth !== `Bearer ${token}`) {
        return Response.json({ error: "unauthorized" }, { status: 401 });
      }
      let body: unknown;
      if (req.method === "POST") {
        try {
          body = await req.json();
        } catch {
          body = undefined;
        }
      }
      requests.push({ method: req.method, path: url.pathname, body });
      if (url.pathname === "/health") {
        if (state.failHealth) return Response.json({ error: "down" }, { status: 500 });
        return Response.json({ ok: true, sessions: sessions.size, version: "fake-0.1" });
      }
      if (url.pathname === "/sessions" && req.method === "POST") {
        const b = body as Record<string, unknown>;
        openBodies.push(b);
        const sid = String(b.sessionId);
        sessions.add(sid);
        sessionUrls.set(sid, "about:blank");
        return Response.json({ ok: true, sessionId: b.sessionId }, { status: 201 });
      }
      const m =
        /^\/sessions\/([^/]+)\/(navigate|snapshot|act|fill-secret|screenshot|close|url)$/.exec(
          url.pathname,
        );
      if (m) {
        const [, sessionId, action] = m;
        if (sessionId === undefined || action === undefined || !sessions.has(sessionId)) {
          return Response.json({ error: "unknown_session" }, { status: 404 });
        }
        switch (action) {
          case "navigate": {
            const targetUrl = (body as { url?: string })?.url ?? "";
            sessionUrls.set(sessionId, targetUrl);
            return Response.json({
              ok: true,
              url: targetUrl,
              title: "Fake Title",
            });
          }
          case "url":
            return Response.json({
              ok: true,
              url: sessionUrls.get(sessionId) ?? "about:blank",
            });
          case "snapshot":
            return Response.json({
              ok: true,
              snapshot: '- heading "Fake"\n- textbox "user" [ref=e1]',
            });
          case "act":
            return Response.json({ ok: true });
          case "fill-secret": {
            fillBodies.push(body as Record<string, unknown>);
            const b = body as Record<string, unknown>;
            const filled: string[] = [];
            if (typeof b.username === "string") filled.push("username");
            if (typeof b.password === "string") filled.push("password");
            return Response.json({ ok: true, filled });
          }
          case "screenshot":
            return Response.json({
              ok: true,
              imageBase64: Buffer.from("fake-png").toString("base64"),
              mimeType: "image/jpeg",
            });
          case "close":
            closeCalls.push(sessionId);
            sessions.delete(sessionId);
            sessionUrls.delete(sessionId);
            return Response.json({ ok: true });
        }
      }
      return Response.json({ error: "not_found" }, { status: 404 });
    },
  });

  return {
    url: `http://127.0.0.1:${server.port}`,
    port: server.port ?? 0,
    requests,
    fillBodies,
    openBodies,
    closeCalls,
    sessionUrls,
    get failHealth() {
      return state.failHealth;
    },
    set failHealth(v: boolean) {
      state.failHealth = v;
    },
    stop: async () => {
      await server.stop(true);
    },
  };
}
