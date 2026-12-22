/**
 * Browser egress: Hub-side gateway.
 *
 * Two listeners:
 *  1. mTLS channel listener (TLS 1.3, client cert required) — the separate
 *     outbound authenticated egress channel the exclave-host connector dials,
 *     one channel per (exclaveId, browser session).
 *  2. Per-session HTTP CONNECT proxy listener — the endpoint the browser
 *     navigator points its per-session proxy at. Bound to the address the navigator
 *     can reach (hub network only in the compose topology).
 *
 * Flow: browser --CONNECT--> gateway --OPEN over mux channel--> connector
 * --TCP dial--> target site. TLS to the target is end-to-end between browser
 * and target; gateway/connector only ever see CONNECT host:port + ciphertext
 * (HTTPS/443 only in the current scope).
 *
 * Safety enforced here: only CONNECT method, per-session allowlist + port
 * policy, no open proxy (dedicated bind address + per-session ephemeral port +
 * token-and-cert-bound channel). The connector re-checks the allowlist
 * independently. Ported from the browser-egress spike.
 */
import { randomBytes, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import { type Frame, FT, hostAllowed, MuxChannel, parseJson } from "@muzzle/egress";
import { isRecord } from "../../core/validation";

/** The HELLO wire shape the connector must present on stream 0. */
interface HelloFrame {
  sessionId: string;
  exclaveId: string;
  token: string;
}

/** P1-19: max time a channel has to present a valid HELLO after TLS handshake. */
export const HELLO_TIMEOUT_MS = 10_000;

/**
 * Constant-time string comparison for credential checks (P1-20 proxy auth).
 * Handwritten (AGENTS.md documented exception): byte-level credential
 * comparison is wire logic, not DTO-shaped input.
 */
function timingSafeEqualStr(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/**
 * Handwritten narrowing of the HELLO frame payload: low-level wire framing,
 * not a DTO-shaped input — documented AGENTS.md exception.
 */
function parseHello(payload: Uint8Array): HelloFrame | null {
  let raw: unknown;
  try {
    raw = parseJson(payload);
  } catch {
    return null;
  }
  if (!isRecord(raw)) return null;
  const { sessionId, exclaveId, token } = raw;
  if (typeof sessionId !== "string" || typeof exclaveId !== "string" || typeof token !== "string") {
    return null;
  }
  return { sessionId, exclaveId, token };
}

/** Handwritten narrowing of a {reason} frame payload (same wire exception). */
function parseReason(payload: Uint8Array): string | undefined {
  try {
    const raw: unknown = parseJson(payload);
    if (isRecord(raw) && typeof raw.reason === "string") return raw.reason;
  } catch {}
  return undefined;
}

export interface SessionConfig {
  sessionId: string;
  exclaveId: string;
  allowlist: string[];
  allowedPorts: number[];
  token?: string;
}

interface PendingOpen {
  browserSocket: net.Socket;
  host: string;
  port: number;
  timer: NodeJS.Timeout;
}

interface StreamState {
  browserSocket: net.Socket;
  host: string;
  port: number;
  bytesUp: number; // browser -> target
  bytesDown: number; // target -> browser
}

interface Session {
  cfg: Required<SessionConfig>;
  channel: MuxChannel | null;
  proxyServer: http.Server | null;
  proxyPort: number;
  /** P1-20: per-session CONNECT proxy credentials (Basic auth). */
  proxyUsername: string;
  proxyPassword: string;
  pending: Map<number, PendingOpen>;
  streams: Map<number, StreamState>;
  nextStreamId: number;
  lastSeen: number;
}

export interface GatewayOptions {
  certsDir: string;
  channelHost?: string;
  channelPort?: number;
  /** Bind address for the per-session CONNECT proxy listeners. */
  proxyHost?: string;
  /** P1-19: HELLO handshake timeout (default 10s). Configurable for tests. */
  helloTimeoutMs?: number;
  log?: (msg: string) => void;
}

export class EgressGateway {
  private sessions = new Map<string, Session>();
  private channelServer: tls.Server | null = null;
  private heartbeatTimer: NodeJS.Timeout | null = null;
  private boundChannelPort = 0;
  readonly log: (msg: string) => void;

  constructor(private opts: GatewayOptions) {
    this.log = opts.log ?? ((m) => console.log(`[browser-gateway] ${m}`));
  }

  /** The bound mTLS channel port (0 before start). */
  get channelPort(): number {
    return this.boundChannelPort;
  }

  async start(): Promise<number> {
    const d = this.opts.certsDir;
    const channelServer = tls.createServer(
      {
        key: fs.readFileSync(`${d}/gateway.key`),
        cert: fs.readFileSync(`${d}/gateway.crt`),
        ca: fs.readFileSync(`${d}/ca.crt`),
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: "TLSv1.3",
      },
      (sock) => this.onChannel(sock),
    );
    this.channelServer = channelServer;
    const host = this.opts.channelHost ?? "127.0.0.1";
    const port = this.opts.channelPort ?? 0;
    await new Promise<void>((res) => channelServer.listen(port, host, res));
    const addr = channelServer.address() as net.AddressInfo;
    this.boundChannelPort = addr.port;
    this.log(`channel listener on ${host}:${addr.port} (mTLS, TLS>=1.3, client cert required)`);
    this.heartbeatTimer = setInterval(() => this.heartbeat(), 5000);
    return addr.port;
  }

  /** Hub control plane registers a session; returns the per-session proxy port and credentials. */
  async registerSession(
    cfg: SessionConfig,
  ): Promise<{ proxyPort: number; token: string; proxyUsername: string; proxyPassword: string }> {
    // P1-18: reject duplicate sessionId — overwriting the map entry would
    // leak the old proxy listener and its streams.
    if (this.sessions.has(cfg.sessionId)) {
      throw new Error(`duplicate session id: ${cfg.sessionId}`);
    }
    // CSPRNG token: 32 random bytes as hex. Never Math.random()/Date.now().
    const token = cfg.token ?? randomBytes(32).toString("hex");
    // P1-20: per-session CONNECT proxy credentials (Basic auth). Random per
    // session so a compromised browser in one session cannot use another
    // session's proxy. 16 random bytes hex for each.
    const proxyUsername = `u_${randomBytes(16).toString("hex")}`;
    const proxyPassword = randomBytes(32).toString("hex");
    const session: Session = {
      cfg: { ...cfg, token, allowedPorts: cfg.allowedPorts ?? [443] },
      channel: null,
      proxyServer: null,
      proxyPort: 0,
      proxyUsername,
      proxyPassword,
      pending: new Map(),
      streams: new Map(),
      nextStreamId: 1,
      lastSeen: 0,
    };
    const server = http.createServer((req, res) => {
      // No open proxy: anything that is not CONNECT is refused.
      this.log(`DENY non-CONNECT ${req.method} ${req.url} session=${cfg.sessionId}`);
      res.writeHead(405, { "content-type": "text/plain" });
      res.end("CONNECT only\n");
    });
    server.on("connect", (req, socket, head) =>
      this.onConnect(session, req, socket as net.Socket, head),
    );
    await new Promise<void>((res) => server.listen(0, this.opts.proxyHost ?? "127.0.0.1", res));
    session.proxyServer = server;
    session.proxyPort = (server.address() as net.AddressInfo).port;
    this.sessions.set(cfg.sessionId, session);
    this.log(
      `session registered id=${cfg.sessionId} exclave=${cfg.exclaveId} proxy=${this.opts.proxyHost ?? "127.0.0.1"}:${session.proxyPort} ` +
        `allowlist=[${cfg.allowlist.join(",")}] ports=[${session.cfg.allowedPorts.join(",")}]`,
    );
    return { proxyPort: session.proxyPort, token, proxyUsername, proxyPassword };
  }

  getSession(sessionId: string) {
    return this.sessions.get(sessionId);
  }

  /** Admin/introspection view: one entry per session with its dedicated channel. */
  getSessionInfo(): Array<{
    sessionId: string;
    exclaveId: string;
    proxyPort: number;
    channelPeer: string | null;
    streams: number;
    pending: number;
  }> {
    return [...this.sessions.values()].map((s) => ({
      sessionId: s.cfg.sessionId,
      exclaveId: s.cfg.exclaveId,
      proxyPort: s.proxyPort,
      channelPeer: s.channel ? s.channel.remoteInfo() : null,
      streams: s.streams.size,
      pending: s.pending.size,
    }));
  }

  /** Revoke: tear down proxy listener, channel and all streams of the session. */
  revokeSession(sessionId: string, reason = "revoked by hub"): boolean {
    const s = this.sessions.get(sessionId);
    if (!s) return false;
    this.log(`REVOKE session=${sessionId} reason="${reason}" streams=${s.streams.size}`);
    if (s.channel) {
      s.channel.sendJson(FT.REVOKE, 0, { reason });
      s.channel.destroy();
      s.channel = null;
    }
    for (const [id, p] of s.pending) {
      clearTimeout(p.timer);
      p.browserSocket.destroy();
      s.pending.delete(id);
    }
    for (const [id, st] of s.streams) {
      st.browserSocket.destroy();
      s.streams.delete(id);
    }
    s.proxyServer?.close();
    s.proxyServer = null;
    this.sessions.delete(sessionId);
    return true;
  }

  async stop(): Promise<void> {
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    for (const id of [...this.sessions.keys()]) this.revokeSession(id, "gateway shutdown");
    await new Promise<void>((res) =>
      this.channelServer ? this.channelServer.close(() => res()) : res(),
    );
  }

  // -------------------------------------------------------------------------
  // Connector channel (mTLS)
  // -------------------------------------------------------------------------

  private onChannel(sock: tls.TLSSocket): void {
    const peerCn = (sock.getPeerCertificate()?.subject?.CN as string) ?? "?";
    const ch = new MuxChannel(sock);
    let authed = false;
    let session: Session | null = null;

    // P1-19: bounded HELLO/auth handshake timeout. A client that completes
    // the TLS handshake but never sends a valid HELLO must not hold the
    // connection (and a session slot) open forever.
    const helloTimeoutMs = this.opts.helloTimeoutMs ?? HELLO_TIMEOUT_MS;
    const helloTimer = setTimeout(() => {
      if (!authed) {
        this.log(`channel auth timeout peer-CN=${peerCn} — no HELLO within ${helloTimeoutMs}ms`);
        ch.destroy();
      }
    }, helloTimeoutMs);

    const fail = (reason: string) => {
      clearTimeout(helloTimer);
      this.log(`channel auth failed peer-CN=${peerCn}: ${reason}`);
      ch.sendJson(FT.HELLO_ERR, 0, { reason });
      ch.destroy();
    };

    ch.on("frame", (f: Frame) => {
      if (!authed) {
        if (f.type !== FT.HELLO || f.streamId !== 0)
          return fail("first frame must be HELLO on stream 0");
        const hello = parseHello(f.payload);
        if (!hello) return fail("bad HELLO json");
        const s = this.sessions.get(hello.sessionId);
        if (!s) return fail(`unknown session ${hello.sessionId}`);
        if (hello.exclaveId !== s.cfg.exclaveId) return fail("exclaveId mismatch");
        if (peerCn !== hello.exclaveId)
          return fail(`cert CN ${peerCn} != exclaveId ${hello.exclaveId}`);
        // Constant-time token comparison (same pattern as the navigator
        // control API): a timing side channel on the token must not exist.
        const presentedToken = Buffer.from(hello.token, "utf8");
        const expectedToken = Buffer.from(s.cfg.token, "utf8");
        if (
          presentedToken.length !== expectedToken.length ||
          !timingSafeEqual(presentedToken, expectedToken)
        ) {
          return fail("bad session token");
        }
        clearTimeout(helloTimer);
        authed = true;
        session = s;
        if (s.channel) {
          this.log(`session=${s.cfg.sessionId} existing channel replaced (reconnect)`);
          s.channel.destroy();
        }
        s.channel = ch;
        s.lastSeen = Date.now();
        ch.sendJson(FT.HELLO_OK, 0, { sessionId: s.cfg.sessionId, proxyPort: s.proxyPort });
        this.log(
          `channel UP session=${s.cfg.sessionId} exclave=${hello.exclaveId} peer=${sock.remoteAddress}:${sock.remotePort}`,
        );
        return;
      }
      if (!session) return;
      session.lastSeen = Date.now();
      this.onChannelFrame(session, ch, f);
    });

    ch.on("close", () => {
      clearTimeout(helloTimer);
      if (session && session.channel === ch) {
        this.log(
          `channel DOWN session=${session.cfg.sessionId} — tearing down ${session.streams.size} streams`,
        );
        session.channel = null;
        this.teardownStreams(session, "channel lost");
      }
    });
    ch.on("error", (e: Error) => this.log(`channel error: ${e.message}`));
  }

  private onChannelFrame(session: Session, ch: MuxChannel, f: Frame): void {
    switch (f.type) {
      case FT.OPEN_OK: {
        const p = session.pending.get(f.streamId);
        if (!p) return;
        clearTimeout(p.timer);
        session.pending.delete(f.streamId);
        p.browserSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        const st: StreamState = {
          browserSocket: p.browserSocket,
          host: p.host,
          port: p.port,
          bytesUp: 0,
          bytesDown: 0,
        };
        session.streams.set(f.streamId, st);
        p.browserSocket.on("data", (chunk: Uint8Array) => {
          st.bytesUp += chunk.length;
          // Backpressure: if the session channel is congested, pause this
          // browser stream until the channel drains (within-session HOL).
          const ok = ch.send(FT.DATA, f.streamId, chunk);
          if (!ok) {
            p.browserSocket.pause();
            ch.onDrain(() => p.browserSocket.resume());
          }
        });
        p.browserSocket.on("close", () => {
          if (session.streams.has(f.streamId)) {
            ch.sendJson(FT.CLOSE, f.streamId, { reason: "browser closed" });
            this.logStreamClose(session, f.streamId, st, "browser closed");
            session.streams.delete(f.streamId);
          }
        });
        p.browserSocket.on("error", () => p.browserSocket.destroy());
        this.log(
          `stream OPEN session=${session.cfg.sessionId} id=${f.streamId} CONNECT ${p.host}:${p.port}`,
        );
        return;
      }
      case FT.OPEN_ERR: {
        const p = session.pending.get(f.streamId);
        if (!p) return;
        clearTimeout(p.timer);
        session.pending.delete(f.streamId);
        let reason = "dial failed";
        try {
          reason = parseReason(f.payload) ?? reason;
        } catch {}
        this.log(
          `stream OPEN_ERR session=${session.cfg.sessionId} id=${f.streamId} CONNECT ${p.host}:${p.port} reason="${reason}"`,
        );
        p.browserSocket.end(
          `HTTP/1.1 502 Bad Gateway\r\nContent-Length: ${Buffer.byteLength(reason, "utf8") + 1}\r\n\r\n${reason}\n`,
        );
        return;
      }
      case FT.DATA: {
        const st = session.streams.get(f.streamId);
        if (!st) return;
        st.bytesDown += f.payload.length;
        st.browserSocket.write(f.payload);
        return;
      }
      case FT.CLOSE: {
        const st = session.streams.get(f.streamId);
        if (!st) return;
        this.logStreamClose(session, f.streamId, st, "connector closed");
        session.streams.delete(f.streamId);
        st.browserSocket.destroy();
        return;
      }
      case FT.PING:
        ch.send(FT.PONG, 0);
        return;
      case FT.PONG:
        return;
      default:
        this.log(`unexpected frame type=${f.type} on authed channel`);
    }
  }

  private logStreamClose(session: Session, id: number, st: StreamState, why: string): void {
    this.log(
      `stream CLOSE session=${session.cfg.sessionId} id=${id} CONNECT ${st.host}:${st.port} ` +
        `up=${st.bytesUp}B down=${st.bytesDown}B reason="${why}"`,
    );
  }

  private teardownStreams(session: Session, why: string): void {
    for (const [id, p] of session.pending) {
      clearTimeout(p.timer);
      p.browserSocket.destroy();
      session.pending.delete(id);
    }
    for (const [id, st] of session.streams) {
      this.logStreamClose(session, id, st, why);
      st.browserSocket.destroy();
      session.streams.delete(id);
    }
  }

  private heartbeat(): void {
    const now = Date.now();
    for (const s of this.sessions.values()) {
      if (!s.channel) continue;
      if (now - s.lastSeen > 15000) {
        this.log(`heartbeat timeout session=${s.cfg.sessionId} — dropping channel`);
        s.channel.destroy();
        continue;
      }
      s.channel.send(FT.PING, 0);
    }
  }

  // -------------------------------------------------------------------------
  // Browser-facing CONNECT proxy (per session)
  // -------------------------------------------------------------------------

  private onConnect(
    session: Session,
    req: http.IncomingMessage,
    socket: net.Socket,
    head: Buffer,
  ): void {
    const target = req.url ?? "";
    // Handwritten parse of the CONNECT request-line authority form: low-level
    // HTTP wire framing, not a DTO-shaped input — documented AGENTS.md exception.
    const m = /^([^:]+):(\d+)$/.exec(target);
    const deny = (code: number, text: string, why: string): void => {
      this.log(`DENY CONNECT ${target} session=${session.cfg.sessionId} — ${why}`);
      socket.end(
        `HTTP/1.1 ${code} ${text}\r\nContent-Length: ${Buffer.byteLength(why, "utf8") + 1}\r\n\r\n${why}\n`,
      );
    };

    // P1-20: per-session CONNECT proxy authentication. The browser must
    // present Proxy-Authorization: Basic <base64(user:pass)> with the
    // per-session credentials the Hub generated at registerSession time and
    // passed to the navigator in the proxy URL. Unauthenticated CONNECT is
    // rejected with 407 — the proxy port alone is not a credential.
    const proxyAuth = req.headers["proxy-authorization"];
    const expectedAuth = `Basic ${Buffer.from(
      `${session.proxyUsername}:${session.proxyPassword}`,
      "utf8",
    ).toString("base64")}`;
    if (typeof proxyAuth !== "string" || !timingSafeEqualStr(proxyAuth, expectedAuth)) {
      this.log(`DENY CONNECT ${target} session=${session.cfg.sessionId} — proxy auth required`);
      // P1-20: compute Content-Length from the actual body bytes — a
      // hardcoded value drifts when the body text changes.
      const body = "proxy auth required\n";
      socket.end(
        "HTTP/1.1 407 Proxy Authentication Required\r\n" +
          'Proxy-Authenticate: Basic realm="session-proxy"\r\n' +
          `Content-Length: ${Buffer.byteLength(body, "utf8")}\r\n\r\n${body}`,
      );
      return;
    }

    const host = m?.[1];
    const portRaw = m?.[2];
    if (host === undefined || portRaw === undefined) {
      deny(400, "Bad Request", "CONNECT target must be host:port");
      return;
    }
    const port = Number(portRaw);
    if (!hostAllowed(session.cfg.allowlist, host)) {
      deny(403, "Forbidden", "host not in session allowlist");
      return;
    }
    if (!session.cfg.allowedPorts.includes(port)) {
      deny(403, "Forbidden", "port not allowed for session");
      return;
    }
    if (!session.channel) {
      deny(502, "Bad Gateway", "egress connector not connected");
      return;
    }
    if (head && head.length > 0) socket.unshift(head);

    const id = session.nextStreamId++;
    const timer = setTimeout(() => {
      session.pending.delete(id);
      deny(504, "Gateway Timeout", "connector did not answer OPEN");
    }, 10000);
    session.pending.set(id, { browserSocket: socket, host, port, timer });
    socket.on("error", () => {
      clearTimeout(timer);
      session.pending.delete(id);
    });
    session.channel.sendJson(FT.OPEN, id, { host, port });
  }
}
