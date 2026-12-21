/**
 * Exclave-host egress connector — PER-SESSION CHANNEL model, multi-exclave
 * lease-directory variant (browser-worker POC, ticket
 * bafyreidgqeofsc7w2jhe5ttbykb4xfzcrhpkdqfbcyy6mikb6hm5usqbpm).
 *
 * One lightweight unprivileged process serves ONE exclave host (possibly with
 * several exclave identities). For every browser session lease it opens a
 * SEPARATE outbound mTLS/TCP channel to the Hub gateway: channel lifecycle is
 * tied 1:1 to (exclaveId, sessionId). There is NO cross-session multiplexing —
 * a congested or revoked session channel cannot affect any other session.
 *
 * Within one session channel, parallel CONNECT streams still share that
 * session's TCP connection (residual within-session HOL — documented in
 * docs/design/browser-worker.md; per-CONNECT channels or stream credits are a
 * later option).
 *
 * Session leases arrive as a DIRECTORY of JSON files (polled every POLL_MS):
 * the Hub control plane drops one file per exclave into LEASE_DIR, shaped
 *   { "exclaveId": "...", "sessions": [ { "sessionId", "token", "allowlist",
 *     "allowedPorts" } ] }
 * The connector syncs the union of all valid files: it dials new
 * (exclaveId, sessionId) pairs and tears down removed ones. Malformed files
 * are skipped with a logged warning — the poller never crashes.
 *
 * Connector identity per exclave is the mTLS client cert
 * CERTS_DIR/connector-<exclaveId>.key / .crt (cert CN must equal exclaveId —
 * the gateway checks peer CN === hello.exclaveId). If the cert for an exclave
 * is missing, that exclave's leases are skipped with a logged warning.
 *
 * Backpressure: when a target socket's write buffer is full, the connector
 * pauses reading that session's channel (real TCP backpressure), which is what
 * makes within-session HOL observable and cross-session isolation meaningful.
 * PAUSE_MAX_MS is the MVP escape hatch so a wedged stream cannot deadlock the
 * session channel forever.
 *
 * The mux wire (frames, MuxChannel, hostAllowed) is shared with the Hub
 * gateway through @muzzle/egress.
 */
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import tls from "node:tls";
import { type Frame, FT, hostAllowed, MuxChannel, parseJson } from "@muzzle/egress";
import { IsArrayOf, IsString, Validator } from "@muzzle/validator";

// ---------------------------------------------------------------------------
// Lease file DTOs (structured input validation per AGENTS.md)
// ---------------------------------------------------------------------------

export class SessionSpecDto extends Validator {
  @IsString()
  sessionId!: string;

  @IsString()
  token!: string;

  @IsArrayOf("string")
  allowlist!: string[];

  @IsArrayOf("number")
  allowedPorts!: number[];
}

export class LeaseFileDto extends Validator {
  @IsString()
  exclaveId!: string;

  @IsArrayOf(() => SessionSpecDto)
  sessions!: SessionSpecDto[];
}

export interface LeaseSession {
  exclaveId: string;
  sessionId: string;
  token: string;
  allowlist: string[];
  allowedPorts: number[];
}

export interface ConnectorOptions {
  gwHost: string;
  gwPort: number;
  certsDir: string;
  debugHex?: boolean;
  /** MVP escape hatch: max time a channel stays paused on target backpressure
   *  before resuming anyway (userspace buffering). Production should replace
   *  this with per-stream flow-control credits. Default 15000ms. */
  pauseMaxMs?: number;
  log: (m: string) => void;
}

interface StreamMeta {
  host: string;
  port: number;
  up: number;
  down: number;
  hexLogged: boolean;
}

class SessionChannel {
  ch: MuxChannel | null = null;
  private targets = new Map<number, net.Socket>();
  private meta = new Map<number, StreamMeta>();
  private heartbeatTimer: NodeJS.Timeout | null = null;
  private reconnectDelay = 1000;
  private dialStart = 0;
  private pausedBy = new Set<number>();
  private pauseTimer: NodeJS.Timeout | null = null;
  private pauseStart = 0;
  revoked = false;

  constructor(
    public exclaveId: string,
    public spec: LeaseSession,
    private opts: ConnectorOptions,
  ) {}

  private log(m: string): void {
    this.opts.log(`[connector ${this.exclaveId} session=${this.spec.sessionId}] ${m}`);
  }

  connect(): void {
    if (this.revoked) return;
    this.dialStart = performance.now();
    this.log(`dialing gateway ${this.opts.gwHost}:${this.opts.gwPort} (mTLS, dedicated channel)`);
    // Cert files are checked by the lease poller before a channel is opened;
    // read them defensively here as well so a mid-run removal cannot crash us.
    let key: Buffer;
    let cert: Buffer;
    let ca: Buffer;
    try {
      key = fs.readFileSync(path.join(this.opts.certsDir, `connector-${this.exclaveId}.key`));
      cert = fs.readFileSync(path.join(this.opts.certsDir, `connector-${this.exclaveId}.crt`));
      ca = fs.readFileSync(path.join(this.opts.certsDir, "ca.crt"));
    } catch (e) {
      this.log(`cert read failed for exclave ${this.exclaveId}: ${(e as Error).message}`);
      this.revoked = true;
      return;
    }
    let secured = false;
    const sock = tls.connect(
      {
        host: this.opts.gwHost,
        port: this.opts.gwPort,
        key,
        cert,
        ca,
        servername: "localhost",
        minVersion: "TLSv1.3",
      },
      () => {
        secured = true;
        this.onSecure(sock);
      },
    );
    sock.on("error", (e) => this.log(`channel error: ${e.message}`));
    sock.on("close", () => {
      if (secured || this.revoked) return; // established channels handled by MuxChannel close
      this.log(`dial failed — retrying in ${this.reconnectDelay}ms`);
      setTimeout(() => {
        this.reconnectDelay = Math.min(this.reconnectDelay * 2, 10000);
        this.connect();
      }, this.reconnectDelay);
    });
  }

  private onSecure(sock: tls.TLSSocket): void {
    const ch = new MuxChannel(sock);
    this.ch = ch;
    ch.sendJson(FT.HELLO, 0, {
      exclaveId: this.exclaveId,
      sessionId: this.spec.sessionId,
      token: this.spec.token,
      version: 2,
    });

    ch.on("frame", (f: Frame) => this.onFrame(ch, f));

    ch.on("close", () => {
      if (this.ch === ch) this.ch = null;
      this.stopHeartbeat();
      if (this.revoked) return;
      this.log(
        `channel lost — tearing down ${this.targets.size} target streams, reconnecting in ${this.reconnectDelay}ms`,
      );
      this.teardownTargets("channel lost");
      setTimeout(() => {
        this.reconnectDelay = Math.min(this.reconnectDelay * 2, 10000);
        this.connect();
      }, this.reconnectDelay);
    });
    ch.on("error", (e: Error) => this.log(`channel error: ${e.message}`));
  }

  private onFrame(ch: MuxChannel, f: Frame): void {
    switch (f.type) {
      case FT.HELLO_OK: {
        const ok = parseJson(f.payload) as { proxyPort?: number };
        const setupMs = performance.now() - this.dialStart;
        this.reconnectDelay = 1000;
        this.log(
          `channel UP proxyPort=${ok.proxyPort} setupMs=${setupMs.toFixed(1)} peer=${ch.remoteInfo()}`,
        );
        this.stopHeartbeat();
        this.heartbeatTimer = setInterval(() => ch.send(FT.PING, 0), 5000);
        return;
      }
      case FT.HELLO_ERR: {
        let reason = "unknown";
        try {
          reason = (parseJson(f.payload) as { reason?: string }).reason ?? "unknown";
        } catch {}
        this.log(`HELLO rejected: ${reason} — session channel closed`);
        this.revoked = true;
        ch.destroy();
        return;
      }
      case FT.OPEN: {
        // biome-ignore lint/suspicious/noExplicitAny: wire JSON payload — shape is fixed by the protocol contract
        let open: any;
        try {
          open = parseJson(f.payload);
        } catch {
          ch.sendJson(FT.OPEN_ERR, f.streamId, { reason: "bad OPEN frame" });
          return;
        }
        this.handleOpen(ch, f.streamId, open.host, Number(open.port));
        return;
      }
      case FT.DATA: {
        const t = this.targets.get(f.streamId);
        const m = this.meta.get(f.streamId);
        if (!t || !m) return;
        m.down += f.payload.length;
        if (this.opts.debugHex && !m.hexLogged) {
          m.hexLogged = true;
          const hex = Buffer.from(f.payload.subarray(0, 32)).toString("hex");
          this.log(`stream id=${f.streamId} first-bytes-hex=${hex}`);
        }
        // Real backpressure: if the target socket is full, stop reading THIS
        // session's channel until it drains (within-session HOL by design).
        const ok = t.write(f.payload);
        if (!ok) {
          const wasEmpty = this.pausedBy.size === 0;
          this.pausedBy.add(f.streamId);
          if (wasEmpty) {
            this.pauseStart = performance.now();
            this.log(`channel PAUSED (target backpressure, stream id=${f.streamId})`);
            // MVP escape hatch so a wedged stream cannot deadlock the session
            // channel forever (a queued CLOSE cannot be read while paused):
            // kill the wedged stream(s) — notify the gateway and destroy their
            // target sockets — then resume the channel. Production should
            // replace this with per-stream flow-control credits.
            this.pauseTimer = setTimeout(() => {
              if (this.pausedBy.size > 0) {
                const ids = [...this.pausedBy];
                this.log(
                  `pause timeout after ${(performance.now() - this.pauseStart).toFixed(0)}ms — killing wedged stream(s) [${ids.join(",")}] (MVP escape hatch; production needs per-stream credits)`,
                );
                for (const id of ids) {
                  const t = this.targets.get(id);
                  const m = this.meta.get(id);
                  if (m) {
                    this.log(
                      `stream CLOSE id=${id} CONNECT ${m.host}:${m.port} up=${m.up}B down=${m.down}B reason="backpressure timeout"`,
                    );
                  }
                  t?.destroy();
                  this.targets.delete(id);
                  this.meta.delete(id);
                  ch.sendJson(FT.CLOSE, id, { reason: "backpressure timeout" });
                }
                this.pausedBy.clear();
                if (this.pauseTimer) clearTimeout(this.pauseTimer);
                this.pauseTimer = null;
                ch.resume();
              }
            }, this.opts.pauseMaxMs ?? 15000);
          }
          ch.pause();
          t.once("drain", () => {
            this.pausedBy.delete(f.streamId);
            if (this.pausedBy.size === 0) this.resumeChannel(ch);
          });
        }
        return;
      }
      case FT.CLOSE: {
        const t = this.targets.get(f.streamId);
        const m = this.meta.get(f.streamId);
        if (m) {
          this.log(
            `stream CLOSE id=${f.streamId} CONNECT ${m.host}:${m.port} up=${m.up}B down=${m.down}B reason="gateway closed"`,
          );
        }
        t?.destroy();
        this.targets.delete(f.streamId);
        this.meta.delete(f.streamId);
        this.pausedBy.delete(f.streamId);
        return;
      }
      case FT.PING:
        ch.send(FT.PONG, 0);
        return;
      case FT.PONG:
        return;
      case FT.REVOKE: {
        let reason = "revoked";
        try {
          reason = (parseJson(f.payload) as { reason?: string }).reason ?? "revoked";
        } catch {}
        this.log(`REVOKE received: ${reason} — tearing down this session channel only`);
        this.revoked = true;
        this.stopHeartbeat();
        this.teardownTargets("session revoked");
        ch.destroy();
        return;
      }
      default:
        this.log(`unexpected frame type=${f.type}`);
    }
  }

  private handleOpen(ch: MuxChannel, streamId: number, host: string, port: number): void {
    // Defense in depth: the connector re-checks the allowlist independently of the gateway.
    if (!hostAllowed(this.spec.allowlist, host)) {
      this.log(
        `DENY OPEN id=${streamId} CONNECT ${host}:${port} — host not in connector allowlist`,
      );
      ch.sendJson(FT.OPEN_ERR, streamId, { reason: "host not in connector allowlist" });
      return;
    }
    if (!this.spec.allowedPorts.includes(port)) {
      this.log(`DENY OPEN id=${streamId} CONNECT ${host}:${port} — port not allowed`);
      ch.sendJson(FT.OPEN_ERR, streamId, { reason: "port not allowed" });
      return;
    }
    this.log(`OPEN id=${streamId} CONNECT ${host}:${port} — dialing from exclave host`);
    const sock = net.connect({ host, port });
    const m: StreamMeta = { host, port, up: 0, down: 0, hexLogged: false };
    this.meta.set(streamId, m);
    sock.once("connect", () => {
      this.targets.set(streamId, sock);
      ch.send(FT.OPEN_OK, streamId);
      this.log(
        `stream OPEN_OK id=${streamId} CONNECT ${host}:${port} local=${sock.localAddress}:${sock.localPort}`,
      );
    });
    sock.on("data", (chunk: Uint8Array) => {
      m.up += chunk.length;
      ch.send(FT.DATA, streamId, chunk);
    });
    sock.on("close", () => {
      if (this.targets.has(streamId)) {
        this.log(
          `stream CLOSE id=${streamId} CONNECT ${host}:${port} up=${m.up}B down=${m.down}B reason="target closed"`,
        );
        ch.sendJson(FT.CLOSE, streamId, { reason: "target closed" });
        this.targets.delete(streamId);
        this.meta.delete(streamId);
        this.pausedBy.delete(streamId);
        if (this.pausedBy.size === 0 && this.ch) this.resumeChannel(this.ch);
      }
    });
    sock.on("error", (e) => {
      this.log(`stream OPEN_ERR id=${streamId} CONNECT ${host}:${port} — ${e.message}`);
      ch.sendJson(FT.OPEN_ERR, streamId, { reason: e.message });
      this.targets.delete(streamId);
      this.meta.delete(streamId);
    });
  }

  private resumeChannel(ch: MuxChannel): void {
    if (this.pauseTimer) clearTimeout(this.pauseTimer);
    this.pauseTimer = null;
    if (this.pausedBy.size === 0) {
      this.log(
        `channel RESUMED (after ${(performance.now() - this.pauseStart).toFixed(0)}ms paused)`,
      );
      ch.resume();
    }
  }

  private teardownTargets(why: string): void {
    if (this.pauseTimer) clearTimeout(this.pauseTimer);
    this.pauseTimer = null;
    for (const [id, sock] of this.targets) {
      const m = this.meta.get(id);
      if (m) {
        this.log(
          `stream CLOSE id=${id} CONNECT ${m.host}:${m.port} up=${m.up}B down=${m.down}B reason="${why}"`,
        );
      }
      sock.destroy();
      this.targets.delete(id);
      this.meta.delete(id);
    }
    this.pausedBy.clear();
    this.ch?.resume();
  }

  private stopHeartbeat(): void {
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    this.heartbeatTimer = null;
  }

  /** Lease removed or revoked: tear down this session's channel and streams. */
  destroy(why: string): void {
    this.revoked = true;
    this.stopHeartbeat();
    if (this.pauseTimer) clearTimeout(this.pauseTimer);
    this.pauseTimer = null;
    this.log(`session channel torn down: ${why}`);
    this.teardownTargets(why);
    this.ch?.destroy();
    this.ch = null;
  }
}

/** Channel map key for one (exclaveId, sessionId) lease pair. */
function leaseKey(exclaveId: string, sessionId: string): string {
  return `${exclaveId}/${sessionId}`;
}

export class Connector {
  private channels = new Map<string, SessionChannel>();
  private revokedKeys = new Set<string>();

  constructor(private opts: ConnectorOptions) {}

  private log(m: string): void {
    this.opts.log(m);
  }

  addLease(lease: LeaseSession): void {
    const key = leaseKey(lease.exclaveId, lease.sessionId);
    if (this.channels.has(key) || this.revokedKeys.has(key)) return;
    this.log(
      `[connector ${lease.exclaveId}] lease acquired session=${lease.sessionId} — opening dedicated channel`,
    );
    const sc = new SessionChannel(lease.exclaveId, lease, this.opts);
    this.channels.set(key, sc);
    sc.connect();
  }

  removeLease(key: string, why: string): void {
    const sc = this.channels.get(key);
    if (!sc) return;
    sc.destroy(why);
    this.channels.delete(key);
    this.revokedKeys.add(key);
  }

  /** Reconcile active channels with the union of all lease files. */
  sync(leases: LeaseSession[]): void {
    const wanted = new Set(leases.map((l) => leaseKey(l.exclaveId, l.sessionId)));
    for (const lease of leases) this.addLease(lease);
    for (const key of [...this.channels.keys()]) {
      if (!wanted.has(key)) this.removeLease(key, "lease removed by hub");
    }
    // Leases that disappeared from the directory may be re-issued later.
    for (const key of [...this.revokedKeys]) {
      if (!wanted.has(key)) this.revokedKeys.delete(key);
    }
  }

  get activeSessions(): string[] {
    return [...this.channels.keys()];
  }

  stop(): void {
    for (const key of [...this.channels.keys()]) this.removeLease(key, "connector shutdown");
  }
}

// ---------------------------------------------------------------------------
// Lease-directory poller
// ---------------------------------------------------------------------------

export interface LeasePollerOptions extends ConnectorOptions {
  leaseDir: string;
  pollMs: number;
}

/**
 * Read and validate every *.json lease file in the directory and return the
 * union of all sessions. Returns null when the directory itself cannot be
 * read — the caller must then KEEP the current leases (a transient read
 * failure must never tear down healthy channels). Malformed files are skipped
 * with a logged warning. Leases whose exclave cert is missing from certsDir
 * are skipped with a (throttled) logged warning.
 */
export function readLeaseDirectory(
  leaseDir: string,
  certsDir: string,
  log: (m: string) => void,
  warnedMissingCert: Set<string>,
): LeaseSession[] | null {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(leaseDir, { withFileTypes: true });
  } catch (e) {
    log(
      `[connector] cannot read lease dir ${leaseDir}: ${(e as Error).message} — keeping current leases`,
    );
    return null;
  }
  const leases: LeaseSession[] = [];
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
    const file = path.join(leaseDir, entry.name);
    let raw: unknown;
    try {
      raw = JSON.parse(fs.readFileSync(file, "utf8"));
    } catch (e) {
      log(`[connector] skipping malformed lease file ${file}: ${(e as Error).message}`);
      continue;
    }
    const parsed = LeaseFileDto.validate(raw);
    if (!parsed.ok) {
      log(
        `[connector] skipping invalid lease file ${file}: ${parsed.issues[0]?.message ?? "validation failed"}`,
      );
      continue;
    }
    const { exclaveId, sessions } = parsed.value;
    const certBase = path.join(certsDir, `connector-${exclaveId}`);
    if (!fs.existsSync(`${certBase}.key`) || !fs.existsSync(`${certBase}.crt`)) {
      if (!warnedMissingCert.has(exclaveId)) {
        warnedMissingCert.add(exclaveId);
        log(
          `[connector] no cert connector-${exclaveId}.key/.crt in ${certsDir} — skipping leases of exclave ${exclaveId}`,
        );
      }
      continue;
    }
    warnedMissingCert.delete(exclaveId);
    for (const s of sessions) {
      leases.push({
        exclaveId,
        sessionId: s.sessionId,
        token: s.token,
        allowlist: s.allowlist,
        allowedPorts: s.allowedPorts,
      });
    }
  }
  return leases;
}

/**
 * Start the connector + lease-directory poller. Returns a handle with stop().
 * The poller never throws: unreadable directories keep current leases,
 * malformed files are skipped with a warning.
 */
export function startLeasePoller(opts: LeasePollerOptions): {
  connector: Connector;
  stop: () => void;
} {
  const log = opts.log;
  const connector = new Connector(opts);
  const warnedMissingCert = new Set<string>();

  const poll = () => {
    const leases = readLeaseDirectory(opts.leaseDir, opts.certsDir, log, warnedMissingCert);
    if (leases === null) return; // transient read failure — keep current leases
    connector.sync(leases);
  };

  poll();
  const timer = setInterval(poll, opts.pollMs);

  log(
    `[connector] started gw=${opts.gwHost}:${opts.gwPort} leases=${opts.leaseDir} pollMs=${opts.pollMs}` +
      `${opts.debugHex ? " debugHex=1" : ""}`,
  );

  return {
    connector,
    stop: () => {
      clearInterval(timer);
      connector.stop();
    },
  };
}
