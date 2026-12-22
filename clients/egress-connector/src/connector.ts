/**
 * Exclave-host egress connector — PER-SESSION CHANNEL model, multi-exclave
 * lease-directory variant (navigator, ticket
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
 * docs/design/navigator.md; per-CONNECT channels or stream credits are a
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
import dns from "node:dns";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import tls from "node:tls";
import { type Frame, FT, hostAllowed, MAX_FRAME, MuxChannel, parseJson } from "@muzzle/egress";
import { IsArrayOf, IsString, Matches, Validator } from "@muzzle/validator";

// ---------------------------------------------------------------------------
// Lease file DTOs (structured input validation per AGENTS.md)
// ---------------------------------------------------------------------------

/** Exclave id shape: also the cert file name component — no path traversal. */
const EXCLAVE_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;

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
  @Matches(
    EXCLAVE_ID_RE,
    "exclaveId must be 1-64 chars of letters, numbers, dots, dashes or underscores",
  )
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
  /**
   * TLS SNI servername for the gateway channel. Defaults to "localhost" (the
   * e2e/single-host default where the gateway cert is issued for localhost).
   * Production deployments with a real DNS name for the Hub set GW_SERVERNAME.
   */
  gwServername?: string;
  /**
   * Test-only opt-in (ALLOW_PRIVATE_TARGETS=1): allow dialing private,
   * loopback, link-local and other non-public IP ranges. Default false —
   * the connector denies them (DNS rebinding / SSRF protection). The e2e
   * overlay sets this because login.poc.test resolves to a private address.
   */
  allowPrivateTargets?: boolean;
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

// ---------------------------------------------------------------------------
// DNS rebinding / SSRF protection: deny non-public target IPs by default
// ---------------------------------------------------------------------------

/**
 * Parse an IPv6 address string into 16 bytes. Handles "::" compression,
 * embedded IPv4 (both dotted-quad and hex forms), and zone IDs (stripped).
 * Returns null on any parse failure — callers fail closed.
 *
 * P0-5: byte-level parsing instead of string prefix matching, so hex-form
 * IPv4-mapped (::ffff:7f00:1), 0::1, NAT64, Teredo, 6to4 and all other
 * non-global ranges are caught correctly.
 */
function parseIPv6(ip: string): Uint8Array | null {
  // R4: reject zone IDs entirely — they are a link-local concept and have no
  // place in a global-routability check. Any "%" means reject.
  if (ip.includes("%")) return null;

  let addr = ip.toLowerCase();

  // Handle embedded IPv4 (dotted-quad): ::ffff:192.168.1.1
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const parts = tail.split(".");
    if (parts.length !== 4) return null;
    const ipv4Bytes = parts.map(Number);
    if (ipv4Bytes.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return null;
    // Replace the dotted-quad with two hex groups for uniform parsing.
    const hex1 = ((ipv4Bytes[0] ?? 0) << 8) | (ipv4Bytes[1] ?? 0);
    const hex2 = ((ipv4Bytes[2] ?? 0) << 8) | (ipv4Bytes[3] ?? 0);
    addr = `${addr.slice(0, lastColon + 1)}${hex1.toString(16)}:${hex2.toString(16)}`;
  }

  // R4: at most one "::" compression allowed. Multiple "::" is malformed.
  const firstDbl = addr.indexOf("::");
  if (firstDbl !== -1 && addr.indexOf("::", firstDbl + 2) !== -1) return null;

  // R4: strict hex group validation — parseInt accepts "7g" as 7.
  const HEX_GROUP = /^[0-9a-f]{1,4}$/;

  // Split on "::" compression.
  const dblColon = addr.indexOf("::");
  let head: string[];
  let tailParts: string[];
  if (dblColon === -1) {
    head = addr.split(":");
    tailParts = [];
    // Without "::", no empty groups allowed (":1:2" is malformed).
    if (head.some((s) => s === "")) return null;
  } else {
    head = addr
      .slice(0, dblColon)
      .split(":")
      .filter((s) => s !== "");
    tailParts = addr
      .slice(dblColon + 2)
      .split(":")
      .filter((s) => s !== "");
  }

  // R4: validate every group is strict hex (1-4 chars).
  for (const part of [...head, ...tailParts]) {
    if (!HEX_GROUP.test(part)) return null;
  }

  const groups: number[] = [];
  for (const part of [...head, ...tailParts]) {
    groups.push(parseInt(part, 16));
  }

  // R4: reject more than 8 groups.
  if (groups.length > 8) return null;

  // Fill in the :: compression.
  const missing = 8 - groups.length;
  if (dblColon !== -1) {
    if (missing < 1) return null; // "::" must compress at least one group
    const headGroups = head.map((s) => parseInt(s, 16));
    const tailGroups = tailParts.map((s) => parseInt(s, 16));
    groups.length = 0;
    groups.push(...headGroups, ...Array(missing).fill(0), ...tailGroups);
  } else if (groups.length !== 8) {
    return null;
  }

  if (groups.length !== 8) return null;
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const g = groups[i] ?? 0;
    bytes[i * 2] = (g >> 8) & 0xff;
    bytes[i * 2 + 1] = g & 0xff;
  }
  return bytes;
}

/** Check if 16-byte IPv6 address matches a CIDR prefix. */
function ipv6InRange(bytes: Uint8Array, prefixBytes: number[], prefixBits: number): boolean {
  const fullBytes = Math.floor(prefixBits / 8);
  const remainingBits = prefixBits % 8;
  for (let i = 0; i < fullBytes; i++) {
    if (bytes[i] !== prefixBytes[i]) return false;
  }
  if (remainingBits > 0 && fullBytes < 16) {
    const mask = 0xff << (8 - remainingBits);
    if (((bytes[fullBytes] ?? 0) & mask) !== ((prefixBytes[fullBytes] ?? 0) & mask)) return false;
  }
  return true;
}

/**
 * Returns true when the IP address is a public, globally-routable address.
 * Denies loopback, link-local, RFC1918, ULA, multicast, unspecified, NAT64,
 * Teredo, 6to4, site-local, documentation and all other non-global ranges
 * (IPv4 + IPv6). Used to prevent DNS rebinding: the connector resolves the
 * target hostname and refuses to dial a non-public result unless
 * allowPrivateTargets is set (test-only).
 *
 * P0-5: IPv6 is parsed into 16 bytes and checked against CIDR ranges, not
 * string prefixes — hex-form IPv4-mapped (::ffff:7f00:1), 0::1, zone IDs,
 * NAT64 (64:ff9b::/96), Teredo (2001::/32), 6to4 (2002::/16) and all other
 * transition/non-global mechanisms are caught.
 */
export function isPublicIp(ip: string): boolean {
  // IPv6
  if (ip.includes(":")) {
    const bytes = parseIPv6(ip);
    if (bytes === null) return false;

    // Check if this is an IPv4-mapped or IPv4-compatible address.
    // ::ffff:0:0/96 (IPv4-mapped) and ::/96 (IPv4-compatible, deprecated)
    const isV4Mapped =
      bytes[0] === 0 &&
      bytes[1] === 0 &&
      bytes[2] === 0 &&
      bytes[3] === 0 &&
      bytes[4] === 0 &&
      bytes[5] === 0 &&
      bytes[6] === 0 &&
      bytes[7] === 0 &&
      bytes[8] === 0 &&
      bytes[9] === 0 &&
      bytes[10] === 0xff &&
      bytes[11] === 0xff;
    const isV4Compat =
      bytes[0] === 0 &&
      bytes[1] === 0 &&
      bytes[2] === 0 &&
      bytes[3] === 0 &&
      bytes[4] === 0 &&
      bytes[5] === 0 &&
      bytes[6] === 0 &&
      bytes[7] === 0 &&
      bytes[8] === 0 &&
      bytes[9] === 0 &&
      bytes[10] === 0 &&
      bytes[11] === 0 &&
      !(bytes[12] === 0 && bytes[13] === 0 && bytes[14] === 0 && bytes[15] === 0) &&
      !(bytes[12] === 0 && bytes[13] === 0 && bytes[14] === 0 && bytes[15] === 1);

    if (isV4Mapped || isV4Compat) {
      // Extract the embedded IPv4 and check it.
      const v4 = `${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}`;
      return isPublicIp(v4);
    }

    // ::/128 (unspecified) and ::1/128 (loopback)
    if (bytes.every((b) => b === 0)) return false;
    if (bytes[15] === 1 && bytes.slice(0, 15).every((b) => b === 0)) return false;

    // Fe80::/10 (link-local)
    if (ipv6InRange(bytes, [0xfe, 0x80], 10)) return false;
    // Fec0::/10 (site-local, deprecated)
    if (ipv6InRange(bytes, [0xfe, 0xc0], 10)) return false;
    // Fc00::/7 (ULA)
    if (ipv6InRange(bytes, [0xfc, 0x00], 7)) return false;
    // Ff00::/8 (multicast)
    if (ipv6InRange(bytes, [0xff, 0x00], 8)) return false;
    // 2001:db8::/32 (documentation)
    if (ipv6InRange(bytes, [0x20, 0x01, 0x0d, 0xb8], 32)) return false;
    // 2001::/32 (Teredo)
    if (ipv6InRange(bytes, [0x20, 0x01, 0x00, 0x00], 32)) return false;
    // 2002::/16 (6to4)
    if (ipv6InRange(bytes, [0x20, 0x02], 16)) return false;
    // 64:ff9b::/96 (NAT64 well-known prefix)
    if (ipv6InRange(bytes, [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0], 96)) return false;
    // 64:ff9b:1::/48 (NAT64 local-use)
    if (ipv6InRange(bytes, [0x00, 0x64, 0xff, 0x9b, 0x00, 0x01], 48)) return false;
    // 100::/64 (discard-only)
    if (ipv6InRange(bytes, [0x01, 0x00, 0, 0, 0, 0, 0, 0], 64)) return false;
    // 2001:2::/48 (benchmarking) — 2001:0002:0000
    if (ipv6InRange(bytes, [0x20, 0x01, 0x00, 0x02, 0x00, 0x00], 48)) return false;
    // 2001:10::/28 (ORCHID, deprecated) — 2001:0010
    if (ipv6InRange(bytes, [0x20, 0x01, 0x00, 0x10], 28)) return false;
    // R4: 2001:20::/28 (ORCHIDv2) — 2001:0020
    if (ipv6InRange(bytes, [0x20, 0x01, 0x00, 0x20], 28)) return false;
    // R4: 3fff::/20 (documentation)
    if (ipv6InRange(bytes, [0x3f, 0xff], 20)) return false;
    // R4: 5f00::/16 (SRv6)
    if (ipv6InRange(bytes, [0x5f, 0x00], 16)) return false;

    return true;
  }

  // IPv4
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  const octets = parts.map(Number);
  if (octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return false;
  const [a, b] = octets as [number, number, number, number];
  // 0.0.0.0/8 (unspecified, "this" network)
  if (a === 0) return false;
  // 10.0.0.0/8 (RFC1918)
  if (a === 10) return false;
  // 100.64.0.0/10 (CGNAT)
  if (a === 100 && b >= 64 && b <= 127) return false;
  // 127.0.0.0/8 (loopback)
  if (a === 127) return false;
  // 169.254.0.0/16 (link-local)
  if (a === 169 && b === 254) return false;
  // 172.16.0.0/12 (RFC1918)
  if (a === 172 && b >= 16 && b <= 31) return false;
  // 192.0.0.0/24 (IETF protocol assignments)
  if (a === 192 && b === 0 && octets[2] === 0) return false;
  // 192.0.2.0/24 (TEST-NET-1 documentation)
  if (a === 192 && b === 0 && octets[2] === 2) return false;
  // 192.168.0.0/16 (RFC1918)
  if (a === 192 && b === 168) return false;
  // 198.18.0.0/15 (benchmarking)
  if (a === 198 && (b === 18 || b === 19)) return false;
  // 198.51.100.0/24 (TEST-NET-2 documentation)
  if (a === 198 && b === 51 && octets[2] === 100) return false;
  // 203.0.113.0/24 (TEST-NET-3 documentation)
  if (a === 203 && b === 0 && octets[2] === 113) return false;
  // 224.0.0.0/4 (multicast)
  if (a >= 224 && a <= 239) return false;
  // 240.0.0.0/4 (reserved)
  if (a >= 240) return false;
  // 192.88.99.0/24 (6to4 relay anycast, deprecated)
  if (a === 192 && b === 88 && octets[2] === 99) return false;
  return true;
}

/**
 * Resolve a hostname to its addresses and return the first public one, or
 * null when none is public (or resolution fails). When allowPrivateTargets
 * is set, the first resolved address is returned regardless.
 */
async function resolveTargetHost(
  host: string,
  allowPrivateTargets: boolean,
): Promise<string | null> {
  // Already an IP literal: validate directly.
  if (net.isIP(host) !== 0) {
    if (allowPrivateTargets || isPublicIp(host)) return host;
    return null;
  }
  try {
    const addresses = await dns.promises.lookup(host, { all: true });
    for (const { address } of addresses) {
      if (allowPrivateTargets || isPublicIp(address)) return address;
    }
    return null;
  } catch {
    return null;
  }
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
        servername: this.opts.gwServername ?? "localhost",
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
        // P0-9d: validate the OPEN frame shape before use. A malformed frame
        // (non-object JSON, missing/wrong-typed host or port) must not crash
        // the connector or reach handleOpen with invalid values — reply with
        // a sanitized OPEN_ERR instead. Handwritten narrowing of a wire
        // payload: low-level framing, documented AGENTS.md exception.
        let open: unknown;
        try {
          open = parseJson(f.payload);
        } catch {
          ch.sendJson(FT.OPEN_ERR, f.streamId, { reason: "bad OPEN frame" });
          return;
        }
        if (
          typeof open !== "object" ||
          open === null ||
          typeof (open as Record<string, unknown>).host !== "string" ||
          typeof (open as Record<string, unknown>).port !== "number"
        ) {
          this.log(`DENY OPEN id=${f.streamId} — malformed OPEN frame shape`);
          ch.sendJson(FT.OPEN_ERR, f.streamId, { reason: "bad OPEN frame" });
          return;
        }
        const { host, port } = open as { host: string; port: number };
        this.handleOpen(ch, f.streamId, host, port);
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
    // DNS rebinding / SSRF protection: resolve the hostname and deny
    // non-public IPs (loopback, RFC1918, link-local, ULA, ...) unless the
    // test-only allowPrivateTargets opt-in is set. Dial the validated IP,
    // not the hostname, so a rebinding between check and dial is impossible.
    void this.dialTarget(ch, streamId, host, port);
  }

  private async dialTarget(
    ch: MuxChannel,
    streamId: number,
    host: string,
    port: number,
  ): Promise<void> {
    const ip = await resolveTargetHost(host, this.opts.allowPrivateTargets === true);
    if (ip === null) {
      this.log(
        `DENY OPEN id=${streamId} CONNECT ${host}:${port} — resolved address is not public (DNS rebinding/SSRF protection)`,
      );
      ch.sendJson(FT.OPEN_ERR, streamId, { reason: "target address not allowed" });
      return;
    }
    this.log(`OPEN id=${streamId} CONNECT ${host}:${port} -> ${ip} — dialing from exclave host`);
    const sock = net.connect({ host: ip, port });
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
      // P0-9b: a chunk larger than MAX_FRAME would make encodeFrame throw and
      // crash the process. Split into MAX_FRAME-bounded pieces.
      // P0-9c: respect mux channel backpressure — when ch.send returns false
      // the channel socket's write buffer is full; pause the target socket
      // until the channel drains so memory growth stays bounded. The current
      // chunk is fully handed to the channel socket (Node buffers it); the
      // pause prevents FUTURE chunks from accumulating without bound.
      let backpressured = false;
      for (let offset = 0; offset < chunk.length; offset += MAX_FRAME) {
        const piece = chunk.subarray(offset, Math.min(offset + MAX_FRAME, chunk.length));
        if (!ch.send(FT.DATA, streamId, piece)) backpressured = true;
      }
      if (backpressured) {
        // P0-9c listener safety: sock.pause() prevents future 'data' events,
        // so this handler cannot re-enter while paused. ch.onDrain uses
        // `once` semantics (MuxChannel.onDrain → socket.once), so the
        // listener auto-removes after firing. At most ONE onDrain listener
        // is pending per stream at any time — no accumulation across
        // repeated pause/resume cycles.
        sock.pause();
        ch.onDrain(() => sock.resume());
      }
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
      // P0-9a: distinguish pre-connect from post-connect errors. After
      // OPEN_OK the gateway has moved the stream from pending to active —
      // an OPEN_ERR would be ignored and no CLOSE would follow (the close
      // handler sees the stream already removed), hanging the browser
      // socket. Post-connect errors must send CLOSE. Pre-connect errors
      // send OPEN_ERR.
      // P0-9e: never send the raw exception message — it can embed internal
      // IPs, hostnames or other infrastructure details that would leak to
      // the browser via the gateway's HTTP 502 body. Log a sanitized form
      // (error code only); send a generic reason.
      const connected = this.targets.has(streamId);
      const errCode = (e as NodeJS.ErrnoException).code ?? "unknown";
      if (connected) {
        this.log(
          `stream CLOSE id=${streamId} CONNECT ${host}:${port} up=${m.up}B down=${m.down}B reason="target socket error (${errCode})"`,
        );
        ch.sendJson(FT.CLOSE, streamId, { reason: "target socket error" });
        this.targets.delete(streamId);
        this.meta.delete(streamId);
        this.pausedBy.delete(streamId);
        if (this.pausedBy.size === 0 && this.ch) this.resumeChannel(this.ch);
      } else {
        this.log(
          `stream OPEN_ERR id=${streamId} CONNECT ${host}:${port} — dial failed (${errCode})`,
        );
        ch.sendJson(FT.OPEN_ERR, streamId, { reason: "dial failed" });
        this.meta.delete(streamId);
      }
      sock.destroy();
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
