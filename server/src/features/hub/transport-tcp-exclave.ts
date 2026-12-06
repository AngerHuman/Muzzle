import type { Database } from "bun:sqlite";
import {
  encodeFrame,
  FRAME_BYE,
  FRAME_PINS,
  FrameParser,
  FrameTooLarge,
  frameTypeForPayload,
} from "@muzzle/protocol/frame";
import { type BunTlsOptionsWithSigalgs, TLS_SIGALGS_WITH_MLDSA } from "@muzzle/protocol/x509";
import { type AppContext, appContext, newRequestId } from "../../core/context";
import { normalizeFingerprint } from "../../core/tls";
import { parseWsPayload } from "../../core/ws";
import type { Auth } from "../auth";
import { getExclaveRowByCertFingerprint, SHA256_HEX_RE, touchExclaveSeen } from "../exclaves";
import type { ExclaveConnection, ExclaveIdentity, ExclaveTransportEvents } from "./ports";
import type { CloseReason } from "./types";

/**
 * Exclave transport (`muzzle-tcp-v1`): a dedicated TCP listener with mutual
 * TLS. The server certificate is pinned inside every exclave binary; the
 * client certificate is a per-exclave self-signed cert (ML-DSA-65 by
 * default, Ed25519 when explicitly configured) whose sha256 fingerprint is
 * stored in `exclaves.cert_fingerprint`.
 *
 * Authentication happens entirely in the TLS handshake + a fingerprint
 * lookup in `open` — BEFORE `events.admit()` runs, so unknown or revoked
 * certificates never create session rows or displace a live slot. After the
 * handshake every message is a binary frame (`uint32BE len | uint8 type |
 * JSON`); the domain behind `events` only ever sees connections and payloads.
 */

export const CLOSE_CODES: Record<CloseReason, { code: number; reason: string }> = {
  exclave_closed: { code: 1000, reason: "exclave_closed" },
  error: { code: 1011, reason: "session_failed" },
  heartbeat_timeout: { code: 4408, reason: "heartbeat_timeout" },
  revoked: { code: 4403, reason: "revoked" },
  // Reconcile-only reason: no socket is ever closed with it, but the record
  // must stay exhaustive over CloseReason.
  server_restart: { code: 1001, reason: "server_restart" },
  server_shutdown: { code: 1001, reason: "server_shutdown" },
  superseded: { code: 4410, reason: "superseded" },
};

const MIN_WIRE_FRAME_CAP = 524_288;

interface TcpSocketState {
  ctx?: AppContext;
  exclaveId?: string;
  parser?: FrameParser;
  conn?: TcpExclaveConnection;
}

type TcpSocket = Bun.Socket<TcpSocketState>;

/** The write side of a socket, so the accounting below is testable without a listener. */
export interface FrameSink {
  write(data: Buffer): number | boolean;
}

/**
 * Writes one frame and reports whether the WHOLE frame was accepted.
 *
 * Bun reports the number of bytes it took — a short count means the peer's window is
 * full, a negative count means the socket is gone — and it does not throw for either.
 */
export function tryWrite(socket: FrameSink, data: Buffer): boolean {
  try {
    const accepted = socket.write(data);
    if (typeof accepted === "number") return accepted === data.length;
    return accepted === true;
  } catch {
    return false;
  }
}

function sendBye(socket: TcpSocket, code: number, reason: string): void {
  tryWrite(socket, encodeFrame(FRAME_BYE, { code, reason }));
}

/** The Bun side of an exclave connection; the domain sees only the port. */
class TcpExclaveConnection implements ExclaveConnection {
  sessionId = "";
  lastActivity = 0;
  closeReason: CloseReason | undefined;

  constructor(
    private readonly socket: TcpSocket,
    readonly identity: ExclaveIdentity,
  ) {}

  send(payload: unknown): boolean {
    return tryWrite(this.socket, encodeFrame(frameTypeForPayload(payload), payload));
  }

  close(reason: CloseReason): void {
    const { code, reason: text } = CLOSE_CODES[reason];
    sendBye(this.socket, code, text);
    try {
      this.socket.end();
    } catch {
      // Already gone.
    }
  }

  ping(): void {
    this.send({ type: "ping", ts: Date.now() });
  }
}

export interface ExclaveTcpTransportDeps {
  auth: Auth;
  db: Database;
  events: ExclaveTransportEvents;
  /** Server TLS certificate (PEM) and private key (PEM) for the listener. */
  serverCertPem: string;
  serverKeyPem: string;
  host: string;
  /** Port to bind; 0 = ephemeral (tests). */
  port: number;
  /** Raw inner frame cap; an oversized message answers `err: bad_request/too_large`. */
  maxOpFrameBytes: number;
  /**
   * The operator-tuned stale window, carried in the `4409` bye frame so a
   * client that never received `welcome` can pace its retry.
   */
  sessionStaleMs: number;
  /** Global cap on open sockets (pre-auth DoS guard; ML-DSA server flight is ~7-10 KB). */
  maxConnections: number;
  /** Per-IP cap on open sockets; keep generous behind NAT. */
  maxPerIp: number;
}

export class ExclaveTcpTransport {
  private readonly connections = new Map<TcpSocket, TcpExclaveConnection>();
  /** Every open socket, admitted or not — the pre-auth caps count these. */
  private readonly openSockets = new Set<TcpSocket>();
  private readonly perIpCounts = new Map<string, number>();
  /** Cap rejections, monotonic and in-memory; read by tests via {@link capRefusals}. */
  private readonly refusedByCap = { maxConnections: 0, maxPerIp: 0 };
  /** Last warn timestamp per refusal class, for the 10 s throttle. */
  private readonly lastCapWarnAt = { maxConnections: 0, maxPerIp: 0 };
  private listener: Bun.TCPSocketListener<TcpSocketState> | undefined;

  constructor(private readonly deps: ExclaveTcpTransportDeps) {}

  /** Starts the listener; returns the bound port. */
  start(): number {
    const wireCap = Math.max(MIN_WIRE_FRAME_CAP, this.deps.maxOpFrameBytes * 3);

    // Bun 1.4.5 omits ML-DSA from BoringSSL's verify list on every SSL_CTX, so without
    // this the CertificateRequest never advertises mldsa65 and ML-DSA clients stay
    // silent. Bun honours `sigalgs` at runtime; its TLSOptions type lacks it.
    const tls: BunTlsOptionsWithSigalgs = {
      cert: this.deps.serverCertPem,
      key: this.deps.serverKeyPem,
      requestCert: true,
      sigalgs: TLS_SIGALGS_WITH_MLDSA,
      // Client certs are self-signed per exclave, so chain verification is
      // off; identity is enforced by the fingerprint lookup below instead.
      rejectUnauthorized: false,
    };

    this.listener = Bun.listen<TcpSocketState>({
      hostname: this.deps.host,
      port: this.deps.port,
      tls,
      socket: {
        open: (socket) => this.onOpen(socket, wireCap),
        data: (socket, chunk) => this.onData(socket, chunk),
        close: (socket) => this.onClose(socket),
        error: (_socket, error) => {
          console.warn(`[muzzle-server] exclave tcp socket error: ${error.message}`);
        },
      },
    });

    return this.listener.port;
  }

  get port(): number | undefined {
    return this.listener?.port;
  }

  /** Snapshot of pre-auth cap rejections, by limit (`maxConnections` / `maxPerIp`). */
  get capRefusals(): { maxConnections: number; maxPerIp: number } {
    return { ...this.refusedByCap };
  }

  /**
   * Terminates a socket refused by a pre-auth cap. The refusal is counted
   * (see {@link capRefusals}) and logged at most once per 10 s per class, so
   * a flooded log cannot mask anything else.
   */
  private refuseByCap(
    socket: TcpSocket,
    kind: "maxConnections" | "maxPerIp",
    current: number,
    limit: number,
    envName: string,
  ): void {
    this.refusedByCap[kind] += 1;
    const now = Date.now();
    if (now - this.lastCapWarnAt[kind] >= 10_000) {
      this.lastCapWarnAt[kind] = now;
      console.warn(
        `[muzzle-server] exclave tcp: connection refused, ${envName}=${limit} reached ` +
          `(${kind}: current=${current})`,
      );
    }
    try {
      socket.terminate();
    } catch {
      // Already gone.
    }
  }

  private onOpen(socket: TcpSocket, wireCap: number): void {
    const ip = socket.remoteAddress ?? "unknown";

    // Pre-auth resource caps. Bun fires `open` only AFTER the TLS handshake
    // completes, so these caps count sockets with a completed handshake —
    // each of which already cost the server an ML-DSA signature flight
    // (~7-10 KB) — and close the gap between handshake and admit(). They do
    // NOT see half-open handshakes and therefore do NOT protect against
    // slowloris; a slowloris needs a handshake timeout at the TLS layer.
    const perIp = this.perIpCounts.get(ip) ?? 0;
    if (this.openSockets.size >= this.deps.maxConnections) {
      this.refuseByCap(
        socket,
        "maxConnections",
        this.openSockets.size,
        this.deps.maxConnections,
        "MUZZLE_EXCLAVE_MAX_CONNECTIONS",
      );
      return;
    }
    if (perIp >= this.deps.maxPerIp) {
      this.refuseByCap(socket, "maxPerIp", perIp, this.deps.maxPerIp, "MUZZLE_EXCLAVE_MAX_PER_IP");
      return;
    }
    this.openSockets.add(socket);
    this.perIpCounts.set(ip, perIp + 1);

    // Per-IP credential budget, same as the HTTP admin path: once an IP has
    // burned its failures, even a valid certificate is dropped at open.
    // terminate() (SO_LINGER=0) refuses half-open lingering against attackers.
    if (this.deps.auth.rateLimit(ip) !== undefined) {
      try {
        socket.terminate();
      } catch {
        // Already gone.
      }
      return;
    }

    let fingerprint: string | undefined;
    try {
      const cert = socket.getPeerX509Certificate();
      if (cert) fingerprint = normalizeFingerprint(cert.fingerprint256);
    } catch {
      fingerprint = undefined;
    }

    const exclave = fingerprint
      ? getExclaveRowByCertFingerprint(this.deps.db, fingerprint)
      : undefined;
    if (!exclave || !fingerprint) {
      this.deps.auth.recordFailure(ip);
      sendBye(socket, 4401, "invalid_certificate");
      socket.end();
      return;
    }
    if (exclave.revoked_at) {
      this.deps.auth.recordFailure(ip);
      sendBye(socket, 4403, "revoked");
      socket.end();
      return;
    }
    // Stamped only after the revoked check: a revoked exclave must not
    // update last_seen_at (the rotation gate filters revoked rows anyway,
    // but last_seen_at must not lie about liveness).
    touchExclaveSeen(this.deps.db, exclave.id);

    const ctx: AppContext = {
      kind: "ws",
      requestId: newRequestId(),
      exclaveId: exclave.id,
      sessionId: crypto.randomUUID(),
    };
    // Per-socket state: the `data` initializer in Bun.listen is shared, so it
    // must be replaced here, not mutated.
    const connection = new TcpExclaveConnection(socket, {
      exclaveId: exclave.id,
      remoteAddr: ip,
      userAgent: null,
      ctx,
    });
    socket.data = {
      ctx,
      exclaveId: exclave.id,
      parser: new FrameParser(wireCap),
      conn: connection,
    };

    appContext.run(ctx, () => {
      const decision = this.deps.events.admit(connection);
      if (decision.type === "conflict") {
        sendBye(socket, 4409, `session_conflict;stale_ms=${this.deps.sessionStaleMs}`);
        socket.end();
        return;
      }
      this.connections.set(socket, connection);
    });
  }

  private onData(socket: TcpSocket, chunk: Buffer): void {
    const state = socket.data;
    const connection = state.conn;
    if (!connection || !state.parser || !state.ctx) return;

    let frames: ReturnType<FrameParser["push"]>;
    try {
      frames = state.parser.push(chunk);
    } catch (error) {
      if (error instanceof FrameTooLarge) {
        connection.closeReason = "error";
        sendBye(socket, 1009, "frame_too_large");
        socket.end();
        return;
      }
      throw error;
    }

    for (const frame of frames) {
      if (frame.type === FRAME_BYE) {
        // The peer announced a close; the socket close event does the rest.
        socket.end();
        return;
      }

      const payload = parseWsPayload(frame.payloadText);
      if (!payload) continue; // deny-by-default: ignore non-JSON frames

      if (frame.type === FRAME_PINS) {
        // Rotation-gate attestation: the client reports the hash of the
        // server-pin set baked into its binary. Binaries predating this frame
        // never send it, so a null last_pins_hash means "not upgraded".
        const pinsHash =
          payload.type === "pins" &&
          typeof payload.pinsHash === "string" &&
          SHA256_HEX_RE.test(payload.pinsHash)
            ? payload.pinsHash
            : undefined;
        if (state.exclaveId && pinsHash) {
          touchExclaveSeen(this.deps.db, state.exclaveId, undefined, pinsHash);
        }
        continue;
      }

      const innerBytes = Buffer.byteLength(frame.payloadText, "utf8");
      if (innerBytes > this.deps.maxOpFrameBytes) {
        appContext.run(state.ctx, () => this.deps.events.oversize(connection, innerBytes));
        continue;
      }

      appContext.run(state.ctx, () => this.deps.events.message(connection, payload));
    }
  }

  private onClose(socket: TcpSocket): void {
    // Bun fires `close` even for a socket terminated inside `onOpen`, so a
    // cap-rejected socket reaches this handler without ever being counted.
    // Only admitted sockets (present in openSockets) may release a slot.
    if (!this.openSockets.delete(socket)) return;
    const ip = socket.remoteAddress ?? "unknown";
    const perIp = this.perIpCounts.get(ip) ?? 0;
    if (perIp <= 1) this.perIpCounts.delete(ip);
    else this.perIpCounts.set(ip, perIp - 1);

    const connection = this.connections.get(socket);
    if (!connection) return;
    this.connections.delete(socket);
    const ctx = socket.data.ctx;
    const reason = connection.closeReason ?? "exclave_closed";
    if (ctx) appContext.run(ctx, () => this.deps.events.closed(connection, reason));
    else this.deps.events.closed(connection, reason);
  }

  shutdown(): void {
    for (const [socket, connection] of Array.from(this.connections)) {
      connection.closeReason = "server_shutdown";
      sendBye(socket, 1001, "server_shutdown");
      try {
        socket.end();
      } catch {
        // Already gone.
      }
    }
    this.connections.clear();
    this.openSockets.clear();
    this.perIpCounts.clear();
    this.listener?.stop();
    this.listener = undefined;
  }
}
