import type { Database } from "bun:sqlite";
import {
  encodeFrame,
  FRAME_BYE,
  FrameParser,
  FrameTooLarge,
  frameTypeForPayload,
} from "@muzzle/protocol/frame";
import { type AppContext, appContext, newRequestId } from "../../core/context";
import { normalizeFingerprint } from "../../core/tls";
import { parseWsPayload } from "../../core/ws";
import type { Auth } from "../auth";
import { getExclaveRowByCertFingerprint } from "../exclaves";
import type { ExclaveConnection, ExclaveIdentity, ExclaveTransportEvents } from "./ports";
import type { CloseReason } from "./types";

/**
 * Exclave transport (`muzzle-tcp-v1`): a dedicated TCP listener with mutual
 * TLS. The server certificate is pinned inside every exclave binary; the
 * client certificate is a per-exclave self-signed Ed25519 cert whose sha256
 * fingerprint is stored in `exclaves.cert_fingerprint`.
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
 * A short write leaves the frame truncated on the wire, so the peer sees a broken
 * stream rather than a message: that is a failed send, not a delivered one. Treating
 * any non-throwing write as success is what made `ops_log.delivered` a constant.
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
}

export class ExclaveTcpTransport {
  private readonly connections = new Map<TcpSocket, TcpExclaveConnection>();
  private listener: Bun.TCPSocketListener<TcpSocketState> | undefined;

  constructor(private readonly deps: ExclaveTcpTransportDeps) {}

  /** Starts the listener; returns the bound port. */
  start(): number {
    const wireCap = Math.max(MIN_WIRE_FRAME_CAP, this.deps.maxOpFrameBytes * 3);

    this.listener = Bun.listen<TcpSocketState>({
      hostname: this.deps.host,
      port: this.deps.port,
      tls: {
        cert: this.deps.serverCertPem,
        key: this.deps.serverKeyPem,
        requestCert: true,
        // Client certs are self-signed per exclave, so chain verification is
        // off; identity is enforced by the fingerprint lookup below instead.
        rejectUnauthorized: false,
      },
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

  private onOpen(socket: TcpSocket, wireCap: number): void {
    const ip = socket.remoteAddress ?? "unknown";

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

      const innerBytes = Buffer.byteLength(frame.payloadText, "utf8");
      if (innerBytes > this.deps.maxOpFrameBytes) {
        appContext.run(state.ctx, () => this.deps.events.oversize(connection, innerBytes));
        continue;
      }

      appContext.run(state.ctx, () => this.deps.events.message(connection, payload));
    }
  }

  private onClose(socket: TcpSocket): void {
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
    this.listener?.stop();
    this.listener = undefined;
  }
}
