import type { Database } from "bun:sqlite";
import { type AppContext, newRequestId } from "../../core/context";
import { requestIp } from "../../core/http/body";
import { errorJson } from "../../core/http/response";
import { closeSocket, parseWsPayload, trySendJson } from "../../core/ws";
import { type Auth } from "../auth";
import { getEnclaveRow, getEnclaveRowByTokenHash } from "../enclaves";
import type { EnclaveConnection, EnclaveIdentity, EnclaveTransportEvents } from "./ports";
import type { CloseReason, SocketData } from "./types";

type MuzzleSocket = Bun.ServerWebSocket<SocketData>;

export interface EnclaveTransportDeps {
  auth: Auth;
  db: Database;
  events: EnclaveTransportEvents;
  /** Raw frame cap; an oversized message answers `err: bad_request/too_large`. */
  maxOpFrameBytes: number;
  /**
   * The operator-tuned stale window, carried in the `4409` close reason so a
   * client that never received `welcome` can pace its retry.
   */
  sessionStaleMs: number;
}

const BEARER = /^Bearer\s+(.+)$/i;

/**
 * Outbound close codes for session-ending closes. Deliberately NOT a bijection
 * with `closeReasonForCode` (the inbound table maps observed codes back to a
 * `close_reason` for sockets the server did not close itself); rejection of a
 * newcomer (`4409`) and the invalid-token close (`4401`) are protocol errors,
 * never session close reasons, so they stay literal at their call sites.
 */
export const CLOSE_CODES: Record<CloseReason, { code: number; reason: string }> = {
  enclave_closed: { code: 1000, reason: "enclave_closed" },
  error: { code: 1011, reason: "session_failed" },
  heartbeat_timeout: { code: 4408, reason: "heartbeat_timeout" },
  revoked: { code: 4403, reason: "revoked" },
  // Reconcile-only reason: no socket is ever closed with it, but the record
  // must stay exhaustive over CloseReason.
  server_restart: { code: 1001, reason: "server_restart" },
  server_shutdown: { code: 1001, reason: "server_shutdown" },
  superseded: { code: 4410, reason: "superseded" },
};

/**
 * Inbound mapping of an observed close code to a session close reason
 * (one-directional, NOT the inverse of CLOSE_CODES).
 */
function closeReasonForCode(code: number): CloseReason {
  if (code === 1006) return "error";
  if (code === 1001) return "server_shutdown";
  return "enclave_closed";
}

/** The Bun side of an enclave connection; the domain sees only the port. */
class WsEnclaveConnection implements EnclaveConnection {
  sessionId = "";
  lastActivity = 0;
  closeReason?: CloseReason;

  constructor(
    private readonly ws: MuzzleSocket,
    readonly identity: EnclaveIdentity,
  ) {}

  send(payload: unknown): boolean {
    return trySendJson(this.ws, payload);
  }

  close(reason: CloseReason): void {
    const mapped = CLOSE_CODES[reason];
    closeSocket(this.ws, mapped.code, mapped.reason);
  }

  ping(): void {
    try {
      this.ws.ping();
    } catch {
      // The sweep closes connections that stopped responding.
    }
  }
}

/**
 * Enclave transport (`GET /ws/enclave`): `Authorization: Bearer <token>` only.
 * A bad or revoked token still upgrades, then the socket is closed `4401` —
 * close codes are the binary's only diagnostic channel. This adapter owns all
 * WS mechanics (auth, frame parsing, close codes); the domain behind `events`
 * only ever sees connections and domain events.
 */
export class EnclaveWsTransport {
  private readonly connections = new Map<MuzzleSocket, WsEnclaveConnection>();

  constructor(private readonly deps: EnclaveTransportDeps) {}

  async upgrade(req: Request, server: Bun.Server<SocketData>): Promise<Response | undefined> {
    if (req.method !== "GET") {
      return errorJson("Method not allowed.", 405, { allow: "GET" });
    }

    const ip = requestIp(server, req);
    const retryAfter = this.deps.auth.rateLimit(ip);
    if (retryAfter !== undefined) {
      return errorJson("Too many failed attempts. Try again in a minute.", 429, {
        "retry-after": String(retryAfter),
      });
    }

    const token = bearerToken(req);
    const tokenHash = token ? await this.deps.auth.hashToken(token) : null;
    const enclave = tokenHash ? getEnclaveRowByTokenHash(this.deps.db, tokenHash) : undefined;

    if (!token || !enclave || enclave.revoked_at) {
      this.deps.auth.recordFailure(ip);
      const ctx: AppContext = { kind: "ws", requestId: newRequestId() };
      const upgraded = server.upgrade(req, {
        data: { role: "invalid-enclave", ctx, reason: "invalid_token" },
      });
      return upgraded ? undefined : errorJson("Expected a WebSocket upgrade request.", 400);
    }

    const sessionId = crypto.randomUUID();
    const ctx: AppContext = {
      kind: "ws",
      requestId: newRequestId(),
      enclaveId: enclave.id,
      sessionId,
    };
    const upgraded = server.upgrade(req, {
      data: {
        role: "enclave",
        ctx,
        enclaveId: enclave.id,
        sessionId,
        remoteAddr: ip,
        userAgent: req.headers.get("user-agent"),
      },
    });

    return upgraded ? undefined : errorJson("Expected a WebSocket upgrade request.", 400);
  }

  /** Handles an upgraded enclave socket (and closes invalid-enclave upgrades). */
  open(ws: MuzzleSocket): void {
    const data = ws.data;

    if (data.role === "invalid-enclave") {
      closeSocket(ws, 4401, data.reason);
      return;
    }
    if (data.role !== "enclave") return;

    // The row can disappear or be revoked between upgrade and open: the slot
    // must not go to a connection with no live enclave behind it.
    const enclave = getEnclaveRow(this.deps.db, data.enclaveId);
    if (!enclave) {
      closeSocket(ws, 1011, "enclave_missing");
      return;
    }
    if (enclave.revoked_at) {
      closeSocket(ws, 4401, "invalid_token");
      return;
    }

    const connection = new WsEnclaveConnection(ws, {
      enclaveId: data.enclaveId,
      remoteAddr: data.remoteAddr,
      userAgent: data.userAgent,
      ctx: data.ctx,
    });

    const decision = this.deps.events.admit(connection);
    if (decision.type === "conflict") {
      // `stale_ms` is additive to v1: a newcomer rejected before `welcome` has
      // no `limits`, yet must know how long the live slot stays fresh.
      closeSocket(ws, 4409, `session_conflict;stale_ms=${this.deps.sessionStaleMs}`);
      return;
    }
    this.connections.set(ws, connection);
  }

  message(ws: MuzzleSocket, message: string | Buffer): void {
    const connection = this.connections.get(ws);
    if (!connection) return;
    // Pre-parse frame guard: JSON.parse would happily commit an unbounded body.
    const bytes = typeof message === "string" ? Buffer.byteLength(message, "utf8") : message.length;
    if (bytes > this.deps.maxOpFrameBytes) {
      this.deps.events.oversize(connection, bytes);
      return;
    }
    const payload = parseWsPayload(message);
    if (!payload) return;
    this.deps.events.message(connection, payload);
  }

  pong(ws: MuzzleSocket): void {
    const connection = this.connections.get(ws);
    if (connection) this.deps.events.heartbeat(connection);
  }

  close(ws: MuzzleSocket, code: number): void {
    const connection = this.connections.get(ws);
    if (!connection) return;
    this.connections.delete(ws);
    this.deps.events.closed(connection, connection.closeReason ?? closeReasonForCode(code));
  }
}

function bearerToken(req: Request): string | undefined {
  const header = req.headers.get("authorization");
  if (!header) return undefined;
  return BEARER.exec(header.trim())?.[1];
}
