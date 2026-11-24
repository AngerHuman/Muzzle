import type { Database } from "bun:sqlite";
import { type AppContext, newRequestId } from "../../core/context";
import { requestIp } from "../../core/http/body";
import { errorJson } from "../../core/http/response";
import { type Auth } from "../auth";
import { getEnclaveRowByTokenHash } from "../enclaves";
import type { SocketData } from "./types";

export interface WsRouteDeps {
  auth: Auth;
  db: Database;
}

const BEARER = /^Bearer\s+(.+)$/i;

/**
 * Enclave transport (`GET /ws/enclave`): `Authorization: Bearer <token>` only.
 * A bad or revoked token still upgrades, then the socket is closed `4401` —
 * close codes are the binary's only diagnostic channel.
 */
export async function handleEnclaveUpgrade(
  req: Request,
  server: Bun.Server<SocketData>,
  deps: WsRouteDeps,
): Promise<Response | undefined> {
  if (req.method !== "GET") {
    return errorJson("Method not allowed.", 405, { allow: "GET" });
  }

  const ip = requestIp(server, req);
  const retryAfter = deps.auth.rateLimit(ip);
  if (retryAfter !== undefined) {
    return errorJson("Too many failed attempts. Try again in a minute.", 429, {
      "retry-after": String(retryAfter),
    });
  }

  const token = bearerToken(req);
  const tokenHash = token ? await deps.auth.hashToken(token) : null;
  const enclave = tokenHash ? getEnclaveRowByTokenHash(deps.db, tokenHash) : undefined;

  if (!token || !enclave || enclave.revoked_at) {
    deps.auth.recordFailure(ip);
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

/**
 * Admin transport (`GET /ws/admin`): the same-origin session cookie (browser
 * path) or HTTP Basic (tools). A bad identity gets HTTP `401` before the
 * upgrade — an interactive browser reads HTTP statuses.
 */
export async function handleAdminUpgrade(
  req: Request,
  server: Bun.Server<SocketData>,
  deps: WsRouteDeps,
): Promise<Response | undefined> {
  if (req.method !== "GET") {
    return errorJson("Method not allowed.", 405, { allow: "GET" });
  }

  const ip = requestIp(server, req);
  const retryAfter = deps.auth.rateLimit(ip);
  if (retryAfter !== undefined) {
    return errorJson("Too many failed attempts. Try again in a minute.", 429, {
      "retry-after": String(retryAfter),
    });
  }

  const identity = await deps.auth.adminFromRequest(req);
  if (!identity) {
    deps.auth.recordFailure(ip);
    return errorJson("Not authenticated.", 401);
  }

  const upgraded = server.upgrade(req, {
    data: {
      role: "admin",
      ctx: { kind: "ws", requestId: newRequestId() },
      user: identity.user,
      lastActivity: Date.now(),
    },
  });

  return upgraded ? undefined : errorJson("Expected a WebSocket upgrade request.", 400);
}

function bearerToken(req: Request): string | undefined {
  const header = req.headers.get("authorization");
  if (!header) return undefined;
  return BEARER.exec(header.trim())?.[1];
}
