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

export async function handleWebSocketUpgrade(
  req: Request,
  url: URL,
  server: Bun.Server<SocketData>,
  deps: WsRouteDeps,
): Promise<Response | undefined> {
  if (req.method !== "GET") {
    return errorJson("Method not allowed.", 405, { allow: "GET" });
  }

  const role = url.searchParams.get("role");

  if (role === "enclave") {
    const token = url.searchParams.get("token") ?? bearerToken(req);
    const tokenHash = token ? await deps.auth.hashToken(token) : null;
    const enclave = tokenHash ? getEnclaveRowByTokenHash(deps.db, tokenHash) : undefined;

    if (!token || !enclave || enclave.revoked_at) {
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
        remoteAddr: requestIp(server, req),
        userAgent: req.headers.get("user-agent"),
      },
    });

    return upgraded ? undefined : errorJson("Expected a WebSocket upgrade request.", 400);
  }

  if (role === "admin") {
    const identity = await deps.auth.adminFromRequest(req, url.searchParams.get("auth_token"));
    if (!identity) return errorJson("Not authenticated.", 401);

    const upgraded = server.upgrade(req, {
      data: {
        role: "admin",
        ctx: { kind: "ws", requestId: newRequestId(), identity: identity.user },
        user: identity.user,
        lastActivity: Date.now(),
      },
    });

    return upgraded ? undefined : errorJson("Expected a WebSocket upgrade request.", 400);
  }

  return errorJson("Unknown WebSocket role.", 400);
}

function bearerToken(req: Request): string | undefined {
  const header = req.headers.get("authorization");
  if (!header) return undefined;
  return BEARER.exec(header.trim())?.[1];
}
