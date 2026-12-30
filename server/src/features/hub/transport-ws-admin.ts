import { type AppContext, newRequestId } from "../../core/context";
import { requestIp } from "../../core/http/body";
import { originAbsentOrCross } from "../../core/http/origin";
import { errorJson } from "../../core/http/response";
import { closeSocket, parseWsPayload, trySendJson } from "../../core/ws";
import { type Auth } from "../auth";
import type { AdminChannel, AdminNotifications } from "./ports";
import type { SocketData } from "./types";

type MuzzleSocket = Bun.ServerWebSocket<SocketData>;

export interface AdminTransportDeps {
  auth: Auth;
  notifications: AdminNotifications;
  /**
   * The allowlisted origins (`MUZZLE_CORS_ORIGIN`) the strict CSWSH guard
   * honors next to the request's own host. The composition root wires
   * `config.corsOrigins` — a required dep so a forgot-to-wire composition
   * fails the typecheck instead of silently weakening the guard.
   */
  corsOrigins: readonly string[];
  /**
   * Trusted reverse proxies (`MUZZLE_TRUST_PROXY`): forwarded client IPs are
   * honored only when the socket peer matches one of these entries.
   */
  trustProxy: readonly string[];
}

/** The Bun side of an admin subscription; the domain sees only the port. */
class WsAdminChannel implements AdminChannel {
  constructor(private readonly ws: MuzzleSocket) {}

  send(payload: unknown): boolean {
    return trySendJson(this.ws, payload);
  }

  close(code: number, reason: string): void {
    closeSocket(this.ws, code, reason);
  }

  ping(): void {
    try {
      this.ws.ping();
    } catch {
      // The sweep closes channels that stopped responding.
    }
  }
}

/**
 * Admin transport (`GET /ws/admin`): the same-origin session cookie (browser
 * path), a Bearer session token or HTTP Basic (tools). A bad identity gets
 * HTTP `401` before the upgrade — an interactive browser reads HTTP statuses.
 * ANY upgrade carrying a cookie header must additionally prove a non-empty
 * same-origin `Origin` BEFORE the socket is hijacked — the strict CSWSH guard
 * (0.10.0 PR 2, final review C2 / PR 2 review B2): credentials are read
 * cookie-first, so a cookie rides the ambient browser identity even when an
 * Authorization header is also present, and browsers omit `Origin` on some
 * upgrade navigations — exactly what a cross-site page riding the admin
 * session cookie exploits. Cookie-less Bearer/Basic upgrades skip the check.
 * Ping messages are answered here (transport keepalive); every other frame is
 * forwarded to the domain's small, validated request surface (`resync`,
 * `logs.watch`, `logs.unwatch`) alongside the snapshot + event feed.
 */
export class AdminWsTransport {
  private readonly channels = new Map<MuzzleSocket, WsAdminChannel>();

  constructor(private readonly deps: AdminTransportDeps) {}

  async upgrade(req: Request, server: Bun.Server<SocketData>): Promise<Response | undefined> {
    if (req.method !== "GET") {
      return errorJson("Method not allowed.", 405, { allow: "GET" });
    }

    const ip = requestIp(server, req, this.deps.trustProxy);
    const retryAfter = this.deps.auth.rateLimit(ip);
    if (retryAfter !== undefined) {
      return errorJson("Too many failed attempts. Try again in a minute.", 429, {
        "retry-after": String(retryAfter),
      });
    }

    const identity = await this.deps.auth.identityFromRequest(req);
    if (!identity) {
      this.deps.auth.recordFailure(ip);
      return errorJson("Not authenticated.", 401);
    }

    // Strict CSWSH guard (final review C2, PR 2 review B2): ANY request
    // carrying a cookie header must prove a non-empty same-origin Origin —
    // `credentialsFromRequest` checks the cookie FIRST, so a request with
    // both a valid session cookie and a dummy Authorization header
    // authenticates via the ambient cookie (the browser path), not via the
    // header. Keying the guard off "cookie present AND no Authorization"
    // would let exactly that combination bypass the check. Requests without
    // a cookie header (Bearer/Basic tools) skip the check entirely — the same
    // rule `POST /api/approvals/:id/decide` applies. The `?? []` is a runtime
    // backstop for a composition that has not wired the dep yet
    // (mid-integration): it reads as NO allowlist — same-origin only, never
    // weaker — while the required type field still fails the typecheck until
    // the composition root wires `config.corsOrigins`.
    if (
      req.headers.get("cookie") !== null &&
      originAbsentOrCross(req, new URL(req.url), this.deps.corsOrigins ?? [])
    ) {
      return errorJson("Cross-site request blocked.", 403);
    }

    const ctx: AppContext = { kind: "ws", requestId: newRequestId() };
    const upgraded = server.upgrade(req, {
      data: { role: "admin", ctx, user: identity.user },
    });

    return upgraded ? undefined : errorJson("Expected a WebSocket upgrade request.", 400);
  }

  open(ws: MuzzleSocket): void {
    if (ws.data.role !== "admin") return;
    const channel = new WsAdminChannel(ws);
    this.channels.set(ws, channel);
    this.deps.notifications.subscribe(channel);
  }

  message(ws: MuzzleSocket, message: string | Buffer): void {
    const channel = this.channels.get(ws);
    if (!channel) return;
    const payload = parseWsPayload(message);
    if (!payload) return;
    this.deps.notifications.heartbeat(channel);
    if (payload.type === "ping") {
      trySendJson(ws, {
        type: "pong",
        ts: typeof payload.ts === "number" ? payload.ts : null,
        serverTime: new Date().toISOString(),
      });
      return;
    }
    // The domain parses, validates and answers (or silently ignores).
    this.deps.notifications.request(channel, payload);
  }

  pong(ws: MuzzleSocket): void {
    const channel = this.channels.get(ws);
    if (channel) this.deps.notifications.heartbeat(channel);
  }

  close(ws: MuzzleSocket): void {
    const channel = this.channels.get(ws);
    if (!channel) return;
    this.channels.delete(ws);
    this.deps.notifications.unsubscribe(channel);
  }
}
