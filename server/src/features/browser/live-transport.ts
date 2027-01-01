/**
 * HITP Phase 1 PR 4: the operator live-view WebSocket transport
 * (`GET /ws/browser/sessions/:sessionId/live`).
 *
 * Mirrors AdminWsTransport's session-bound lifecycle (plan §I adaptation):
 * the upgrade verifies the admin identity via
 * `auth.identityAndTokenHashFromRequest`, enforces the strict CSWSH Origin
 * guard when a cookie is present (credentials are read cookie-first, so ANY
 * cookie-carrying upgrade must prove a non-empty same-origin Origin before
 * the socket is hijacked), honors trusted-proxy forwarded headers, binds the
 * channel to the authenticating session's token HASH (never the raw token)
 * and expiry, subscribes `auth.onSessionRevoked`, re-checks expiry on every
 * frame/pong and sweeps expired sessions on the heartbeat interval. Close
 * codes: 4401 `session_revoked`/`session_expired` for the admin-session
 * lifecycle, 4001 for auth/ticket failure or the 5 s auth-frame timeout,
 * 4002 for the subscriber cap, 4004 when the browser session itself ends —
 * all LOCAL browser-live constants, deliberately NOT `@muzzle/wire`
 * WIRE_CLOSE_CODES.
 *
 * The ticket never rides the URL: the upgrade authenticates the admin
 * session only; the single-use live-view ticket must arrive as the FIRST
 * JSON frame (`{ type: "auth", ticket, leaseId? }`) within 5 seconds,
 * otherwise the socket closes 4001. The ticket is consumed atomically
 * (bound to this socket's browser session id + operator identity) and the
 * relay then decides the role (controller with a matching live lease, viewer
 * otherwise) and answers `auth_ok`.
 *
 * After auth, the JSON text control plane is: `frame_ack` (credit return),
 * `visibility` (hidden flag) and `input` (operator input, OperatorInputDto-
 * validated). Binary frames from the client are ignored — pixels flow
 * Hub→client only. Every frame DTO is a @muzzle/validator class (AGENTS.md);
 * unknown frame types are ignored so old and new clients coexist.
 */

import { OperatorInputDto } from "@muzzle/protocol/browser-dto";
import {
  CoerceNumber,
  IsBoolean,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Type,
  ValidateNested,
  Validator,
} from "@muzzle/validator";
import { type AppContext, newRequestId } from "../../core/context";
import { requestIp } from "../../core/http/body";
import { originAbsentOrCross } from "../../core/http/origin";
import { errorJson } from "../../core/http/response";
import { closeSocket, parseWsPayload, trySendJson } from "../../core/ws";
import type { Auth } from "../auth";
import type { SocketData, WsRoleHandler } from "../hub";
import {
  BrowserLiveRelay,
  LIVE_WS_CLOSE_AUTH_FAILED,
  LIVE_WS_CLOSE_SESSION_CLOSED,
  LIVE_WS_CLOSE_SESSION_LIFECYCLE,
  LIVE_WS_CLOSE_SUBSCRIBER_CAP,
  type LiveSubscriber,
} from "./live-relay";
import { SessionIdPathDto } from "./navigator-dto";
import type { BrowserService } from "./service";
import {
  authorizeSessionAccess,
  LEASE_ID_MESSAGE,
  LEASE_ID_RE,
  LIVE_TICKET_MESSAGE,
  LIVE_TICKET_RE,
  type LiveTicketStore,
} from "./takeover-auth";

type MuzzleSocket = Bun.ServerWebSocket<SocketData>;

/** The auth frame must arrive within 5 s of the upgrade (plan §C.3). */
export const LIVE_WS_AUTH_TIMEOUT_MS = 5_000;

// --- control-frame DTOs (structured input — @muzzle/validator, AGENTS.md) ---

const FRAME_TYPE_MESSAGE = "type must be the frame's discriminator string";

class LiveAuthFrameDto extends Validator {
  @IsIn(["auth"], FRAME_TYPE_MESSAGE)
  @IsString(FRAME_TYPE_MESSAGE)
  type: "auth";

  @Matches(LIVE_TICKET_RE, LIVE_TICKET_MESSAGE)
  @IsString(LIVE_TICKET_MESSAGE)
  ticket: string;

  @Matches(LEASE_ID_RE, LEASE_ID_MESSAGE)
  @IsString(LEASE_ID_MESSAGE)
  @IsOptional()
  leaseId?: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

class LiveFrameAckDto extends Validator {
  @IsIn(["frame_ack"], FRAME_TYPE_MESSAGE)
  @IsString(FRAME_TYPE_MESSAGE)
  type: "frame_ack";

  @Max(0xffffffff, "seq must be an uint32 frame sequence")
  @Min(0, "seq must be an uint32 frame sequence")
  @IsInt("seq must be an uint32 frame sequence")
  @CoerceNumber()
  seq: number;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

class LiveVisibilityDto extends Validator {
  @IsIn(["visibility"], FRAME_TYPE_MESSAGE)
  @IsString(FRAME_TYPE_MESSAGE)
  type: "visibility";

  @IsBoolean("hidden must be a boolean")
  hidden: boolean;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

class LiveInputFrameDto extends Validator {
  @IsIn(["input"], FRAME_TYPE_MESSAGE)
  @IsString(FRAME_TYPE_MESSAGE)
  type: "input";

  @Matches(LEASE_ID_RE, LEASE_ID_MESSAGE)
  @IsString(LEASE_ID_MESSAGE)
  leaseId: string;

  @ValidateNested({ unknownKeys: "reject" })
  @Type(() => OperatorInputDto)
  event: OperatorInputDto;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** The Bun-socket side of one live subscriber; the relay sees only the port. */
class WsLiveSubscriber implements LiveSubscriber {
  constructor(
    private readonly ws: MuzzleSocket,
    readonly id: string,
    readonly operator: string,
  ) {}

  sendJson(payload: unknown): boolean {
    return trySendJson(this.ws, payload);
  }

  sendBinary(frame: Uint8Array): boolean {
    // The same accepted/backpressure semantics as core/ws trySendText: -1
    // means Bun applied backpressure (the socket is alive and draining),
    // which is NOT a failed send.
    try {
      const accepted = this.ws.send(frame);
      if (typeof accepted === "number") {
        return accepted === -1 || accepted === frame.byteLength;
      }
      return accepted === true;
    } catch {
      return false;
    }
  }

  close(code: number, reason: string): void {
    closeSocket(this.ws, code, reason);
  }
}

interface LiveChannelState {
  subscriberId: string;
  phase: "pending" | "authed";
  authTimer: NodeJS.Timeout | null;
  /** SHA-256 of the authenticating session token; undefined for Basic. */
  sessionTokenHash: string | undefined;
  /** Epoch ms expiry of the authenticating session; undefined for Basic. */
  sessionExpiresAtMs: number | undefined;
  browserSessionId: string;
  operator: string;
}

export interface BrowserLiveTransportDeps {
  auth: Auth;
  service: BrowserService;
  relay: BrowserLiveRelay;
  tickets: LiveTicketStore;
  /**
   * The allowlisted origins (`MUZZLE_CORS_ORIGIN`) the strict CSWSH guard
   * honors next to the request's own host (wired from `config.corsOrigins`).
   */
  corsOrigins: readonly string[];
  /** Trusted reverse proxies (`MUZZLE_TRUST_PROXY`). */
  trustProxy: readonly string[];
  /** Auth-frame timeout override (tests); defaults to LIVE_WS_AUTH_TIMEOUT_MS. */
  authTimeoutMs?: number;
  /** Clock override (tests). */
  now?: () => number;
}

/**
 * The browser-live WS transport: the upgrade gate plus the per-socket
 * control plane. Implements the hub's generic `WsRoleHandler` port for
 * `browser_live` sockets; the composition root passes it to
 * `createHubWsHandler` and routes the upgrade path here.
 */
export class BrowserLiveWsTransport implements WsRoleHandler {
  private readonly channels = new Map<MuzzleSocket, LiveChannelState>();
  private readonly authTimeoutMs: number;
  private readonly now: () => number;

  constructor(private readonly deps: BrowserLiveTransportDeps) {
    this.authTimeoutMs = deps.authTimeoutMs ?? LIVE_WS_AUTH_TIMEOUT_MS;
    this.now = deps.now ?? (() => Date.now());
    // Logout / explicit session delete closes every channel bound to the
    // revoked token hash (the same rule the admin transport applies).
    this.deps.auth.onSessionRevoked((tokenHash) => {
      for (const [ws, channel] of this.channels) {
        if (channel.sessionTokenHash === tokenHash) {
          this.closeChannel(ws, channel, LIVE_WS_CLOSE_SESSION_LIFECYCLE, "session_revoked");
        }
      }
    });
  }

  /**
   * The upgrade gate for `GET /ws/browser/sessions/:sessionId/live`. A bad
   * identity answers HTTP 401 before the upgrade (an interactive browser
   * reads HTTP statuses); a cookie-carrying upgrade must additionally prove
   * a non-empty same-origin Origin (the strict CSWSH guard); the session
   * access seam and the live-session check answer 403/404. The ticket is
   * NOT checked here — it arrives in the first frame.
   */
  async upgrade(
    req: Request,
    server: Bun.Server<SocketData>,
    sessionId: string,
  ): Promise<Response | undefined> {
    if (req.method !== "GET") {
      return errorJson("Method not allowed.", 405, { allow: "GET" });
    }
    // A malformed id can never name a live session — 404, never a dial.
    const parsedPath = SessionIdPathDto.validate({ sessionId });
    if (!parsedPath.ok) {
      return errorJson("Not found.", 404);
    }
    const ip = requestIp(server, req, this.deps.trustProxy);
    const retryAfter = this.deps.auth.rateLimit(ip);
    if (retryAfter !== undefined) {
      return errorJson("Too many failed attempts. Try again in a minute.", 429, {
        "retry-after": String(retryAfter),
      });
    }
    const resolved = await this.deps.auth.identityAndTokenHashFromRequest(req);
    if (!resolved) {
      this.deps.auth.recordFailure(ip);
      return errorJson("Not authenticated.", 401);
    }
    const { identity, tokenHash } = resolved;
    // Strict CSWSH guard: ANY upgrade carrying a cookie header must prove a
    // non-empty same-origin Origin BEFORE the socket is hijacked (credentials
    // are read cookie-first). Cookie-less Bearer/Basic upgrades skip it.
    if (
      req.headers.get("cookie") !== null &&
      originAbsentOrCross(req, new URL(req.url), this.deps.corsOrigins)
    ) {
      return errorJson("Cross-site request blocked.", 403);
    }
    const access = authorizeSessionAccess(identity.user, sessionId);
    if (!access.allow) {
      return errorJson("Not authorized for this browser session.", 403);
    }
    if (!this.deps.service.isSessionActive(sessionId)) {
      return errorJson("Not found.", 404);
    }
    const ctx: AppContext = { kind: "ws", requestId: newRequestId() };
    const upgraded = server.upgrade(req, {
      data: {
        role: "browser_live",
        ctx,
        user: identity.user,
        // Bind the channel to the session lifecycle only when a session token
        // authenticated (cookie/bearer); Basic presents no session.
        ...(tokenHash !== undefined
          ? { sessionTokenHash: tokenHash, sessionExpiresAt: identity.expiresAt }
          : {}),
        browserSessionId: sessionId,
        // The stable operator identity string (the SessionUser name) the
        // ticket store and the takeover lease bind to.
        operator: identity.user.name,
      },
    });
    return upgraded ? undefined : errorJson("Expected a WebSocket upgrade request.", 400);
  }

  open(ws: MuzzleSocket): void {
    if (ws.data.role !== "browser_live") return;
    const expiresAtMs =
      ws.data.sessionExpiresAt === undefined ? undefined : Date.parse(ws.data.sessionExpiresAt);
    const channel: LiveChannelState = {
      subscriberId: crypto.randomUUID(),
      phase: "pending",
      authTimer: null,
      sessionTokenHash: ws.data.sessionTokenHash,
      sessionExpiresAtMs:
        expiresAtMs !== undefined && !Number.isNaN(expiresAtMs) ? expiresAtMs : undefined,
      browserSessionId: ws.data.browserSessionId,
      operator: ws.data.operator,
    };
    this.channels.set(ws, channel);
    // The auth frame must arrive within the timeout, else 4001.
    const timer = setTimeout(() => {
      const current = this.channels.get(ws);
      if (current !== undefined && current.phase === "pending") {
        this.closeChannel(ws, current, LIVE_WS_CLOSE_AUTH_FAILED, "auth_timeout");
      }
    }, this.authTimeoutMs);
    timer.unref?.();
    channel.authTimer = timer;
  }

  message(ws: MuzzleSocket, message: string | Buffer): void {
    const channel = this.channels.get(ws);
    if (!channel) return;
    // Re-check the session on every frame: an expired session closes the
    // channel instead of being served one more frame.
    if (this.closeIfExpired(ws, channel)) return;
    // The control plane is JSON text only; client binary frames are ignored.
    if (typeof message !== "string") return;
    const payload = parseWsPayload(message);
    if (!payload) return;
    if (channel.phase === "pending") {
      this.handleAuthFrame(ws, channel, payload);
      return;
    }
    this.handleControlFrame(ws, channel, payload);
  }

  pong(ws: MuzzleSocket): void {
    const channel = this.channels.get(ws);
    if (!channel) return;
    if (this.closeIfExpired(ws, channel)) return;
  }

  close(ws: MuzzleSocket): void {
    const channel = this.channels.get(ws);
    if (!channel) return;
    this.channels.delete(ws);
    if (channel.authTimer !== null) clearTimeout(channel.authTimer);
    if (channel.phase === "authed") {
      this.deps.relay.unsubscribe(channel.browserSessionId, channel.subscriberId);
    }
  }

  /**
   * Heartbeat sweep (armed by the composition root on the heartbeat
   * interval): closes every channel whose admin session expired. Returns the
   * number of channels closed.
   */
  sweepExpiredSessions(now = this.now()): number {
    let closed = 0;
    for (const [ws, channel] of this.channels) {
      if (this.isExpired(channel, now)) {
        this.closeChannel(ws, channel, LIVE_WS_CLOSE_SESSION_LIFECYCLE, "session_expired");
        closed += 1;
      }
    }
    return closed;
  }

  /** Shutdown: closes every live channel (the relay is stopped separately). */
  stop(): void {
    for (const [ws, channel] of [...this.channels]) {
      this.closeChannel(ws, channel, 1001, "server_shutdown");
    }
  }

  // -------------------------------------------------------------------------
  // Frame handling
  // -------------------------------------------------------------------------

  private handleAuthFrame(
    ws: MuzzleSocket,
    channel: LiveChannelState,
    payload: Record<string, unknown>,
  ): void {
    const parsed = LiveAuthFrameDto.validate(payload);
    if (!parsed.ok) {
      this.closeChannel(ws, channel, LIVE_WS_CLOSE_AUTH_FAILED, "auth_failed");
      return;
    }
    const { ticket, leaseId } = parsed.value;
    // Atomic consume-once, bound to this socket's browser session and
    // operator. Wrong session/operator, expired, replayed and unknown
    // tickets all fail identically — and the ticket is never logged.
    if (!this.deps.tickets.consume(ticket, channel.browserSessionId, channel.operator)) {
      this.closeChannel(ws, channel, LIVE_WS_CLOSE_AUTH_FAILED, "auth_failed");
      return;
    }
    const subscriber = new WsLiveSubscriber(ws, channel.subscriberId, channel.operator);
    const result = this.deps.relay.subscribe(channel.browserSessionId, subscriber, {
      ...(leaseId !== undefined ? { leaseId } : {}),
    });
    if (!result.ok) {
      this.closeChannel(
        ws,
        channel,
        result.code === "subscriber_cap"
          ? LIVE_WS_CLOSE_SUBSCRIBER_CAP
          : LIVE_WS_CLOSE_SESSION_CLOSED,
        result.code,
      );
      return;
    }
    if (channel.authTimer !== null) {
      clearTimeout(channel.authTimer);
      channel.authTimer = null;
    }
    channel.phase = "authed";
    trySendJson(ws, {
      type: "auth_ok",
      role: result.role,
      takeover: result.takeover,
      viewport: result.viewport,
    });
  }

  private handleControlFrame(
    ws: MuzzleSocket,
    channel: LiveChannelState,
    payload: Record<string, unknown>,
  ): void {
    const type = payload.type;
    if (type === "frame_ack") {
      const parsed = LiveFrameAckDto.validate(payload);
      if (!parsed.ok) return;
      this.deps.relay.ack(channel.browserSessionId, channel.subscriberId, parsed.value.seq);
      return;
    }
    if (type === "visibility") {
      const parsed = LiveVisibilityDto.validate(payload);
      if (!parsed.ok) return;
      this.deps.relay.setHidden(
        channel.browserSessionId,
        channel.subscriberId,
        parsed.value.hidden,
      );
      return;
    }
    if (type === "input") {
      const parsed = LiveInputFrameDto.validate(payload);
      if (!parsed.ok) {
        trySendJson(ws, {
          type: "error",
          code: "bad_request",
          message: "Malformed input frame.",
        });
        return;
      }
      this.deps.relay.input(
        channel.browserSessionId,
        channel.subscriberId,
        parsed.value.leaseId,
        parsed.value.event,
      );
      return;
    }
    // Unknown types are ignored (old and new clients coexist), the same
    // deny-by-default silence the admin request surface applies.
  }

  // -------------------------------------------------------------------------
  // Session lifecycle
  // -------------------------------------------------------------------------

  private isExpired(channel: LiveChannelState, now: number): boolean {
    return channel.sessionExpiresAtMs !== undefined && channel.sessionExpiresAtMs <= now;
  }

  /** Closes the channel when its session expired; returns true when closed. */
  private closeIfExpired(ws: MuzzleSocket, channel: LiveChannelState, now = this.now()): boolean {
    if (!this.isExpired(channel, now)) return false;
    this.closeChannel(ws, channel, LIVE_WS_CLOSE_SESSION_LIFECYCLE, "session_expired");
    return true;
  }

  private closeChannel(
    ws: MuzzleSocket,
    channel: LiveChannelState,
    code: number,
    reason: string,
  ): void {
    if (!this.channels.has(ws)) return;
    this.channels.delete(ws);
    if (channel.authTimer !== null) {
      clearTimeout(channel.authTimer);
      channel.authTimer = null;
    }
    if (channel.phase === "authed") {
      this.deps.relay.unsubscribe(channel.browserSessionId, channel.subscriberId);
    }
    closeSocket(ws, code, reason);
  }
}
