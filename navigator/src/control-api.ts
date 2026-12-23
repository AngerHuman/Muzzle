import { timingSafeEqual } from "node:crypto";
import type { ValidatorClass } from "@muzzle/validator";
import {
  ActDto,
  CloseDto,
  FillSecretDto,
  KillDto,
  NavigateDto,
  OpenSessionDto,
  RevokeStaleDto,
  ScreenshotDto,
  SessionPathDto,
  SnapshotDto,
} from "./dto";
import {
  act,
  closeSession,
  fillSecret,
  getCurrentUrl,
  killAll,
  logLine,
  NavigatorError,
  navigate,
  openSession,
  screenshot,
  sessionCount,
  snapshot,
  UnknownSessionError,
} from "./sessions";

/**
 * Narrow authenticated HTTP control API between the Hub and this navigator.
 * The agent never talks to this port directly and never gets raw
 * CDP/Playwright — only the whitelisted routes below.
 *
 * Every request (including /health) requires "authorization: Bearer <token>"
 * with token === NAVIGATOR_CONTROL_TOKEN. Bodies are validated with the DTOs in
 * ./dto; log lines carry method/path/status only — never bodies, query
 * strings or tokens.
 */

const MAX_BODY_BYTES = 1024 * 1024; // 1 MiB

type GlobalRouteName = "health" | "openSession" | "killAll" | "revokeStale";
type SessionRouteName =
  | "navigate"
  | "snapshot"
  | "act"
  | "fillSecret"
  | "screenshot"
  | "closeSession"
  | "getUrl";
type RouteName = GlobalRouteName | SessionRouteName;

type MatchedRoute =
  | { name: GlobalRouteName; sessionId: null }
  | { name: SessionRouteName; sessionId: string };

const ROUTE_METHODS: Record<RouteName, string> = {
  health: "GET",
  openSession: "POST",
  navigate: "POST",
  snapshot: "POST",
  act: "POST",
  fillSecret: "POST",
  screenshot: "POST",
  closeSession: "POST",
  getUrl: "POST",
  killAll: "POST",
  revokeStale: "POST",
};

const SESSION_ACTION_ROUTES: Record<string, SessionRouteName> = {
  navigate: "navigate",
  snapshot: "snapshot",
  act: "act",
  "fill-secret": "fillSecret",
  screenshot: "screenshot",
  close: "closeSession",
  url: "getUrl",
};

function matchRoute(pathname: string): MatchedRoute | null {
  if (pathname === "/health") return { name: "health", sessionId: null };
  if (pathname === "/sessions") return { name: "openSession", sessionId: null };
  if (pathname === "/admin/kill") return { name: "killAll", sessionId: null };
  if (pathname === "/admin/revoke-stale") return { name: "revokeStale", sessionId: null };
  const match = /^\/sessions\/([^/]+)\/([a-z-]+)$/.exec(pathname);
  if (match === null) return null;
  const rawId = match[1];
  const rawAction = match[2];
  if (rawId === undefined || rawAction === undefined) return null;
  const name = SESSION_ACTION_ROUTES[rawAction];
  if (name === undefined) return null;
  return { name, sessionId: rawId };
}

function json(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function authorize(req: Request, expectedToken: string): boolean {
  const header = req.headers.get("authorization") ?? "";
  const presented = header.startsWith("Bearer ") ? header.slice("Bearer ".length) : "";
  // Handwritten (AGENTS.md documented exception): a constant-time credential
  // comparison is byte-level wire logic, not DTO-shaped structured input.
  const presentedBuf = Buffer.from(presented, "utf8");
  const expectedBuf = Buffer.from(expectedToken, "utf8");
  if (presentedBuf.length !== expectedBuf.length) return false;
  return timingSafeEqual(presentedBuf, expectedBuf);
}

type BodyResult<T> = { ok: true; value: T } | { ok: false; response: Response };

async function readValidatedBody<T>(req: Request, Dto: ValidatorClass<T>): Promise<BodyResult<T>> {
  // Wire framing, not DTO shape (AGENTS.md documented exception): the size cap
  // and JSON decoding happen here, before the DTO sees the value.
  const contentLength = req.headers.get("content-length");
  if (contentLength !== null && Number(contentLength) > MAX_BODY_BYTES) {
    return { ok: false, response: json(413, { error: "payload_too_large" }) };
  }
  // Enforce the size limit WHILE reading the body stream, not
  // after buffering the entire body. A chunked request with no Content-Length
  // (or a lying one) must not be able to exhaust memory before the check fires.
  let text: string;
  if (req.body === null) {
    text = "";
  } else {
    const reader = req.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value !== undefined) {
          total += value.length;
          if (total > MAX_BODY_BYTES) {
            await reader.cancel().catch(() => {});
            return { ok: false, response: json(413, { error: "payload_too_large" }) };
          }
          chunks.push(value);
        }
      }
    } catch {
      return { ok: false, response: json(422, { error: "bad_request" }) };
    }
    // Assemble the chunks into a single string for JSON parsing.
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.length;
    }
    text = new TextDecoder().decode(merged);
  }
  let raw: unknown = {};
  if (text.trim() !== "") {
    try {
      raw = JSON.parse(text);
    } catch {
      return { ok: false, response: json(422, { error: "bad_request" }) };
    }
  }
  const parsed = Dto.validate<T>(raw);
  return parsed.ok
    ? { ok: true, value: parsed.value }
    : { ok: false, response: json(422, { error: "bad_request" }) };
}

function navigatorErrorResponse(err: unknown): Response {
  if (err instanceof UnknownSessionError) {
    return json(404, { error: "unknown_session" });
  }
  if (err instanceof NavigatorError) {
    // NavigatorError messages are sanitized by construction in sessions.ts.
    // The structured code is serialized so the Hub can map by code, not
    // message substring (e.g. screenshot_too_large).
    return json(500, {
      error: err.code ?? "navigator_error",
      message: err.message,
    });
  }
  // Unexpected errors are never echoed: they can embed page content or values.
  return json(500, { error: "navigator_error", message: "internal error" });
}

async function handle(
  req: Request,
  url: URL,
  token: string,
  revokeStale: (hubBootId: string) => Promise<number>,
): Promise<Response> {
  if (!authorize(req, token)) {
    return json(401, { error: "unauthorized" });
  }
  const route = matchRoute(url.pathname);
  if (route === null) {
    return json(404, { error: "not_found" });
  }
  if (req.method !== ROUTE_METHODS[route.name]) {
    return json(405, { error: "method_not_allowed" });
  }
  if (route.sessionId !== null) {
    // A malformed id can never name a live session; SessionPathDto is a
    // non-transforming check, so the raw segment remains the validated value.
    const parsedId = SessionPathDto.validate({ sessionId: route.sessionId });
    if (!parsedId.ok) {
      return json(404, { error: "unknown_session" });
    }
  }

  try {
    switch (route.name) {
      case "health":
        return json(200, { ok: true, sessions: sessionCount(), version: "0.1.0" });
      case "openSession": {
        const body = await readValidatedBody(req, OpenSessionDto);
        if (!body.ok) return body.response;
        await openSession(body.value);
        return json(201, { ok: true, sessionId: body.value.sessionId });
      }
      case "navigate": {
        const body = await readValidatedBody(req, NavigateDto);
        if (!body.ok) return body.response;
        const result = await navigate(route.sessionId, body.value.url);
        return json(200, {
          ok: true,
          url: result.url,
          title: result.title,
          challenge: result.challenge,
        });
      }
      case "snapshot": {
        const body = await readValidatedBody(req, SnapshotDto);
        if (!body.ok) return body.response;
        const result = await snapshot(route.sessionId);
        return json(200, {
          ok: true,
          snapshot: result.snapshot,
          challenge: result.challenge,
        });
      }
      case "act": {
        const body = await readValidatedBody(req, ActDto);
        if (!body.ok) return body.response;
        const result = await act(route.sessionId, body.value);
        return json(200, {
          ok: true,
          url: result.url,
          title: result.title,
          urlChanged: result.urlChanged,
        });
      }
      case "fillSecret": {
        const body = await readValidatedBody(req, FillSecretDto);
        if (!body.ok) return body.response;
        const result = await fillSecret(route.sessionId, body.value);
        return json(200, {
          ok: true,
          filled: result.filled,
          status: result.status,
          ...(result.challenge !== undefined ? { challenge: result.challenge } : {}),
        });
      }
      case "screenshot": {
        const body = await readValidatedBody(req, ScreenshotDto);
        if (!body.ok) return body.response;
        const result = await screenshot(route.sessionId);
        return json(200, {
          ok: true,
          imageBase64: result.imageBase64,
          mimeType: result.mimeType,
        });
      }
      case "getUrl": {
        const body = await readValidatedBody(req, SnapshotDto);
        if (!body.ok) return body.response;
        const url = getCurrentUrl(route.sessionId);
        return json(200, { ok: true, url });
      }
      case "closeSession": {
        const body = await readValidatedBody(req, CloseDto);
        if (!body.ok) return body.response;
        await closeSession(route.sessionId);
        return json(200, { ok: true });
      }
      case "killAll": {
        const body = await readValidatedBody(req, KillDto);
        if (!body.ok) return body.response;
        await killAll();
        return json(200, { ok: true });
      }
      case "revokeStale": {
        // Hub startup after a restart — close every session registered
        // under an older hubBootId (browser sessions + ingress registrations).
        const body = await readValidatedBody(req, RevokeStaleDto);
        if (!body.ok) return body.response;
        const closed = await revokeStale(body.value.hubBootId);
        return json(200, { ok: true, revoked: closed });
      }
    }
  } catch (err) {
    return navigatorErrorResponse(err);
  }
}

export interface ControlApiOptions {
  port: number;
  token: string;
  /**
   * Bind address. The control API must be reachable ONLY from the
   * navigator_net side (the Hub) — never from egress_net peers. Compose pins
   * this to the navigator's static navigator_net address; the default is
   * loopback (local development), so an unconfigured bind can never expose
   * the control channel on a shared network.
   */
  hostname?: string;
  /**
   * TLS key/cert for the control channel. When both are provided, the
   * API serves HTTPS only — plaintext HTTP is rejected. When absent, the API
   * serves plain HTTP (development only; production MUST set these).
   */
  tlsKeyPath?: string;
  tlsCertPath?: string;
  /**
   * Hub-startup stale-session revoke hook. Closes browser sessions AND
   * ingress registrations whose grant hubBootId differs from the given one.
   * Wired by main.ts to sessions.revokeStaleHubSessions +
   * EgressIngress.revokeStaleSessions.
   */
  onRevokeStale?: (hubBootId: string) => Promise<number>;
}

export function startControlApi(options: ControlApiOptions): ReturnType<typeof Bun.serve> {
  if (options.token.length === 0) {
    throw new Error("control token must not be empty");
  }
  // TLS is all-or-nothing — providing only one of key/cert is a
  // misconfiguration and fails closed.
  const hasKey = options.tlsKeyPath !== undefined && options.tlsKeyPath !== "";
  const hasCert = options.tlsCertPath !== undefined && options.tlsCertPath !== "";
  if (hasKey !== hasCert) {
    throw new Error("tlsKeyPath and tlsCertPath must both be set or both be absent");
  }
  const tls =
    hasKey && hasCert
      ? {
          key: Bun.file(options.tlsKeyPath as string),
          cert: Bun.file(options.tlsCertPath as string),
        }
      : undefined;
  return Bun.serve({
    port: options.port,
    hostname: options.hostname ?? "127.0.0.1",
    // Max Bun idleTimeout (255s) — the 10s default would kill long ops
    // (browser open up to 120s, screenshot 60s) mid-flight.
    idleTimeout: 255,
    ...(tls !== undefined ? { tls } : {}),
    async fetch(req) {
      const started = performance.now();
      const url = new URL(req.url);
      let response: Response;
      try {
        response = await handle(req, url, options.token, options.onRevokeStale ?? (async () => 0));
      } catch {
        // Never echo unexpected errors: they can embed page content or values.
        response = json(500, { error: "navigator_error", message: "internal error" });
      }
      // One structured line per request; path only, never query or bodies.
      logLine({
        event: "http",
        method: req.method,
        path: url.pathname,
        status: response.status,
        ms: Math.round(performance.now() - started),
      });
      return response;
    },
  });
}
