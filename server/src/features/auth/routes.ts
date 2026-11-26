import { readJsonObject } from "../../core/http/body";
import { errorJson, json } from "../../core/http/response";
import type { Router } from "../../core/http/router";
import { normalizePairingCode, type PairingCodes } from "./pairing";
import { type Auth, requireAdmin } from "./service";
import type { AdminIdentity, LoginResponse, PairingResponse, SessionResponse } from "./types";

export interface AuthRouteDeps {
  auth: Auth;
  pairing: PairingCodes;
  /** Origins allowed to POST cross-origin (MUZZLE_CORS_ORIGIN, e.g. the Vite dev server). */
  corsOrigins: readonly string[];
}

export function registerAuthRoutes(router: Router, deps: AuthRouteDeps): void {
  router.add("/api/auth/login", {
    POST: (req, ctx) => login(req, ctx.ip, deps.auth),
  });

  // Issuing a pairing code is an admin action (the CLI sends Basic). The
  // server banner issues one on startup and rotates it every TTL; `bun run
  // pair` does the same on demand.
  router.add("/api/auth/pair", {
    POST: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const { code, expiresIn } = deps.pairing.issue();
      const body: PairingResponse = { code, expires_in: expiresIn };
      return json(body);
    },
  });

  // Redeeming a code is public, because the code is the credential. The
  // browser path (`/api/auth/pair/redeem`) sets the HttpOnly session cookie;
  // the CLI path (`/api/auth/pair/consume`) returns the bearer token.
  router.add("/api/auth/pair/redeem", {
    POST: async (req, ctx) => {
      const redeemed = await redeemPairingCode(req, ctx.url, ctx.ip, deps);
      if (redeemed instanceof Response) return redeemed;

      const { token, identity } = redeemed;
      return json({ ok: true as const, user: identity.user, expiresAt: identity.expiresAt }, 200, {
        "set-cookie": deps.auth.setSessionCookie(req, token),
      });
    },
  });

  router.add("/api/auth/pair/consume", {
    POST: async (req, ctx) => {
      const redeemed = await redeemPairingCode(req, ctx.url, ctx.ip, deps);
      if (redeemed instanceof Response) return redeemed;

      const { token, identity } = redeemed;
      const response: LoginResponse = {
        token,
        user: identity.user,
        expiresAt: identity.expiresAt,
      };
      return json(response);
    },
  });

  router.add("/api/auth/session", {
    GET: async (req, ctx) => {
      const identity = await requireAdmin(req, deps.auth, ctx.ip);
      const body: SessionResponse = {
        authenticated: true,
        user: identity.user,
        expiresAt: identity.expiresAt,
      };
      return json(body);
    },
  });

  router.add("/api/auth/logout", {
    POST: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const token = deps.auth.sessionTokenFromRequest(req);
      if (token) await deps.auth.deleteSession(token);
      return json({ ok: true }, 200, {
        "set-cookie": deps.auth.clearSessionCookie(req),
      });
    },
  });
}

/**
 * A cross-site page must not be able to redeem a code into the visitor's
 * browser (login CSRF): a public POST is fine without `Origin` (CLI), from
 * this origin, or from an origin the operator allowlisted in
 * MUZZLE_CORS_ORIGIN (that is what lets the Vite dev server on :5173 sign in
 * against a real Muzzle process). Anything else is rejected. Cookie-carrying
 * cross-site mutations are already blocked globally in the composition root.
 */
function crossOrigin(req: Request, url: URL, allowedOrigins: readonly string[]): boolean {
  const origin = req.headers.get("origin");
  if (origin === null) return false;
  if (allowedOrigins.includes(origin)) return false;
  try {
    return new URL(origin).host !== url.host;
  } catch {
    return true;
  }
}

/**
 * Shared redeem pipeline for both public endpoints: origin check, guess
 * budget (429, before any body parsing — a banned client must not make the
 * server read megabytes), format check, single-use consume (401), then a
 * fresh admin session.
 */
async function redeemPairingCode(
  req: Request,
  url: URL,
  ip: string,
  deps: AuthRouteDeps,
): Promise<Response | { token: string; identity: AdminIdentity }> {
  if (crossOrigin(req, url, deps.corsOrigins)) {
    return errorJson("Cross-site request blocked.", 403);
  }

  // Read-only check, moved before body parsing: a rate-limited client gets
  // 429 without the server reading or JSON-parsing its request body.
  const retryAfter = deps.pairing.retryAfter(ip);
  if (retryAfter !== undefined) {
    return errorJson("Too many pairing attempts. Try again in a minute.", 429, {
      "retry-after": String(retryAfter),
    });
  }

  const body = await readJsonObject(req);
  const raw = body.code;
  if (typeof raw !== "string" || raw.length === 0) {
    return errorJson("Pairing code is required.", 400);
  }

  const code = normalizePairingCode(raw);
  if (code === undefined) {
    // Wrong shape, not a guess: rejected without spending the guess budget.
    return errorJson("Pairing code is invalid or expired.", 401);
  }

  if (!deps.pairing.consume(code)) {
    deps.pairing.recordFailure(ip);
    return errorJson("Pairing code is invalid or expired.", 401);
  }

  deps.pairing.clearFailures(ip);
  const { token, identity } = await deps.auth.createSession();
  return { token, identity };
}

/**
 * Exchanges the server password for a session token. Kept for the CLI and
 * mobile/TUI clients; the browser signs in with a pairing code instead.
 */
async function login(req: Request, ip: string, auth: Auth): Promise<Response> {
  const retryAfter = auth.rateLimit(ip);

  if (retryAfter !== undefined) {
    return errorJson("Too many sign-in attempts. Try again in a minute.", 429, {
      "retry-after": String(retryAfter),
    });
  }

  const body = await readJsonObject(req);
  const candidate = body.password;

  if (typeof candidate !== "string" || candidate.length === 0) {
    return errorJson("Password is required.", 400);
  }

  if (candidate.length > 512 || !(await auth.verifyPassword(candidate))) {
    auth.recordFailure(ip);
    return errorJson("Incorrect password.", 401);
  }

  auth.clearFailures(ip);
  const { token, identity } = await auth.createSession();
  const response: LoginResponse = {
    token,
    user: identity.user,
    expiresAt: identity.expiresAt,
  };

  return json(response);
}
