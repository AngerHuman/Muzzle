import { readJsonObject } from "../../core/http/body";
import { errorJson, json } from "../../core/http/response";
import type { Router } from "../../core/http/router";
import type { PairingCodes } from "./pairing";
import { type Auth, requireAdmin } from "./service";
import type { LoginResponse, PairingResponse, SessionResponse } from "./types";

export interface AuthRouteDeps {
  auth: Auth;
  pairing: PairingCodes;
}

export function registerAuthRoutes(router: Router, deps: AuthRouteDeps): void {
  router.add("/api/auth/login", {
    POST: (req, ctx) => login(req, ctx.ip, deps.auth),
  });

  // Pairing links are the browser's only way in. Issuing one is an admin
  // action (the CLI sends Basic); redeeming one is public, because the code is
  // the credential.
  router.add("/api/auth/pair", {
    POST: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const { code, expiresIn } = deps.pairing.issue();
      const body: PairingResponse = { code, expires_in: expiresIn };
      return json(body);
    },
  });

  router.add("/api/auth/pair/consume", {
    POST: async (req) => {
      const body = await readJsonObject(req);
      const code = body.code;

      if (typeof code !== "string" || code.length === 0) {
        return errorJson("Pairing code is required.", 400);
      }
      if (code.length > 256 || !deps.pairing.consume(code)) {
        return errorJson("Pairing link is invalid or expired.", 401);
      }

      const { token, identity } = await deps.auth.createSession();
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
 * Exchanges the server password for a session token. Kept for the CLI and
 * mobile/TUI clients; the browser signs in with a pairing link instead.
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
