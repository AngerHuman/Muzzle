import { readJsonObject } from "../../core/http/body";
import { errorJson, json } from "../../core/http/response";
import type { Router } from "../../core/http/router";
import { type Auth, requireAdmin } from "./service";
import type { LoginResponse, SessionResponse } from "./types";

export interface AuthRouteDeps {
  auth: Auth;
}

export function registerAuthRoutes(router: Router, deps: AuthRouteDeps): void {
  router.add("/api/auth/login", {
    POST: (req, ctx) => login(req, ctx.ip, deps.auth),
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
      return json({ ok: true });
    },
  });
}

/**
 * Exchanges the server password for a session token. The response carries no
 * cookie: a browser session is the caller's to build (the web BFF encrypts the
 * token into its own cookie), and a CLI just sends it back as a Bearer.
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
