import { IsNotEmpty, IsString, Validator, type ValidatorClass } from "@muzzle/validator";
import { readJsonObject } from "../../core/http/body";
import { crossOrigin, isJsonContentType, originAbsentOrCross } from "../../core/http/origin";
import { errorJson, json } from "../../core/http/response";
import type { Router } from "../../core/http/router";
import { normalizePairingCode, type PairingCodes } from "./pairing";
import { type Auth, credentialsFromRequest, withAdmin } from "./service";
import type { AdminIdentity, LoginResponse, PairingResponse, SessionResponse } from "./types";

export interface AuthRouteDeps {
  auth: Auth;
  pairing: PairingCodes;
  /** Origins allowed to POST cross-origin (MUZZLE_CORS_ORIGIN, e.g. the Vite dev server). */
  corsOrigins: readonly string[];
}

/** Both public credential bodies: one non-empty string field, else a 400. */
class PairingCodeBodyDto extends Validator {
  @IsNotEmpty("Pairing code is required.")
  @IsString("Pairing code is required.")
  code: string;
}

class PasswordBodyDto extends Validator {
  @IsNotEmpty("Password is required.")
  @IsString("Password is required.")
  password: string;
}

/** Longer passwords are not hashed at all — the 401 is immediate. */
const MAX_PASSWORD_CHARS = 512;

/**
 * A rejected credential body is a 400 with the field's own message, not the
 * 422 the REST resources answer: the caller has not selected a resource yet.
 */
function readCredentialBody<T>(
  Dto: ValidatorClass<T>,
  body: Record<string, unknown>,
): T | Response {
  const result = Dto.validate<T>(body);
  if (result.ok) return result.value;
  return errorJson(result.issues[0]?.message ?? "Invalid request body.", 400);
}

export function registerAuthRoutes(router: Router, deps: AuthRouteDeps): void {
  router.add("/api/auth/login", {
    POST: (req, ctx) => login(req, ctx.ip, deps.auth),
  });

  // Issuing a pairing code is an admin action (the CLI sends Basic). The
  // server banner issues one on startup and rotates it every TTL; `bun run
  // pair` does the same on demand.
  router.add("/api/auth/pair", {
    POST: withAdmin(deps.auth, (_req) => {
      const { code, expiresIn } = deps.pairing.issue();
      const body: PairingResponse = { code, expires_in: expiresIn };
      return json(body);
    }),
  });

  // Redeeming a code is public, because the code is the credential. The
  // browser path (`/api/auth/pair/redeem`) sets the HttpOnly session cookie
  // and therefore runs the STRICT CSRF guard (a non-empty same-origin Origin
  // plus a JSON Content-Type — 0.10.5 RC-1): a cross-site page must not
  // redeem a code into the visitor's browser. The CLI path
  // (`/api/auth/pair/consume`) returns the bearer token and keeps the lenient
  // origin check — no ambient cookie rides it.
  router.add("/api/auth/pair/redeem", {
    POST: async (req, ctx) => {
      const redeemed = await redeemPairingCode(req, ctx.url, ctx.ip, deps, true);
      if (redeemed instanceof Response) return redeemed;

      const { token, identity } = redeemed;
      return json({ ok: true as const, user: identity.user, expiresAt: identity.expiresAt }, 200, {
        "set-cookie": deps.auth.setSessionCookie(req, token),
      });
    },
  });

  router.add("/api/auth/pair/consume", {
    POST: async (req, ctx) => {
      const redeemed = await redeemPairingCode(req, ctx.url, ctx.ip, deps, false);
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
    GET: withAdmin(deps.auth, (_req, _ctx, identity) => {
      const body: SessionResponse = {
        authenticated: true,
        user: identity.user,
        expiresAt: identity.expiresAt,
      };
      return json(body);
    }),
  });

  router.add("/api/auth/logout", {
    POST: withAdmin(deps.auth, async (req) => {
      // Revoke EVERY presented session credential (cookie + bearer), not just
      // the first one: a request carrying several tokens must not leave a
      // live session behind (0.10.5 RC-1). Basic auth presents no session.
      for (const credential of credentialsFromRequest(req)) {
        if (credential.kind !== "basic") await deps.auth.deleteSession(credential.token);
      }
      return json({ ok: true }, 200, {
        "set-cookie": deps.auth.clearSessionCookies(req),
      });
    }),
  });
}

/**
 * Shared redeem pipeline for both public endpoints: origin check (login CSRF —
 * a cross-site page must not redeem a code into the visitor's browser; the
 * cookie-setting redeem path runs the STRICT guard, the token-returning
 * consume path the lenient one), guess budget (429, before any body parsing —
 * a banned client must not make the server read megabytes), format check,
 * single-use consume (401), then a fresh admin session.
 */
async function redeemPairingCode(
  req: Request,
  url: URL,
  ip: string,
  deps: AuthRouteDeps,
  strict: boolean,
): Promise<Response | { token: string; identity: AdminIdentity }> {
  const blocked = strict
    ? originAbsentOrCross(req, url, deps.corsOrigins)
    : crossOrigin(req, url, deps.corsOrigins);
  if (blocked) {
    return errorJson("Cross-site request blocked.", 403);
  }
  // The strict (cookie-setting) path also requires a JSON Content-Type: a
  // cross-site HTML form can only send form/text/multipart types, so this
  // closes the form-post CSRF shape even before the body is read.
  if (strict && !isJsonContentType(req)) {
    return errorJson("Expected a JSON request body.", 400);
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
  const parsed = readCredentialBody(PairingCodeBodyDto, body);
  if (parsed instanceof Response) return parsed;

  const code = normalizePairingCode(parsed.code);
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
 * Failures budget in the `auth_login` domain only (0.10.5 RC-1): a password
 * guesser must not burn the admin API, pairing or mTLS budgets of its IP.
 */
async function login(req: Request, ip: string, auth: Auth): Promise<Response> {
  const retryAfter = auth.rateLimit(ip, "auth_login");

  if (retryAfter !== undefined) {
    return errorJson("Too many sign-in attempts. Try again in a minute.", 429, {
      "retry-after": String(retryAfter),
    });
  }

  const body = await readJsonObject(req);
  const parsed = readCredentialBody(PasswordBodyDto, body);
  if (parsed instanceof Response) return parsed;

  const candidate = parsed.password;

  if (candidate.length > MAX_PASSWORD_CHARS || !(await auth.verifyPassword(candidate))) {
    auth.recordFailure(ip, "auth_login");
    return errorJson("Incorrect password.", 401);
  }

  auth.clearFailures(ip, "auth_login");
  const { token, identity } = await auth.createSession();
  const response: LoginResponse = {
    token,
    user: identity.user,
    expiresAt: identity.expiresAt,
  };

  return json(response);
}
