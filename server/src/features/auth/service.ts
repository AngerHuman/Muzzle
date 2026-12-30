import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import { clearCookie, cookieName, readCookie, serializeCookie } from "../../core/cookies";
import { constantTimeEqual, randomToken, sha256Hex } from "../../core/crypto";
import { HttpError } from "../../core/errors";
import { readBearerToken } from "../../core/http/headers";
import type { RouteContext, RouteHandler } from "../../core/http/router";
import {
  DEFAULT_RATE_LIMIT_CONFIGS,
  type RateLimitDomain,
  RateLimiterRegistry,
} from "../../core/ratelimit";
import {
  deleteAdminSession,
  deleteExpiredAdminSessions,
  findAdminSession,
  insertAdminSession,
} from "./repository";
import type { AdminIdentity, SessionUser } from "./types";

/**
 * Long-lived device sessions: the console belongs to one operator's device,
 * and re-pairing it every visit buys nothing — the cookie is HttpOnly, the
 * token is hashed at rest, and logout/revocation stays immediate. 30 days
 * matches the familiar "remember me" window; shorten it if the gateway is
 * ever exposed beyond LAN/Tailscale.
 */
export const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
export const SESSION_TTL_SECONDS = SESSION_TTL_MS / 1000;

/** The browser's session cookie. Its value is the bearer token itself. */
export const SESSION_COOKIE = "muzzle_session";

function parseBasic(header: string | null): { username: string; password: string } | undefined {
  if (!header) return undefined;
  const match = /^Basic\s+(.+)$/i.exec(header.trim());
  if (!match?.[1]) return undefined;

  let decoded: string;
  try {
    decoded = Buffer.from(match[1], "base64").toString("utf8");
  } catch {
    return undefined;
  }

  const separator = decoded.indexOf(":");
  if (separator === -1) return undefined;

  return {
    username: decoded.slice(0, separator),
    password: decoded.slice(separator + 1),
  };
}

/**
 * The bearer credential of the Authorization header. 0.10.12 (DRY-09): the
 * parse is the shared core/http/headers readBearerToken; this adapter only
 * maps its null to the undefined this feature's credential list expects.
 */
function parseBearer(header: string | null): string | undefined {
  return readBearerToken(header) ?? undefined;
}

/**
 * The transport of an admin identity, in precedence order: the browser
 * session cookie, then a bearer session token, then HTTP Basic (tools).
 */
export type AdminCredential =
  | { kind: "cookie"; token: string; value: string }
  | { kind: "bearer"; token: string }
  | { kind: "basic"; username: string; password: string };

export function credentialsFromRequest(req: Request): AdminCredential[] {
  const credentials: AdminCredential[] = [];

  const cookie = readCookie(req, SESSION_COOKIE);
  if (cookie) credentials.push({ kind: "cookie", token: cookie, value: cookie });

  const header = req.headers.get("authorization");
  const token = parseBearer(header);
  if (token) credentials.push({ kind: "bearer", token });

  const basic = parseBasic(header);
  if (basic) credentials.push({ kind: "basic", ...basic });

  return credentials;
}

export function credentialFromRequest(req: Request): AdminCredential | undefined {
  return credentialsFromRequest(req)[0];
}

export class Auth {
  readonly user: SessionUser;
  /** Session-revocation listeners (the admin WS transport ties channels to sessions). */
  private readonly revocationListeners = new Set<(tokenHash: string) => void>();

  constructor(
    private readonly db: Database,
    private readonly config: ServerConfig,
    /**
     * The shared rate-limit registry (0.10.5 RC-1 domain separation). Direct
     * constructions (tests) get a private registry with the default budgets;
     * the composition root passes the shared, periodically swept one.
     */
    private readonly rateLimits: RateLimiterRegistry = new RateLimiterRegistry(
      DEFAULT_RATE_LIMIT_CONFIGS,
    ),
  ) {
    this.user = { name: config.username, role: "Administrator" };
    this.purgeExpired();
  }

  /**
   * Subscribes to session revocations (logout, explicit delete). The listener
   * receives the SHA-256 hash of the revoked token — never the token itself.
   * Returns an unsubscribe function.
   */
  onSessionRevoked(listener: (tokenHash: string) => void): () => void {
    this.revocationListeners.add(listener);
    return () => {
      this.revocationListeners.delete(listener);
    };
  }

  async verifyPassword(candidate: string): Promise<boolean> {
    return constantTimeEqual(candidate, this.config.password);
  }

  /**
   * Seconds until the IP may try again in the given domain; `undefined` when
   * the budget allows it. Domains are independent (0.10.5 RC-1): the default
   * is the admin API budget; the login route, pairing and the mTLS transport
   * pass their own domain explicitly.
   */
  rateLimit(
    ip: string,
    domain: RateLimitDomain = "admin_api_auth",
    now = Date.now(),
  ): number | undefined {
    return this.rateLimits.retryAfter(domain, ip, now);
  }

  recordFailure(ip: string, domain: RateLimitDomain = "admin_api_auth", now = Date.now()): void {
    this.rateLimits.recordFailure(domain, ip, now);
  }

  clearFailures(ip: string, domain: RateLimitDomain = "admin_api_auth"): void {
    this.rateLimits.clearFailures(domain, ip);
  }

  hashToken(token: string): Promise<string> {
    return sha256Hex(token);
  }

  async createSession(): Promise<{ token: string; identity: AdminIdentity }> {
    this.purgeExpired();
    const token = randomToken(32);
    const tokenHash = await this.hashToken(token);
    const createdAt = new Date();
    const expiresAt = new Date(createdAt.getTime() + SESSION_TTL_MS);

    insertAdminSession(this.db, {
      token_hash: tokenHash,
      user_name: this.user.name,
      role: this.user.role,
      created_at: createdAt.toISOString(),
      expires_at: expiresAt.toISOString(),
    });

    return {
      token,
      identity: { user: { ...this.user }, expiresAt: expiresAt.toISOString() },
    };
  }

  async sessionFromToken(token: string): Promise<AdminIdentity | undefined> {
    const tokenHash = await this.hashToken(token);
    const row = findAdminSession(this.db, tokenHash);

    if (!row) return undefined;

    if (row.expires_at <= new Date().toISOString()) {
      deleteAdminSession(this.db, tokenHash);
      return undefined;
    }

    return {
      user: { name: row.user_name, role: row.role },
      expiresAt: row.expires_at,
    };
  }

  async deleteSession(token: string): Promise<void> {
    const tokenHash = await this.hashToken(token);
    deleteAdminSession(this.db, tokenHash);
    // Publish the revocation so long-lived channels bound to this session
    // (the admin WS transport) close immediately instead of streaming events
    // to a logged-out operator.
    for (const listener of this.revocationListeners) listener(tokenHash);
  }

  async sessionFromRequest(req: Request): Promise<AdminIdentity | undefined> {
    const token = readCookie(req, SESSION_COOKIE);
    return token ? this.sessionFromToken(token) : undefined;
  }

  async authenticateCredentials(
    username: string,
    password: string,
  ): Promise<AdminIdentity | undefined> {
    const [usernameOk, passwordOk] = await Promise.all([
      constantTimeEqual(username, this.config.username),
      constantTimeEqual(password, this.config.password),
    ]);

    if (!usernameOk || !passwordOk) return undefined;

    return {
      user: { ...this.user },
      expiresAt: new Date(Date.now() + SESSION_TTL_MS).toISOString(),
    };
  }

  /** Resolves a session cookie, a Bearer session token or Basic credentials. */
  async identityFromRequest(req: Request): Promise<AdminIdentity | undefined> {
    return (await this.identityAndTokenHashFromRequest(req))?.identity;
  }

  /**
   * Like `identityFromRequest`, but also returns the SHA-256 hash of the
   * session token that authenticated (cookie or bearer; Basic presents no
   * session token, so the hash is undefined). Long-lived consumers (the admin
   * WS transport) use the hash to bind the channel to the session lifecycle
   * without ever holding the raw token.
   */
  async identityAndTokenHashFromRequest(
    req: Request,
  ): Promise<{ identity: AdminIdentity; tokenHash: string | undefined } | undefined> {
    for (const credential of credentialsFromRequest(req)) {
      if (credential.kind === "basic") {
        const identity = await this.authenticateCredentials(
          credential.username,
          credential.password,
        );
        if (identity) return { identity, tokenHash: undefined };
        continue;
      }
      const identity = await this.sessionFromToken(credential.token);
      if (identity) {
        return { identity, tokenHash: await this.hashToken(credential.token) };
      }
    }
    return undefined;
  }

  /** The raw session token of a request, for routes that revoke it. */
  sessionTokenFromRequest(req: Request): string | undefined {
    const credential = credentialFromRequest(req);
    if (!credential || credential.kind === "basic") return undefined;
    return credential.token;
  }

  setSessionCookie(req: Request, token: string): string {
    return serializeCookie(req, SESSION_COOKIE, token, SESSION_TTL_SECONDS);
  }

  clearSessionCookie(req: Request): string {
    return serializeCookie(req, SESSION_COOKIE, "", 0);
  }

  /**
   * The Set-Cookie headers that clear every session-cookie name this host may
   * hold: the port-suffixed name AND the unsuffixed fallback (a browser that
   * once visited a portless URL can still carry it). Two headers, because
   * Set-Cookie cannot be comma-combined.
   */
  clearSessionCookies(req: Request): string[] {
    const expected = cookieName(req, SESSION_COOKIE);
    const names = expected === SESSION_COOKIE ? [SESSION_COOKIE] : [expected, SESSION_COOKIE];
    return names.map((name) => clearCookie(req, name));
  }

  /** Cookie names the browser may be holding for this host's ports. */
  sessionCookieName(req: Request): string {
    return cookieName(req, SESSION_COOKIE);
  }

  private purgeExpired(): void {
    deleteExpiredAdminSessions(this.db, new Date().toISOString());
  }
}

/**
 * Route guard used by every admin-only feature. The per-IP credential budget
 * (8 failures / 60 s) is checked before any credential work; a failure is
 * recorded on a bad attempt, and success deliberately does NOT clear the
 * window (it prunes itself; only the login route clears on success).
 */
export async function requireAdmin(req: Request, auth: Auth, ip: string): Promise<AdminIdentity> {
  const retryAfter = auth.rateLimit(ip);
  if (retryAfter !== undefined) {
    throw new HttpError(429, "Too many failed attempts. Try again in a minute.", {
      "retry-after": String(retryAfter),
    });
  }

  const identity = await auth.identityFromRequest(req);
  if (!identity) {
    auth.recordFailure(ip);
    throw new HttpError(401, "Not authenticated.");
  }

  return identity;
}

/**
 * Wraps an admin route handler with the `requireAdmin` guard: the guard runs
 * first (per-IP rate budget, then credentials) and the resolved identity is
 * handed to the handler. This is the one admin-route prologue every
 * `/api` feature routes.ts used to repeat inline.
 */
export function withAdmin(
  auth: Auth,
  handler: (
    req: Request,
    ctx: RouteContext,
    identity: AdminIdentity,
  ) => Response | Promise<Response>,
): RouteHandler {
  return async (req, ctx) => handler(req, ctx, await requireAdmin(req, auth, ctx.ip));
}
