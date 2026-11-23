import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import { currentContext } from "../../core/context";
import { constantTimeEqual, randomToken, sha256Hex } from "../../core/crypto";
import { HttpError } from "../../core/errors";
import {
  deleteAdminSession,
  deleteExpiredAdminSessions,
  findAdminSession,
  insertAdminSession,
} from "./repository";
import type { AdminIdentity, SessionUser } from "./types";

export const SESSION_COOKIE = "muzzle_session";
export const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
export const SESSION_TTL_SECONDS = SESSION_TTL_MS / 1000;

const MAX_ATTEMPTS = 8;
const ATTEMPT_WINDOW_MS = 60_000;

export function parseCookie(req: Request, name: string): string | undefined {
  const header = req.headers.get("cookie");
  if (!header) return undefined;

  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator === -1) continue;

    const key = part.slice(0, separator).trim();
    if (key !== name) continue;

    const raw = part.slice(separator + 1).trim();
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  }

  return undefined;
}

function isSecureRequest(req: Request): boolean {
  if (new URL(req.url).protocol === "https:") return true;
  return req.headers.get("x-forwarded-proto")?.split(",")[0]?.trim() === "https";
}

export function sessionCookie(req: Request, token: string, maxAgeSeconds: number): string {
  const attributes = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${maxAgeSeconds}`,
  ];

  if (maxAgeSeconds === 0) {
    attributes.push("Expires=Thu, 01 Jan 1970 00:00:00 GMT");
  }
  if (isSecureRequest(req)) attributes.push("Secure");

  return attributes.join("; ");
}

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

export function parseBasicCredentials(
  header: string | null,
): { username: string; password: string } | undefined {
  return parseBasic(header);
}

export class Auth {
  readonly user: SessionUser;
  private readonly failedAttempts = new Map<string, number[]>();

  constructor(
    private readonly db: Database,
    private readonly config: ServerConfig,
  ) {
    this.user = { name: config.username, role: "Administrator" };
    this.purgeExpired();
  }

  async verifyPassword(candidate: string): Promise<boolean> {
    return constantTimeEqual(candidate, this.config.password);
  }

  /** Returns the number of seconds to wait, or undefined when not limited. */
  rateLimit(ip: string, now = Date.now()): number | undefined {
    const attempts = this.recentFailures(ip, now);
    if (attempts.length < MAX_ATTEMPTS) return undefined;

    const oldest = attempts[0] ?? now;
    return Math.max(1, Math.ceil((ATTEMPT_WINDOW_MS - (now - oldest)) / 1000));
  }

  recordFailure(ip: string, now = Date.now()): void {
    const attempts = this.recentFailures(ip, now);
    this.failedAttempts.set(ip, [...attempts, now]);
  }

  clearFailures(ip: string): void {
    this.failedAttempts.delete(ip);
  }

  private recentFailures(ip: string, now: number): number[] {
    const attempts = this.failedAttempts.get(ip) ?? [];
    const recent = attempts.filter((timestamp) => now - timestamp < ATTEMPT_WINDOW_MS);

    if (recent.length === 0) {
      this.failedAttempts.delete(ip);
    } else {
      this.failedAttempts.set(ip, recent);
    }

    return recent;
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
  }

  async sessionFromRequest(req: Request): Promise<AdminIdentity | undefined> {
    const token = parseCookie(req, SESSION_COOKIE);
    if (token) {
      const identity = await this.sessionFromToken(token);
      if (identity) return identity;
    }

    return this.basicFromRequest(req);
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

  async basicFromRequest(req: Request): Promise<AdminIdentity | undefined> {
    const credentials = parseBasic(req.headers.get("authorization"));
    if (!credentials) return undefined;
    return this.authenticateCredentials(credentials.username, credentials.password);
  }

  /** Admin WS also accepts `?auth_token=<base64(user:password)>`. */
  async adminFromRequest(
    req: Request,
    authToken?: string | null,
  ): Promise<AdminIdentity | undefined> {
    const cookie = await this.sessionFromRequest(req);
    if (cookie) return cookie;

    if (!authToken) return undefined;

    let decoded: string;
    try {
      decoded = Buffer.from(authToken, "base64").toString("utf8");
    } catch {
      return undefined;
    }

    const separator = decoded.indexOf(":");
    if (separator === -1) return undefined;

    return this.authenticateCredentials(decoded.slice(0, separator), decoded.slice(separator + 1));
  }

  private purgeExpired(): void {
    deleteExpiredAdminSessions(this.db, new Date().toISOString());
  }
}

/** Route guard used by every admin-only feature. */
export async function requireAdmin(req: Request, auth: Auth): Promise<AdminIdentity> {
  const identity = await auth.sessionFromRequest(req);
  if (!identity) throw new HttpError(401, "Not authenticated.");
  // Expose the authenticated identity to the rest of the pipeline through the
  // request context instead of threading it through every signature.
  const context = currentContext();
  if (context) context.identity = identity.user;
  return identity;
}
