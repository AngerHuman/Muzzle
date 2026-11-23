import type { LoginResponse, SessionUser } from "../shared/types";

const SESSION_COOKIE_PREFIX = "muzzle_session";
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const PAIRING_TTL_MS = 5 * 60 * 1000;
const PAIRING_CAPACITY = 1_000;
const BASIC_USERNAME = "muzzle";
const MAX_ATTEMPTS = 8;
const ATTEMPT_WINDOW_MS = 60_000;

interface Session {
  user: SessionUser;
  expiresAt: number;
}

interface SessionResponse extends LoginResponse {
  authenticated: true;
}

interface PairingResponse {
  code: string;
  expires_in: number;
}

const sessions = new Map<string, Session>();
const pairingCodes = new Map<string, number>();
const failedAttempts = new Map<string, number[]>();

const configuredPassword = process.env.MUZZLE_WEB_PASSWORD?.trim();
const demoPassword =
  !configuredPassword && process.env.NODE_ENV !== "production" ? "muzzle" : undefined;
const password = configuredPassword || demoPassword || generatePassword();

export const authInfo = {
  source: configuredPassword ? "env" : demoPassword ? "demo" : "generated",
  demoPassword,
} as const;

export const USER: SessionUser = {
  name: "operator",
  role: "Administrator",
};

function generatePassword(): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(12))).toString("base64url");
}

function createToken(): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
}

function createPairingCode(): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64url");
}

function parseBasicAuth(req: Request): { username: string; password: string } | undefined {
  const header = req.headers.get("authorization");
  if (!header?.startsWith("Basic ")) return undefined;

  try {
    const decoded = Buffer.from(header.slice(6).trim(), "base64").toString("utf8");
    const separator = decoded.indexOf(":");
    if (separator === -1) return undefined;

    return {
      username: decoded.slice(0, separator),
      password: decoded.slice(separator + 1),
    };
  } catch {
    return undefined;
  }
}

function requestHost(req: Request): string | undefined {
  return (
    req.headers.get("x-forwarded-host")?.split(",")[0]?.trim() ??
    req.headers.get("host")?.trim() ??
    undefined
  );
}

function sessionCookieName(req: Request): string {
  const host = requestHost(req);
  const port = host?.match(/:(\d+)$/)?.[1];
  return port ? `${SESSION_COOKIE_PREFIX}_${port}` : SESSION_COOKIE_PREFIX;
}

// Cookies are shared across ports on the same host, so cookie auth must be
// limited to the origin that created the session.
function isSameOriginRequest(req: Request): boolean {
  const origin = req.headers.get("origin");
  if (!origin) return true;

  try {
    return new URL(origin).host === requestHost(req);
  } catch {
    return false;
  }
}

function parseCookie(req: Request, name: string): string | undefined {
  const header = req.headers.get("cookie");
  if (!header) return undefined;

  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator === -1) continue;

    const key = part.slice(0, separator).trim();
    if (key !== name) continue;

    try {
      return decodeURIComponent(part.slice(separator + 1).trim());
    } catch {
      return undefined;
    }
  }

  return undefined;
}

function isSecureRequest(req: Request): boolean {
  if (new URL(req.url).protocol === "https:") return true;
  const forwarded = req.headers.get("x-forwarded-proto");
  return forwarded?.split(",")[0]?.trim() === "https";
}

function sessionCookie(req: Request, token: string, maxAgeSeconds: number): string {
  const attributes = [
    `${sessionCookieName(req)}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSeconds}`,
  ];

  if (isSecureRequest(req)) attributes.push("Secure");
  return attributes.join("; ");
}

function json(data: unknown, status = 200, headers?: HeadersInit): Response {
  const responseHeaders = new Headers({ "cache-control": "no-store" });
  if (headers) {
    for (const [key, value] of new Headers(headers)) {
      responseHeaders.set(key, value);
    }
  }

  return Response.json(data, { status, headers: responseHeaders });
}

async function secureEqual(left: string, right: string): Promise<boolean> {
  const encoder = new TextEncoder();
  const [leftHash, rightHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(left)),
    crypto.subtle.digest("SHA-256", encoder.encode(right)),
  ]);

  const a = new Uint8Array(leftHash);
  const b = new Uint8Array(rightHash);
  let difference = 0;

  for (let index = 0; index < a.length; index += 1) {
    difference |= (a[index] ?? 0) ^ (b[index] ?? 0);
  }

  return difference === 0;
}

function recentFailures(ip: string, now = Date.now()): number[] {
  const attempts = failedAttempts.get(ip) ?? [];
  const recent = attempts.filter((timestamp) => now - timestamp < ATTEMPT_WINDOW_MS);

  if (recent.length === 0) {
    failedAttempts.delete(ip);
  } else {
    failedAttempts.set(ip, recent);
  }

  return recent;
}

function pruneExpiredSessions(now = Date.now()): void {
  for (const [token, session] of sessions) {
    if (session.expiresAt <= now) sessions.delete(token);
  }
}

function lookupSession(token: string): Session | undefined {
  const session = sessions.get(token);
  if (!session) return undefined;

  if (session.expiresAt <= Date.now()) {
    sessions.delete(token);
    return undefined;
  }

  return session;
}

export function getSession(req: Request): Session | undefined {
  const token = parseCookie(req, sessionCookieName(req));
  if (!token || !isSameOriginRequest(req)) return undefined;
  return lookupSession(token);
}

export function requireSession(req: Request): Response | undefined {
  const crossSite = rejectCrossSite(req);
  if (crossSite) return crossSite;

  if (getSession(req)) return undefined;
  return json({ error: "Not authenticated." }, 401);
}

export function rejectCrossSite(req: Request): Response | undefined {
  const fetchSite = req.headers.get("sec-fetch-site");
  if (fetchSite === "cross-site" || fetchSite === "same-site") {
    return json({ error: "Cross-site requests are not allowed." }, 403);
  }

  const origin = req.headers.get("origin");
  if (!origin) return undefined;

  try {
    const originHost = new URL(origin).host;
    if (originHost !== requestHost(req)) {
      return json({ error: "Cross-site requests are not allowed." }, 403);
    }
  } catch {
    return json({ error: "Invalid origin." }, 403);
  }

  return undefined;
}

export function handleSession(req: Request): Response {
  const crossSite = rejectCrossSite(req);
  if (crossSite) return crossSite;

  const session = getSession(req);
  if (!session) return json({ error: "Not authenticated." }, 401);

  const body: SessionResponse = {
    authenticated: true,
    user: session.user,
    expiresAt: new Date(session.expiresAt).toISOString(),
  };

  return json(body);
}

export async function handleLogin(req: Request, ip: string): Promise<Response> {
  const crossSite = rejectCrossSite(req);
  if (crossSite) return crossSite;

  const now = Date.now();
  const failures = recentFailures(ip, now);

  if (failures.length >= MAX_ATTEMPTS) {
    const oldest = failures[0] ?? now;
    const retryAfter = Math.max(1, Math.ceil((ATTEMPT_WINDOW_MS - (now - oldest)) / 1000));

    return json({ error: "Too many sign-in attempts. Try again in a minute." }, 429, {
      "retry-after": String(retryAfter),
    });
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return json({ error: "Expected a JSON request body." }, 400);
  }

  const candidate =
    typeof body === "object" && body !== null && "password" in body
      ? (body as { password?: unknown }).password
      : undefined;

  if (typeof candidate !== "string" || candidate.length === 0) {
    return json({ error: "Password is required." }, 400);
  }

  if (candidate.length > 512) {
    failedAttempts.set(ip, [...failures, now]);
    return json({ error: "Incorrect password." }, 401);
  }

  if (!(await secureEqual(candidate, password))) {
    failedAttempts.set(ip, [...failures, now]);
    return json({ error: "Incorrect password." }, 401);
  }

  failedAttempts.delete(ip);
  pruneExpiredSessions();

  const token = createToken();
  const expiresAt = Date.now() + SESSION_TTL_MS;
  sessions.set(token, { user: USER, expiresAt });

  const response: LoginResponse = {
    user: USER,
    expiresAt: new Date(expiresAt).toISOString(),
  };

  return json(response, 200, {
    "set-cookie": sessionCookie(req, token, SESSION_TTL_MS / 1000),
  });
}

export function handleLogout(req: Request): Response {
  const crossSite = rejectCrossSite(req);
  if (crossSite) return crossSite;

  const token = parseCookie(req, sessionCookieName(req));
  if (token) sessions.delete(token);

  return json({ ok: true }, 200, { "set-cookie": sessionCookie(req, "", 0) });
}

function challengeRequest(req: Request): boolean {
  const mode = req.headers.get("sec-fetch-mode");
  return mode === undefined || mode === "navigate";
}

async function isPairingAuthorized(req: Request): Promise<boolean> {
  if (getSession(req)) return true;

  const basic = parseBasicAuth(req);
  if (!basic || basic.username !== BASIC_USERNAME) return false;

  return secureEqual(basic.password, password);
}

export async function handlePair(req: Request, ip: string): Promise<Response> {
  const crossSite = rejectCrossSite(req);
  if (crossSite) return crossSite;

  const now = Date.now();
  const failures = recentFailures(ip, now);

  if (failures.length >= MAX_ATTEMPTS) {
    const oldest = failures[0] ?? now;
    const retryAfter = Math.max(1, Math.ceil((ATTEMPT_WINDOW_MS - (now - oldest)) / 1000));

    return json({ error: "Too many sign-in attempts. Try again in a minute." }, 429, {
      "retry-after": String(retryAfter),
    });
  }

  if (!(await isPairingAuthorized(req))) {
    failedAttempts.set(ip, [...failures, now]);
    const headers = new Headers();
    if (challengeRequest(req)) headers.set("www-authenticate", 'Basic realm="Muzzle"');
    return json({ error: "Not authenticated." }, 401, headers);
  }

  failedAttempts.delete(ip);

  for (const [code, expiresAt] of pairingCodes) {
    if (expiresAt <= now) pairingCodes.delete(code);
  }

  if (pairingCodes.size >= PAIRING_CAPACITY) {
    const oldest = pairingCodes.keys().next().value;
    if (oldest) pairingCodes.delete(oldest);
  }

  const code = createPairingCode();
  pairingCodes.set(code, now + PAIRING_TTL_MS);

  const body: PairingResponse = {
    code,
    expires_in: PAIRING_TTL_MS / 1000,
  };

  return json(body);
}

export function handlePairConnect(req: Request, code: string): Response {
  // Pairing links are a browser flow. The Accept check only chooses how an
  // expired link is reported: back to the SPA, or a JSON error for scripts.
  const browser = req.headers.get("accept")?.includes("text/html") === true;
  const codeExpiresAt = pairingCodes.get(code);

  if (!codeExpiresAt || codeExpiresAt <= Date.now()) {
    pairingCodes.delete(code);

    if (!browser) {
      return json({ error: "Pairing link expired or already used." }, 401);
    }

    return new Response(null, {
      status: 303,
      headers: {
        location: "/login?pairing=expired",
        "cache-control": "no-store",
      },
    });
  }

  // A pairing code is single-use.
  pairingCodes.delete(code);
  pruneExpiredSessions();

  const token = createToken();
  const sessionExpiresAt = Date.now() + SESSION_TTL_MS;
  sessions.set(token, { user: USER, expiresAt: sessionExpiresAt });

  return new Response(null, {
    status: 302,
    headers: {
      location: "/clients",
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
      "set-cookie": sessionCookie(req, token, SESSION_TTL_MS / 1000),
    },
  });
}

export function authStartupLines(origin: string): string[] {
  const lines = [
    `URL      ${origin}`,
    "Pairing  bun run pair",
    authInfo.source === "demo"
      ? `Password: ${authInfo.demoPassword} (demo mode — set MUZZLE_WEB_PASSWORD to change)`
      : authInfo.source === "generated"
        ? `Password: ${password} (generated — set MUZZLE_WEB_PASSWORD to choose your own)`
        : "Password: supplied by MUZZLE_WEB_PASSWORD",
  ];

  return lines;
}
