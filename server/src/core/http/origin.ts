import { currentEdge } from "./edge";

/**
 * The origin a same-origin request must match: the public scheme/host from
 * the edge context when one was resolved (a trusted proxy's forwarded
 * proto/host), otherwise the request URL. Behind a TLS-terminating trusted
 * proxy the request URL says `http://internal` while the browser's Origin
 * says `https://public` — comparing against the public pair is what lets
 * same-origin mutations through the proxy work.
 */
function publicOrigin(url: URL): { protocol: string; host: string } {
  const edge = currentEdge();
  if (edge) {
    return { protocol: edge.secure ? "https:" : "http:", host: edge.publicHost };
  }
  return { protocol: url.protocol, host: url.host };
}

/**
 * True when the request carries an `Origin` header that is neither this
 * host nor explicitly allowlisted (MUZZLE_CORS_ORIGIN). A missing Origin is
 * a non-browser call and passes; a malformed one is treated as foreign.
 * The scheme must match too (0.10.0 PR 2 review nit): an `http://` origin
 * must not ride an `https://` request's ambient cookie on the same host.
 * Operators behind a TLS-terminating proxy allowlist their public origin
 * via MUZZLE_CORS_ORIGIN, which is checked first and bypasses this.
 */
export function crossOrigin(req: Request, url: URL, allowedOrigins: readonly string[]): boolean {
  const origin = req.headers.get("origin");
  if (origin === null) return false;
  if (allowedOrigins.includes(origin)) return false;
  try {
    const originUrl = new URL(origin);
    const pub = publicOrigin(url);
    return originUrl.protocol !== pub.protocol || originUrl.host !== pub.host;
  } catch {
    return true;
  }
}

/**
 * The STRICT variant (0.10.0 PR 2, final review C2): true when the Origin
 * header is MISSING/empty OR cross-origin. Cookie-authenticated state
 * changes (`POST /api/approvals/:id/decide`) and the cookie-authenticated
 * `/ws/admin` upgrade must use this instead of `crossOrigin`: those helpers
 * let a missing Origin through ("a non-browser call"), which is exactly the
 * CSRF/CSWSH gap a cross-site page riding the admin session cookie exploits
 * (browsers omit Origin on some GET/upgrade navigations). Bearer/Basic tool
 * calls carry no cookie and never reach these guards.
 */
export function originAbsentOrCross(
  req: Request,
  url: URL,
  allowedOrigins: readonly string[],
): boolean {
  const origin = req.headers.get("origin");
  if (origin === null || origin.trim() === "") return true;
  return crossOrigin(req, url, allowedOrigins);
}

/** True when the request carries a body (a non-zero length or a streamed one). */
function hasRequestBody(req: Request): boolean {
  const length = req.headers.get("content-length");
  if (length !== null) return length.trim() !== "0";
  return req.headers.get("transfer-encoding") !== null;
}

/** True when the Content-Type is application/json (parameters allowed). */
export function isJsonContentType(req: Request): boolean {
  const type = (req.headers.get("content-type") ?? "").split(";")[0] ?? "";
  return type.trim().toLowerCase() === "application/json";
}

/**
 * The strict CSRF guard for cookie-authenticated browser mutations
 * (0.10.5 RC-1): any non-GET/HEAD request that carries a cookie header must
 * prove a non-empty same-origin Origin (`originAbsentOrCross` — a missing
 * Origin reads as cross-site) and, when it carries a body, a JSON
 * Content-Type. A cross-site HTML form can neither omit Origin on a POST
 * fetch nor send `application/json` without a CORS preflight, so both
 * classic CSRF shapes are closed. Requests without a cookie header
 * (Bearer/Basic tools) skip the guard entirely; body-less mutations (the
 * browser's logout POST) are not required to declare a Content-Type.
 */
export function strictCookieMutationBlocked(
  req: Request,
  url: URL,
  allowedOrigins: readonly string[],
): boolean {
  if (req.method === "GET" || req.method === "HEAD") return false;
  if (req.headers.get("cookie") === null) return false;
  if (originAbsentOrCross(req, url, allowedOrigins)) return true;
  return hasRequestBody(req) && !isJsonContentType(req);
}
