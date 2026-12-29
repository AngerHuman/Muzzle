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
    return originUrl.protocol !== url.protocol || originUrl.host !== url.host;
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
