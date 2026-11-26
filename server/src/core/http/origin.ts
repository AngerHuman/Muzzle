/**
 * True when the request carries an `Origin` header that is neither this
 * host nor explicitly allowlisted (MUZZLE_CORS_ORIGIN). A missing Origin is
 * a non-browser call and passes; a malformed one is treated as foreign.
 */
export function crossOrigin(req: Request, url: URL, allowedOrigins: readonly string[]): boolean {
  const origin = req.headers.get("origin");
  if (origin === null) return false;
  if (allowedOrigins.includes(origin)) return false;
  try {
    return new URL(origin).host !== url.host;
  } catch {
    return true;
  }
}
