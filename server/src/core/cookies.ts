/** Port-aware cookie name so several local instances on one host do not clash. */
export function cookieName(req: Request, prefix: string): string {
  const host = req.headers.get("host") ?? "";
  const separator = host.lastIndexOf(":");
  const port = separator === -1 ? "" : host.slice(separator + 1);
  return port && /^\d+$/.test(port) ? `${prefix}_${port}` : prefix;
}

/**
 * Reads the non-empty cookie matching `cookieName(req, prefix)` for this
 * host/port, falling back to an un-suffixed `prefix` cookie (but never a
 * cookie belonging to another port).
 */
export function readCookie(req: Request, prefix: string): string | undefined {
  const header = req.headers.get("cookie");
  if (!header) return undefined;

  const expected = cookieName(req, prefix);
  let fallback: string | undefined;

  for (const entry of header.split(";")) {
    const separator = entry.indexOf("=");
    if (separator === -1) continue;

    const name = entry.slice(0, separator).trim();
    if (name !== expected && name !== prefix) continue;

    const raw = entry.slice(separator + 1).trim();
    if (raw.length === 0) continue;

    const value = decodeCookieValue(raw);
    if (name === expected) return value;
    fallback ??= value;
  }

  return fallback;
}

function decodeCookieValue(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

/**
 * Builds a `Set-Cookie` value. `maxAge` of `0` deletes it. `Secure` follows
 * `X-Forwarded-Proto` first, so a TLS-terminating proxy is honoured.
 */
export function serializeCookie(
  req: Request,
  prefix: string,
  value: string,
  maxAgeSeconds: number,
): string {
  const parts = [
    `${cookieName(req, prefix)}=${encodeURIComponent(value)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (isSecure(req)) parts.push("Secure");
  return parts.join("; ");
}

function isSecure(req: Request): boolean {
  const forwarded = req.headers.get("x-forwarded-proto")?.split(",")[0]?.trim();
  if (forwarded) return forwarded === "https";
  return new URL(req.url).protocol === "https:";
}
