import { currentEdge } from "./http/edge";

/**
 * The host[:port] the client addressed, consistent with the edge context:
 * the forwarded host when the peer is a trusted proxy, otherwise the Host
 * header. Used for the port-suffixed cookie name so several local instances
 * on one host do not clash, and so a proxy deployment names the cookie after
 * the PUBLIC port the browser actually uses.
 */
function requestHost(req: Request): string {
  return currentEdge()?.publicHost ?? req.headers.get("host") ?? new URL(req.url).host;
}

/** Splits "host:port" into [host, port]; the port is "" when absent. */
function splitHostPort(host: string): [string, string] {
  // An IPv6 literal is bracketed ("[::1]:8081"); the port follows the bracket.
  if (host.startsWith("[")) {
    const close = host.indexOf("]");
    if (close !== -1 && host[close + 1] === ":") {
      return [host.slice(0, close + 1), host.slice(close + 2)];
    }
    return [host, ""];
  }
  const separator = host.lastIndexOf(":");
  if (separator === -1) return [host, ""];
  return [host.slice(0, separator), host.slice(separator + 1)];
}

/** Port-aware cookie name so several local instances on one host do not clash. */
export function cookieName(req: Request, prefix: string): string {
  const [, port] = splitHostPort(requestHost(req));
  return port && /^\d+$/.test(port) ? `${prefix}_${port}` : prefix;
}

/**
 * Reads the non-empty cookie matching `cookieName(req, prefix)` for this
 * host/port. The unsuffixed `prefix` cookie is accepted ONLY when the host
 * carries no port: with a port in the Host header the unsuffixed name belongs
 * to a different instance (cookies are not port-isolated in browsers), so
 * reading it would let one instance ride another instance's session cookie.
 */
export function readCookie(req: Request, prefix: string): string | undefined {
  const header = req.headers.get("cookie");
  if (!header) return undefined;

  const expected = cookieName(req, prefix);
  const [, port] = splitHostPort(requestHost(req));
  const allowUnsuffixedFallback = port === "" || !/^\d+$/.test(port);
  let fallback: string | undefined;

  for (const entry of header.split(";")) {
    const separator = entry.indexOf("=");
    if (separator === -1) continue;

    const name = entry.slice(0, separator).trim();
    if (name !== expected && (name !== prefix || !allowUnsuffixedFallback)) continue;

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
 * the edge context: the forwarded proto is honored only when the peer is a
 * trusted proxy (MUZZLE_TRUST_PROXY), so a direct client cannot claim an
 * https hop it did not have — and a TLS-terminating trusted proxy is honored.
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

/**
 * Builds a `Set-Cookie` that deletes the cookie with the EXACT given name
 * (used by logout to clear both the port-suffixed name and the unsuffixed
 * fallback name — two Set-Cookie headers, since Set-Cookie cannot be
 * comma-combined).
 */
export function clearCookie(req: Request, name: string): string {
  const parts = [`${name}=`, "Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=0"];
  if (isSecure(req)) parts.push("Secure");
  return parts.join("; ");
}

function isSecure(req: Request): boolean {
  const edge = currentEdge();
  if (edge) return edge.secure;
  // No edge context (direct helper call outside the request pipeline):
  // fail-closed — forwarded headers are NOT honored without a trusted peer.
  return new URL(req.url).protocol === "https:";
}
