import { isIP } from "node:net";
import { currentContext } from "../context";

// 0.10.12 (DRY-04/SSOT-03): the loopback predicate is owned by
// @muzzle/protocol/network — one rule for the Hub, the clients and the
// browser. Re-exported here so existing importers keep their import site.
// Note the shared rule matches the full 127.0.0.0/8 dotted-quad form (the old
// local copy accepted any "127." prefix) and also recognizes *.localhost and
// the expanded IPv6 loopback, matching the outbound HTTP policy.
export { isLoopbackHost } from "@muzzle/protocol/network";

/**
 * The per-request edge context: one consistent answer for "who is the
 * client", "is this hop TLS" and "which host did the client address", shared
 * by the rate limiters (`requestIp`), the cookie helpers (`Secure` flag,
 * port-suffixed names), the CSRF origin comparison and the access log.
 *
 * Forwarded headers (`X-Forwarded-For` / `X-Forwarded-Proto` /
 * `X-Forwarded-Host`) are honored ONLY when the socket peer matches
 * `MUZZLE_TRUST_PROXY` (default: nothing is trusted). Honoring them
 * unconditionally is the classic split-brain: any direct client could rotate
 * `X-Forwarded-For` to dodge per-IP rate limits or claim an https hop it did
 * not have. With the trust list empty every decision falls back to the
 * socket peer and the request URL — fail-closed.
 */
export interface EdgeContext {
  /** The socket-level peer address (never taken from a header). */
  peerIp: string;
  /** The client IP attributed to the request (forwarded only when trusted). */
  clientIp: string;
  /** True when the client-facing hop is HTTPS (forwarded proto only when trusted). */
  secure: boolean;
  /** The public host[:port] as the client sees it (forwarded host only when trusted). */
  publicHost: string;
  /** True when forwarded headers from this peer were honored. */
  trusted: boolean;
}

/** The edge context of the ambient request, when one was resolved. */
export function currentEdge(): EdgeContext | undefined {
  return currentContext()?.edge;
}

/**
 * Documented domain exception (AGENTS.md): IP/CIDR math is an OS/external
 * format, not a DTO field shape — there is no decorator that expresses
 * "this address sits inside that prefix", so the parsing lives here next to
 * its only consumer. Unparseable input never matches (fail-closed).
 */

/** Parses an IPv4 or IPv6 address into 16 bytes (IPv4 mapped into ::ffff:0:0/96). */
function parseIpBytes(ip: string): Uint8Array | null {
  const family = isIP(ip);
  if (family === 4) {
    const bytes = new Uint8Array(16);
    bytes[10] = 0xff;
    bytes[11] = 0xff;
    const parts = ip.split(".");
    for (let index = 0; index < 4; index += 1) {
      bytes[12 + index] = Number(parts[index]);
    }
    return bytes;
  }
  if (family !== 6) return null;

  // An embedded dotted-quad tail ("::ffff:1.2.3.4") counts as two groups;
  // splice its hex form into the address so the group math below stays uniform.
  let address = ip;
  const lastColon = address.lastIndexOf(":");
  const tail = address.slice(lastColon + 1);
  if (tail.includes(".")) {
    if (isIP(tail) !== 4) return null;
    const parts = tail.split(".");
    const high = (Number(parts[0]) << 8) | Number(parts[1]);
    const low = (Number(parts[2]) << 8) | Number(parts[3]);
    address = `${address.slice(0, lastColon + 1)}${high.toString(16)}:${low.toString(16)}`;
  }

  const halves = address.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] === "" ? [] : (halves[0] as string).split(":");
  const tailParts = halves.length === 2 && halves[1] !== "" ? (halves[1] as string).split(":") : [];
  const parseGroups = (parts: string[]): number[] | null => {
    const groups: number[] = [];
    for (const part of parts) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
      groups.push(parseInt(part, 16));
    }
    return groups;
  };
  const headGroups = parseGroups(head);
  const tailGroupValues = parseGroups(tailParts);
  if (headGroups === null || tailGroupValues === null) return null;

  let groups: number[];
  if (halves.length === 2) {
    // "::" compresses the zeros BETWEEN the head and the tail groups.
    const missing = 8 - headGroups.length - tailGroupValues.length;
    if (missing < 1) return null;
    groups = [...headGroups, ...Array(missing).fill(0), ...tailGroupValues];
  } else {
    groups = [...headGroups, ...tailGroupValues];
    if (groups.length !== 8) return null;
  }
  if (groups.length !== 8) return null;

  const bytes = new Uint8Array(16);
  for (let index = 0; index < 8; index += 1) {
    const group = groups[index] ?? 0;
    bytes[index * 2] = (group >> 8) & 0xff;
    bytes[index * 2 + 1] = group & 0xff;
  }
  return bytes;
}

/** True when `ip` sits inside the CIDR prefix `cidr` (e.g. "10.0.0.0/8", "::1/128"). */
export function ipInCidr(ip: string, cidr: string): boolean {
  const slash = cidr.indexOf("/");
  const network = slash === -1 ? cidr : cidr.slice(0, slash);
  const bits = slash === -1 ? undefined : Number(cidr.slice(slash + 1));

  const ipBytes = parseIpBytes(ip);
  const networkBytes = parseIpBytes(network);
  if (ipBytes === null || networkBytes === null) return false;

  const family = isIP(network);
  const totalBits = family === 4 ? 32 : 128;
  // An IPv4 peer is matched against IPv4 prefixes through its mapped bytes;
  // an IPv4 prefix never matches an IPv6 peer and vice versa.
  if (isIP(ip) !== family && !(family === 4 && isIP(ip) === 6 && isIPv4Mapped(ipBytes))) {
    return false;
  }
  const prefixBits = bits === undefined ? totalBits : bits;
  if (!Number.isInteger(prefixBits) || prefixBits < 0 || prefixBits > totalBits) return false;

  const offset = family === 4 ? 12 : 0;
  const fullBytes = Math.floor(prefixBits / 8);
  const remainingBits = prefixBits % 8;
  for (let index = 0; index < fullBytes; index += 1) {
    if (ipBytes[offset + index] !== networkBytes[offset + index]) return false;
  }
  if (remainingBits > 0) {
    const mask = 0xff << (8 - remainingBits);
    if (
      ((ipBytes[offset + fullBytes] ?? 0) & mask) !==
      ((networkBytes[offset + fullBytes] ?? 0) & mask)
    ) {
      return false;
    }
  }
  return true;
}

/** True when the 16-byte form is an IPv4-mapped IPv6 address (::ffff:a.b.c.d). */
function isIPv4Mapped(bytes: Uint8Array): boolean {
  for (let index = 0; index < 10; index += 1) {
    if (bytes[index] !== 0) return false;
  }
  return bytes[10] === 0xff && bytes[11] === 0xff;
}

/** True when `ip` matches any entry of the trusted-proxy list. */
export function ipInCidrs(ip: string, cidrs: readonly string[]): boolean {
  return cidrs.some((cidr) => ipInCidr(ip, cidr));
}

/**
 * True when `value` is a usable trusted-proxy entry: a bare IP or a CIDR
 * prefix whose bits fit the address family. Used by the config DTO so a
 * malformed `MUZZLE_TRUST_PROXY` entry fails startup loudly instead of
 * silently trusting nothing (or everything).
 */
export function isValidIpOrCidr(value: string): boolean {
  const slash = value.indexOf("/");
  const address = slash === -1 ? value : value.slice(0, slash);
  if (parseIpBytes(address) === null) return false;
  if (slash === -1) return true;
  const bits = Number(value.slice(slash + 1));
  const totalBits = isIP(address) === 4 ? 32 : 128;
  return Number.isInteger(bits) && bits >= 0 && bits <= totalBits;
}

function firstForwardedValue(header: string | null): string | undefined {
  const first = header?.split(",")[0]?.trim();
  return first === undefined || first === "" ? undefined : first;
}

/**
 * Resolves the edge context for one request. `peerIp` is the socket peer
 * (`server.requestIP(req)?.address`); `trustProxy` is the configured list of
 * trusted proxy IPs/CIDRs (empty = trust nothing).
 */
export function resolveEdgeContext(
  req: Request,
  peerIp: string | undefined,
  trustProxy: readonly string[],
): EdgeContext {
  const peer = peerIp ?? "unknown";
  const trusted = peer !== "unknown" && ipInCidrs(peer, trustProxy);
  const url = new URL(req.url);

  let clientIp = peer;
  if (trusted) {
    const forwarded = firstForwardedValue(req.headers.get("x-forwarded-for"));
    if (forwarded !== undefined && isIP(forwarded) !== 0) clientIp = forwarded;
  }

  let secure = url.protocol === "https:";
  if (trusted) {
    const proto = firstForwardedValue(req.headers.get("x-forwarded-proto"));
    if (proto !== undefined) secure = proto === "https";
  }

  let publicHost = req.headers.get("host") ?? url.host;
  if (trusted) {
    const forwardedHost = firstForwardedValue(req.headers.get("x-forwarded-host"));
    if (forwardedHost !== undefined) publicHost = forwardedHost;
  }

  return { peerIp: peer, clientIp, secure, publicHost, trusted };
}
