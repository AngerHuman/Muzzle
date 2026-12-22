/**
 * Browser egress policy and wire constants shared by every per-stream-TLS
 * egress participant (Hub grant issuance, navigator ingress/loopback proxy,
 * exclave client dialer).
 *
 * The data path is: Camoucat -> navigator loopback CONNECT proxy -> navigator
 * egress ingress :9444 <- outbound TLS per stream/READY pool <- exclave
 * policy dialer -> target:443. This module carries only the pure,
 * dependency-free pieces both sides must agree on:
 *
 * - `hostAllowed`: domain allowlist matching (exact or "*.example.com");
 * - `isPublicIp`: strict non-public/special address denial (DNS rebinding /
 *   SSRF protection) — the exclave dialer requires EVERY resolved A/AAA
 *   answer to be public, not just the first;
 * - the wire constants and the grant shape the Hub issues and the exclave
 *   consumes (delivered only inside the internal `browser.open` result).
 *
 * Ported from the retired packages/egress mux wire (hostAllowed) and
 * clients/egress-connector (isPublicIp); the byte-level IPv6 parsing is kept
 * verbatim because its P0-5/R4 range coverage is the security property.
 */

/** Allowlist matching: exact host or "*.example.com" (subdomains only). */
export function hostAllowed(allowlist: string[], host: string): boolean {
  const h = host.toLowerCase();
  return allowlist.some((entry) => {
    const e = entry.toLowerCase().trim();
    if (e.startsWith("*.")) {
      const suffix = e.slice(1); // ".example.com"
      return h.endsWith(suffix) && h.length > suffix.length;
    }
    return h === e;
  });
}

// ---------------------------------------------------------------------------
// DNS rebinding / SSRF protection: deny non-public target IPs by default
// ---------------------------------------------------------------------------

/**
 * Parse an IPv6 address string into 16 bytes. Handles "::" compression,
 * embedded IPv4 (both dotted-quad and hex forms), and zone IDs (stripped).
 * Returns null on any parse failure — callers fail closed.
 *
 * P0-5: byte-level parsing instead of string prefix matching, so hex-form
 * IPv4-mapped (::ffff:7f00:1), 0::1, NAT64, Teredo, 6to4 and all other
 * non-global ranges are caught correctly.
 */
function parseIPv6(ip: string): Uint8Array | null {
  // R4: reject zone IDs entirely — they are a link-local concept and have no
  // place in a global-routability check. Any "%" means reject.
  if (ip.includes("%")) return null;

  let addr = ip.toLowerCase();

  // Handle embedded IPv4 (dotted-quad): ::ffff:192.168.1.1
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const parts = tail.split(".");
    if (parts.length !== 4) return null;
    const ipv4Bytes = parts.map(Number);
    if (ipv4Bytes.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return null;
    // Replace the dotted-quad with two hex groups for uniform parsing.
    const hex1 = ((ipv4Bytes[0] ?? 0) << 8) | (ipv4Bytes[1] ?? 0);
    const hex2 = ((ipv4Bytes[2] ?? 0) << 8) | (ipv4Bytes[3] ?? 0);
    addr = `${addr.slice(0, lastColon + 1)}${hex1.toString(16)}:${hex2.toString(16)}`;
  }

  // R4: at most one "::" compression allowed. Multiple "::" is malformed.
  const firstDbl = addr.indexOf("::");
  if (firstDbl !== -1 && addr.indexOf("::", firstDbl + 2) !== -1) return null;

  // R4: strict hex group validation — parseInt accepts "7g" as 7.
  const HEX_GROUP = /^[0-9a-f]{1,4}$/;

  // Split on "::" compression.
  const dblColon = addr.indexOf("::");
  let head: string[];
  let tailParts: string[];
  if (dblColon === -1) {
    head = addr.split(":");
    tailParts = [];
    // Without "::", no empty groups allowed (":1:2" is malformed).
    if (head.some((s) => s === "")) return null;
  } else {
    head = addr
      .slice(0, dblColon)
      .split(":")
      .filter((s) => s !== "");
    tailParts = addr
      .slice(dblColon + 2)
      .split(":")
      .filter((s) => s !== "");
  }

  // R4: validate every group is strict hex (1-4 chars).
  for (const part of [...head, ...tailParts]) {
    if (!HEX_GROUP.test(part)) return null;
  }

  const groups: number[] = [];
  for (const part of [...head, ...tailParts]) {
    groups.push(parseInt(part, 16));
  }

  // R4: reject more than 8 groups.
  if (groups.length > 8) return null;

  // Fill in the :: compression.
  const missing = 8 - groups.length;
  if (dblColon !== -1) {
    if (missing < 1) return null; // "::" must compress at least one group
    const headGroups = head.map((s) => parseInt(s, 16));
    const tailGroups = tailParts.map((s) => parseInt(s, 16));
    groups.length = 0;
    groups.push(...headGroups, ...Array(missing).fill(0), ...tailGroups);
  } else if (groups.length !== 8) {
    return null;
  }

  if (groups.length !== 8) return null;
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const g = groups[i] ?? 0;
    bytes[i * 2] = (g >> 8) & 0xff;
    bytes[i * 2 + 1] = g & 0xff;
  }
  return bytes;
}

/** Check if 16-byte IPv6 address matches a CIDR prefix. */
function ipv6InRange(bytes: Uint8Array, prefixBytes: number[], prefixBits: number): boolean {
  const fullBytes = Math.floor(prefixBits / 8);
  const remainingBits = prefixBits % 8;
  for (let i = 0; i < fullBytes; i++) {
    if (bytes[i] !== prefixBytes[i]) return false;
  }
  if (remainingBits > 0 && fullBytes < 16) {
    const mask = 0xff << (8 - remainingBits);
    if (((bytes[fullBytes] ?? 0) & mask) !== ((prefixBytes[fullBytes] ?? 0) & mask)) return false;
  }
  return true;
}

/**
 * Returns true when the IP address is a public, globally-routable address.
 * Denies loopback, link-local, RFC1918, ULA, multicast, unspecified, NAT64,
 * Teredo, 6to4, site-local, documentation and all other non-global ranges
 * (IPv4 + IPv6). Used to prevent DNS rebinding: the exclave dialer resolves
 * ALL A/AAAA answers of the target hostname and refuses to dial when any
 * answer is non-public (strict all-address rule), unless the explicit
 * test-only private-target knob is set.
 *
 * P0-5: IPv6 is parsed into 16 bytes and checked against CIDR ranges, not
 * string prefixes — hex-form IPv4-mapped (::ffff:7f00:1), 0::1, zone IDs,
 * NAT64 (64:ff9b::/96), Teredo (2001::/32), 6to4 (2002::/16) and all other
 * transition/non-global mechanisms are caught.
 */
export function isPublicIp(ip: string): boolean {
  // IPv6
  if (ip.includes(":")) {
    const bytes = parseIPv6(ip);
    if (bytes === null) return false;

    // Check if this is an IPv4-mapped or IPv4-compatible address.
    // ::ffff:0:0/96 (IPv4-mapped) and ::/96 (IPv4-compatible, deprecated)
    const isV4Mapped =
      bytes[0] === 0 &&
      bytes[1] === 0 &&
      bytes[2] === 0 &&
      bytes[3] === 0 &&
      bytes[4] === 0 &&
      bytes[5] === 0 &&
      bytes[6] === 0 &&
      bytes[7] === 0 &&
      bytes[8] === 0 &&
      bytes[9] === 0 &&
      bytes[10] === 0xff &&
      bytes[11] === 0xff;
    const isV4Compat =
      bytes[0] === 0 &&
      bytes[1] === 0 &&
      bytes[2] === 0 &&
      bytes[3] === 0 &&
      bytes[4] === 0 &&
      bytes[5] === 0 &&
      bytes[6] === 0 &&
      bytes[7] === 0 &&
      bytes[8] === 0 &&
      bytes[9] === 0 &&
      bytes[10] === 0 &&
      bytes[11] === 0 &&
      !(bytes[12] === 0 && bytes[13] === 0 && bytes[14] === 0 && bytes[15] === 0) &&
      !(bytes[12] === 0 && bytes[13] === 0 && bytes[14] === 0 && bytes[15] === 1);

    if (isV4Mapped || isV4Compat) {
      // Extract the embedded IPv4 and check it.
      const v4 = `${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}`;
      return isPublicIp(v4);
    }

    // ::/128 (unspecified) and ::1/128 (loopback)
    if (bytes.every((b) => b === 0)) return false;
    if (bytes[15] === 1 && bytes.slice(0, 15).every((b) => b === 0)) return false;

    // Fe80::/10 (link-local)
    if (ipv6InRange(bytes, [0xfe, 0x80], 10)) return false;
    // Fec0::/10 (site-local, deprecated)
    if (ipv6InRange(bytes, [0xfe, 0xc0], 10)) return false;
    // Fc00::/7 (ULA)
    if (ipv6InRange(bytes, [0xfc, 0x00], 7)) return false;
    // Ff00::/8 (multicast)
    if (ipv6InRange(bytes, [0xff, 0x00], 8)) return false;
    // 2001:db8::/32 (documentation)
    if (ipv6InRange(bytes, [0x20, 0x01, 0x0d, 0xb8], 32)) return false;
    // 2001::/32 (Teredo)
    if (ipv6InRange(bytes, [0x20, 0x01, 0x00, 0x00], 32)) return false;
    // 2002::/16 (6to4)
    if (ipv6InRange(bytes, [0x20, 0x02], 16)) return false;
    // 64:ff9b::/96 (NAT64 well-known prefix)
    if (ipv6InRange(bytes, [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0], 96)) return false;
    // 64:ff9b:1::/48 (NAT64 local-use)
    if (ipv6InRange(bytes, [0x00, 0x64, 0xff, 0x9b, 0x00, 0x01], 48)) return false;
    // 100::/64 (discard-only)
    if (ipv6InRange(bytes, [0x01, 0x00, 0, 0, 0, 0, 0, 0], 64)) return false;
    // 2001:2::/48 (benchmarking) — 2001:0002:0000
    if (ipv6InRange(bytes, [0x20, 0x01, 0x00, 0x02, 0x00, 0x00], 48)) return false;
    // 2001:10::/28 (ORCHID, deprecated) — 2001:0010
    if (ipv6InRange(bytes, [0x20, 0x01, 0x00, 0x10], 28)) return false;
    // R4: 2001:20::/28 (ORCHIDv2) — 2001:0020
    if (ipv6InRange(bytes, [0x20, 0x01, 0x00, 0x20], 28)) return false;
    // R4: 3fff::/20 (documentation)
    if (ipv6InRange(bytes, [0x3f, 0xff], 20)) return false;
    // R4: 5f00::/16 (SRv6)
    if (ipv6InRange(bytes, [0x5f, 0x00], 16)) return false;

    return true;
  }

  // IPv4
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  const octets = parts.map(Number);
  if (octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return false;
  const [a, b] = octets as [number, number, number, number];
  // 0.0.0.0/8 (unspecified, "this" network)
  if (a === 0) return false;
  // 10.0.0.0/8 (RFC1918)
  if (a === 10) return false;
  // 100.64.0.0/10 (CGNAT)
  if (a === 100 && b >= 64 && b <= 127) return false;
  // 127.0.0.0/8 (loopback)
  if (a === 127) return false;
  // 169.254.0.0/16 (link-local)
  if (a === 169 && b === 254) return false;
  // 172.16.0.0/12 (RFC1918)
  if (a === 172 && b >= 16 && b <= 31) return false;
  // 192.0.0.0/24 (IETF protocol assignments)
  if (a === 192 && b === 0 && octets[2] === 0) return false;
  // 192.0.2.0/24 (TEST-NET-1 documentation)
  if (a === 192 && b === 0 && octets[2] === 2) return false;
  // 192.168.0.0/16 (RFC1918)
  if (a === 192 && b === 168) return false;
  // 198.18.0.0/15 (benchmarking)
  if (a === 198 && (b === 18 || b === 19)) return false;
  // 198.51.100.0/24 (TEST-NET-2 documentation)
  if (a === 198 && b === 51 && octets[2] === 100) return false;
  // 203.0.113.0/24 (TEST-NET-3 documentation)
  if (a === 203 && b === 0 && octets[2] === 113) return false;
  // 224.0.0.0/4 (multicast)
  if (a >= 224 && a <= 239) return false;
  // 240.0.0.0/4 (reserved)
  if (a >= 240) return false;
  // 192.88.99.0/24 (6to4 relay anycast, deprecated)
  if (a === 192 && b === 88 && octets[2] === 99) return false;
  return true;
}

// ---------------------------------------------------------------------------
// Per-stream TLS egress wire: shared constants and grant shape
// ---------------------------------------------------------------------------

/**
 * Version of the egress ingress wire protocol (HELLO/READY/OPEN/OK|ERR +
 * raw pipe). Both the navigator ingress and the exclave client must agree.
 */
export const EGRESS_PROTOCOL_VERSION = 1;

/**
 * Maximum bytes of one NDJSON control line on the egress ingress. A line
 * that grows past this cap destroys the socket (fail closed). After the
 * OK line the connection is a raw byte pipe and this cap no longer applies.
 */
export const MAX_EGRESS_CONTROL_LINE = 64 * 1024;

/** Destination ports the browser egress allows. HTTPS only. */
export const EGRESS_ALLOWED_PORTS: readonly number[] = [443];

/** HELLO rejection codes the navigator ingress can answer (ERR <code>). */
export const EGRESS_HELLO_ERROR_CODES = [
  "bad_hello",
  "wrong_session",
  "auth",
  "grant_expired",
  "boot_id_mismatch",
  "revoked",
  "pool_full",
] as const;
export type EgressHelloErrorCode = (typeof EGRESS_HELLO_ERROR_CODES)[number];

/** OPEN rejection codes the exclave dialer can answer (ERR <code>). */
export const EGRESS_OPEN_ERROR_CODES = [
  "bad_open",
  "not_allowed",
  "bad_port",
  "resolve_failed",
  "dns_denied",
  "dial_failed",
] as const;
export type EgressOpenErrorCode = (typeof EGRESS_OPEN_ERROR_CODES)[number];

/**
 * The per-session egress grant the Hub issues at `browser.open` and delivers
 * ONLY inside the internal op result consumed by the exclave client's
 * TcpApi — never in MCP tool results, audit rows or logs. The exclave uses it
 * to authenticate its outbound TLS connections to the navigator ingress
 * (SPKI pin + timing-safe token + grant expiry + Hub boot id).
 */
export interface EgressGrant {
  sessionId: string;
  exclaveId: string;
  /** Per-session 256-bit random token (hex), compared timing-safe at HELLO. */
  token: string;
  /** Epoch milliseconds; checked at every HELLO (active streams are not killed). */
  grantExpiresAt: number;
  /** Random per-Hub-process id; a Hub restart invalidates all old grants. */
  hubBootId: string;
  /** Host the exclave dials for the navigator egress ingress (TLS). */
  ingressHost: string;
  ingressPort: number;
  /**
   * Accepted RFC 7469 SPKI pins (`sha256/<base64>`) of the ingress TLS
   * certificate — a non-empty list so certificate rotation is zero-downtime:
   * the Hub configures current+next pins, the navigator swaps its cert, and
   * the old pin is dropped once every grant carries the new one. The exclave
   * accepts the handshake when the presented certificate's pin is ANY entry
   * of this list (chain validation is off — the pin list IS the identity).
   */
  ingressSpkiPins: string[];
  /** Domain allowlist enforced on both the navigator proxy and the dialer. */
  allowlist: string[];
  allowedPorts: number[];
}
