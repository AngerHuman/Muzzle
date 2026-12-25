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
 * - `isPublicIp`: strict non-public/special address denial (DNS rebinding /
 *   SSRF protection) — the exclave dialer requires EVERY resolved A/AAA
 *   answer to be public, not just the first;
 * - the wire constants and the grant shape the Hub issues and the exclave
 *   consumes (delivered only inside the internal `browser.open` result).
 *
 * There is deliberately NO domain allowlist here: which sites the agent
 * visits is not the egress transport's concern. The surviving invariants each
 * have a single owner — port 443 and the SSRF/public-IP check in the exclave
 * policy dialer, the secret's `allowed_domains` in the Hub fill_secret policy,
 * audit/navigation logging Hub-side.
 *
 * Ported from the retired clients/egress-connector (isPublicIp); the
 * byte-level IPv6 parsing is kept verbatim because its range coverage is the
 * security property.
 */

/** Strict IPv4 octet: no leading zeros, signs, spaces or other Number() coercions. */
const IPV4_OCTET_RE = /^(?:0|[1-9]\d{0,2})$/;

// ---------------------------------------------------------------------------
// DNS rebinding / SSRF protection: deny non-public target IPs by default
// ---------------------------------------------------------------------------

/**
 * Parse an IPv6 address string into 16 bytes. Handles "::" compression and
 * embedded IPv4 (both dotted-quad and hex forms); rejects zone IDs outright.
 * Returns null on any parse failure — callers fail closed.
 *
 * Byte-level parsing instead of string prefix matching, so hex-form
 * IPv4-mapped (::ffff:7f00:1), 0::1, NAT64, Teredo, 6to4 and all other
 * non-global ranges are caught correctly.
 *
 * Syntax is validated strictly before byte parsing: triple colons
 * ("2001:4860:::8888"), leading/trailing single colons, more than one "::",
 * empty groups, malformed hex groups and bad embedded-IPv4 octets are all
 * rejected — the parser never accepts a shape a standard IPv6 parser would
 * refuse. Zone IDs are rejected even though some parsers accept them — they
 * are a link-local concept with no place in a global-routability check.
 */
function parseIPv6(ip: string): Uint8Array | null {
  // Reject zone IDs entirely — they are a link-local concept and have no
  // place in a global-routability check. Any "%" means reject.
  if (ip.includes("%")) return null;

  let addr = ip.toLowerCase();

  // Handle embedded IPv4 (dotted-quad): ::ffff:192.168.1.1
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const parts = tail.split(".");
    if (parts.length !== 4) return null;
    // Strict octets here too — an embedded dotted-quad must not sneak
    // in through hex/leading-zero/whitespace coercion.
    if (parts.some((p) => !IPV4_OCTET_RE.test(p))) return null;
    const ipv4Bytes = parts.map(Number);
    if (ipv4Bytes.some((o) => o > 255)) return null;
    // Replace the dotted-quad with two hex groups for uniform parsing.
    const hex1 = ((ipv4Bytes[0] ?? 0) << 8) | (ipv4Bytes[1] ?? 0);
    const hex2 = ((ipv4Bytes[2] ?? 0) << 8) | (ipv4Bytes[3] ?? 0);
    addr = `${addr.slice(0, lastColon + 1)}${hex1.toString(16)}:${hex2.toString(16)}`;
  }

  // At most one "::" compression allowed. Multiple "::" is malformed.
  const firstDbl = addr.indexOf("::");
  if (firstDbl !== -1 && addr.indexOf("::", firstDbl + 2) !== -1) return null;

  // Strict hex group validation — parseInt accepts "7g" as 7.
  const HEX_GROUP = /^[0-9a-f]{1,4}$/;

  // Split on "::" compression. Outside the compression itself no empty
  // groups and no leading/trailing single colons are allowed — "1:::2",
  // ":1::2", "1::2:" and "1:2::3:" are all malformed, and silently
  // filtering empty groups would accept them.
  const dblColon = addr.indexOf("::");
  let head: string[];
  let tailParts: string[];
  if (dblColon === -1) {
    head = addr.split(":");
    tailParts = [];
    if (head.some((s) => s === "")) return null;
  } else {
    const headStr = addr.slice(0, dblColon);
    const tailStr = addr.slice(dblColon + 2);
    if (headStr.startsWith(":") || headStr.endsWith(":")) return null;
    if (tailStr.startsWith(":") || tailStr.endsWith(":")) return null;
    head = headStr === "" ? [] : headStr.split(":");
    tailParts = tailStr === "" ? [] : tailStr.split(":");
    if (head.some((s) => s === "") || tailParts.some((s) => s === "")) return null;
  }

  // Validate every group is strict hex (1-4 chars).
  for (const part of [...head, ...tailParts]) {
    if (!HEX_GROUP.test(part)) return null;
  }

  const groups: number[] = [];
  for (const part of [...head, ...tailParts]) {
    groups.push(parseInt(part, 16));
  }

  // Reject more than 8 groups.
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
 * IPv6 is an ALLOWLIST, not a denylist — only the global-unicast
 * 2000::/3 range is accepted, minus the special-use ranges inside it
 * (Teredo, 6to4, documentation, ORCHID, benchmarking, SRv6, discard).
 * Everything outside 2000::/3 is denied by construction: ::/128, ::1,
 * IPv4-mapped ::ffff:0:0/96 (RFC 2765) and IPv4-compatible ::/96, link-local
 * fe80::/10, site-local fec0::/10, ULA fc00::/7, multicast ff00::/8, NAT64
 * 64:ff9b::/96 and 64:ff9b:1::/48, discard-only 100::/64 — plus all
 * unallocated space, which a denylist could never enumerate.
 *
 * IPv6 is parsed into 16 bytes and checked against CIDR ranges, not
 * string prefixes — hex-form IPv4-mapped (::ffff:7f00:1), 0::1, zone IDs,
 * NAT64 (64:ff9b::/96), Teredo (2001::/32), 6to4 (2002::/16) and all other
 * transition/non-global mechanisms are caught.
 */
export function isPublicIp(ip: string): boolean {
  // IPv6
  if (ip.includes(":")) {
    const bytes = parseIPv6(ip);
    if (bytes === null) return false;

    // Global-unicast allowlist — 2000::/3 (first three bits 001).
    // Everything outside (loopback, link-local, ULA, multicast, IPv4-mapped
    // ::ffff:0:0/96, IPv4-compatible ::/96, NAT64, discard-only, unallocated)
    // is denied here by construction.
    if (!ipv6InRange(bytes, [0x20, 0x00], 3)) return false;

    // Special-use ranges INSIDE 2000::/3.
    // 2001::/32 (Teredo)
    if (ipv6InRange(bytes, [0x20, 0x01, 0x00, 0x00], 32)) return false;
    // 2001:db8::/32 (documentation)
    if (ipv6InRange(bytes, [0x20, 0x01, 0x0d, 0xb8], 32)) return false;
    // 2002::/16 (6to4)
    if (ipv6InRange(bytes, [0x20, 0x02], 16)) return false;
    // 2001:2::/48 (benchmarking) — 2001:0002:0000
    if (ipv6InRange(bytes, [0x20, 0x01, 0x00, 0x02, 0x00, 0x00], 48)) return false;
    // 2001:10::/28 (ORCHID, deprecated) — 2001:0010
    if (ipv6InRange(bytes, [0x20, 0x01, 0x00, 0x10], 28)) return false;
    // 2001:20::/28 (ORCHIDv2) — 2001:0020
    if (ipv6InRange(bytes, [0x20, 0x01, 0x00, 0x20], 28)) return false;
    // 3fff::/20 (documentation)
    if (ipv6InRange(bytes, [0x3f, 0xff], 20)) return false;
    // 5f00::/16 (SRv6)
    if (ipv6InRange(bytes, [0x5f, 0x00], 16)) return false;

    return true;
  }

  // IPv4 — strict octet syntax (no leading zeros, signs, spaces or
  // other Number() coercions) before the range checks.
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  if (parts.some((p) => !IPV4_OCTET_RE.test(p))) return false;
  const octets = parts.map(Number);
  if (octets.some((o) => o > 255)) return false;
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
// HTTP CONNECT over TLS egress wire: shared constants and helpers
//
// Two phases on each per-stream TLS connection (exclave is always the
// TCP/TLS client; the navigator is the TCP/TLS server):
//
//   Phase 1 (exclave -> navigator): standard HTTP/1.1
//     POST /egress/ready with Connection: Upgrade + Upgrade: muzzle-egress-connect
//     and the grant headers below. The navigator validates and answers
//     101 Switching Protocols (socket parked in the session READY pool) or a
//     standard error status with X-Muzzle-Error and Connection: close.
//
//   Phase 2 (navigator -> exclave): the navigator claims a parked socket and
//     sends a standard HTTP CONNECT <authority> (Host: <authority>) over it.
//     The exclave parses it with a standard node:http server attached to the
//     same TLSSocket, enforces policy, dials the target, answers
//     "HTTP/1.1 200 Connection Established" (or an error status with
//     X-Muzzle-Error) and then raw-pipes bytes both ways. Coalesced bytes
//     after the 101/CONNECT/200 headers ride in node:http's head buffers and
//     are preserved exactly — the raw payload is never parsed line-wise.
//
// All parsing/serialization is node:http's; this module carries only the
// constant values both sides must agree on plus the authority parser.
// ---------------------------------------------------------------------------

/** Destination ports the browser egress allows. HTTPS only. */
export const EGRESS_ALLOWED_PORTS: readonly number[] = [443];

/**
 * Check whether a value is a valid egress allowed-ports list: a non-empty
 * array of integers where every element is a member of EGRESS_ALLOWED_PORTS.
 *
 * This is the SINGLE shared predicate every grant boundary uses — the client
 * grant DTO, the e2e grant-file DTO and the policy dialer's defense-in-depth
 * check all call this so the HTTPS-only invariant cannot drift between
 * layers. An empty list is invalid: the grant must allow at least the HTTPS
 * port, and a grant that allows nothing is a malformed issuer response, not
 * a deny-all (the Hub always issues [...EGRESS_ALLOWED_PORTS]).
 */
export function isEgressAllowedPorts(value: unknown): value is number[] {
  if (!Array.isArray(value) || value.length === 0) return false;
  return value.every(
    (port) =>
      typeof port === "number" && Number.isInteger(port) && EGRESS_ALLOWED_PORTS.includes(port),
  );
}

/** Upgrade token of the phase-1 READY handshake (HTTP Upgrade header value). */
export const EGRESS_UPGRADE_TOKEN = "muzzle-egress-connect";

/** Phase-1 request path (POST with Connection: Upgrade). */
export const EGRESS_READY_PATH = "/egress/ready";

/** Phase-1 grant header names (lower-case; node:http normalizes headers). */
export const EGRESS_HEADER_SESSION_ID = "x-muzzle-session-id";
export const EGRESS_HEADER_EXCLAVE_ID = "x-muzzle-exclave-id";
export const EGRESS_HEADER_HUB_BOOT_ID = "x-muzzle-hub-boot-id";
export const EGRESS_HEADER_GRANT_EXPIRES_AT = "x-muzzle-grant-expires-at";
/** Error-code header carried on phase-1 and phase-2 error responses. */
export const EGRESS_HEADER_ERROR = "x-muzzle-error";

/** Phase-1 rejection codes (carried in X-Muzzle-Error on the error status). */
export const EGRESS_READY_ERROR_CODES = [
  "bad_request",
  "auth",
  "boot_id_mismatch",
  "revoked",
  "grant_expired",
  "pool_full",
] as const;
export type EgressReadyErrorCode = (typeof EGRESS_READY_ERROR_CODES)[number];

/** HTTP status answered per phase-1 rejection code. */
export const EGRESS_READY_ERROR_STATUS: Record<EgressReadyErrorCode, number> = {
  bad_request: 400,
  // Unknown session and bad token both answer 401 auth — collapsing them
  // avoids a session-enumeration oracle on the ingress.
  auth: 401,
  boot_id_mismatch: 409,
  revoked: 410,
  grant_expired: 410,
  pool_full: 429,
};

/** Phase-2 (CONNECT) rejection codes answered by the exclave. */
export const EGRESS_CONNECT_ERROR_CODES = [
  "bad_authority",
  "policy_denied",
  "dial_failed",
] as const;
export type EgressConnectErrorCode = (typeof EGRESS_CONNECT_ERROR_CODES)[number];

/** HTTP status answered per phase-2 rejection code. */
export const EGRESS_CONNECT_ERROR_STATUS: Record<EgressConnectErrorCode, number> = {
  bad_authority: 400,
  policy_denied: 403,
  dial_failed: 502,
};

/** Loopback-proxy statuses for navigator-local openStream failures. */
export const EGRESS_OPEN_STATUS_NO_READY = 503;
export const EGRESS_OPEN_STATUS_TIMEOUT = 504;

/**
 * The canonical READY-pool cap: the max parked (idle, authenticated) phase-1
 * connections per session. BOTH sides derive from this one number — the
 * navigator ingress parks at most this many READY sockets per session and the
 * exclave client's EgressManager keeps a pool no larger — so a client pool can
 * never hit 429 pool_full on every excess phase-1 request (SSOT F12). The
 * alignment test reads this constant, not a literal.
 */
export const EGRESS_READY_POOL_CAP = 8;

/**
 * The known openStream/CONNECT failure codes (F12): the phase-2 CONNECT
 * rejections (EGRESS_CONNECT_ERROR_CODES, answered by the exclave over the
 * wire error header) plus the navigator-local open failures. The wire stays
 * OPEN — the exclave's error header is an arbitrary string at runtime — so
 * `EgressOpenError.code` keeps accepting any string; this union is the known
 * vocabulary the status maps and tests pin against.
 */
export const EGRESS_OPEN_ERROR_CODES = [
  ...EGRESS_CONNECT_ERROR_CODES,
  "no_ready",
  "active_stream_cap",
  "stale_conn",
  "timeout",
  "revoked",
  "grant_expired",
  "aborted",
  "bad_response",
] as const;
export type EgressOpenErrorCode = (typeof EGRESS_OPEN_ERROR_CODES)[number];

/**
 * An openStream/CONNECT failure carrying the HTTP status the loopback CONNECT
 * proxy must answer the browser with. Thrown by the navigator ingress (and
 * mapped 1:1 by connect-proxy); the exclave answers the same statuses on the
 * wire, so browser-visible behavior is identical for local and remote
 * failures. `code` accepts any string on purpose: the exclave's CONNECT
 * error header is wire-controlled, and unknown codes must still propagate
 * (connect-proxy answers them with its safe default status).
 */
export class EgressOpenError extends Error {
  constructor(
    readonly code: EgressOpenErrorCode | (string & {}),
    readonly httpStatus: number,
    message?: string,
  ) {
    super(message ?? code);
    this.name = "EgressOpenError";
  }
}

/**
 * Format a CONNECT authority for the wire: bracket IPv6 literals, plain
 * host:port otherwise. Inverse of parseConnectAuthority.
 */
export function formatConnectAuthority(host: string, port: number): string {
  return host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
}

/**
 * Hostname/IPv4-literal shape of an UNBRACKETED host — letters, digits,
 * dot, hyphen, underscore, and no empty labels ("a..b", ".example.com",
 * "example.com."). Shared by parseConnectAuthority (unbracketed authority
 * host) and isIngressHost (port-less grant host) so the two boundaries
 * cannot drift.
 */
function isHostnameOrIPv4Literal(host: string): boolean {
  // Hostname/IPv4 charset — letters, digits, dot, hyphen, underscore.
  if (!/^[A-Za-z0-9._-]+$/.test(host)) return false;
  // No empty labels ("a..b", ".example.com", "example.com.").
  return !host.split(".").some((label) => label === "");
}

/**
 * Parse a CONNECT authority ("host:port" or "[v6]:port") into host + port.
 * Returns null on any malformed shape — callers fail closed. Bracketed IPv6
 * literals are unbracketed and validated with the strict IPv6 parser above
 * (zone IDs included); unbracketed hosts split at the LAST colon and must be
 * a hostname/IPv4 literal (any colon in an unbracketed host is rejected —
 * IPv6 requires brackets). The port must be strict decimal digits (no signs,
 * spaces or coercions).
 *
 * CR/LF/NUL/whitespace and other control characters are rejected anywhere
 * in the authority — it is echoed into HTTP request lines and Host headers,
 * so any control byte or space is a request-smuggling/injection vector.
 * Hostnames are restricted to [A-Za-z0-9._-] with no empty labels ("a..b").
 */
export function parseConnectAuthority(authority: string): { host: string; port: number } | null {
  if (authority.length === 0 || authority.length > 280) return null;
  // No control characters, DEL, or whitespace anywhere.
  // biome-ignore lint/suspicious/noControlCharactersInRegex: matching control characters is the point — they must be rejected
  if (/[\x00-\x20\x7f]/.test(authority)) return null;
  let host: string;
  let portText: string;
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    if (close === -1 || authority[close + 1] !== ":") return null;
    host = authority.slice(1, close);
    portText = authority.slice(close + 2);
    // Brackets are for IPv6 literals only — validate the unbracketed host
    // with the strict IPv6 parser (rejects "[not-an-ip]", "[example.com]",
    // malformed IPv6 such as "[2001:4860:::8888]" and zone IDs).
    if (parseIPv6(host) === null) return null;
  } else {
    const colon = authority.lastIndexOf(":");
    if (colon <= 0) return null;
    host = authority.slice(0, colon);
    portText = authority.slice(colon + 1);
    // An unbracketed host containing ":" is malformed — IPv6 literals
    // require brackets in an authority ("2001:4860::8888:443" must not
    // parse as host "2001:4860::8888" port 443).
    if (host.includes(":")) return null;
    if (!isHostnameOrIPv4Literal(host)) return null;
  }
  if (!/^[0-9]{1,5}$/.test(portText)) return null;
  const port = Number(portText);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  if (host.length === 0 || host.length > 253) return null;
  return { host, port };
}

/**
 * Port-less ingress-host validation for the grant boundaries (the exclave
 * client's browser.open grant DTO and the e2e grant file) — factored out of
 * parseConnectAuthority so a port-less host is NEVER run through the
 * authority parser (which would demand a port).
 *
 * Accepts DNS hostnames and IPv4 literals (the isHostnameOrIPv4Literal
 * shape parseConnectAuthority applies to an unbracketed authority host) and
 * BARE IPv6 literals validated with the strict IPv6 parser above. Rejects
 * control characters/whitespace/DEL, empty labels, malformed IPv6 (triple
 * colons, zone IDs, bad groups, bad embedded IPv4) and BRACKETED IPv6:
 * "[::1]" is authority syntax — here the port is a separate integer field,
 * so brackets are meaningless and would break the dialer (net.isIP would
 * not recognize the literal and a wrong TLS servername would be sent).
 */
export function isIngressHost(host: string): boolean {
  if (host.length === 0 || host.length > 253) return false;
  // No control characters, DEL, or whitespace anywhere.
  // biome-ignore lint/suspicious/noControlCharactersInRegex: matching control characters is the point — they must be rejected
  if (/[\x00-\x20\x7f]/.test(host)) return false;
  // Brackets are authority syntax, never part of a port-less host.
  if (host.includes("[") || host.includes("]")) return false;
  if (host.includes(":")) {
    // Bare IPv6 literal — the strict parser (rejects zone IDs, triple
    // colons, empty groups, malformed hex and bad embedded IPv4 octets).
    return parseIPv6(host) !== null;
  }
  return isHostnameOrIPv4Literal(host);
}

// ---------------------------------------------------------------------------
// Direct media artifacts over the egress ingress (:9444) — binary streaming
// Phase 0 (ticket bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq)
//
// Media payloads (screenshots and recordVideo .webm, whole or Range) never
// ride the JSON control plane, and the agent/exclave direct media path never
// routes through the Hub: the exclave dials the SAME per-stream TLS ingress
// with the SAME grant and downloads raw bytes with a header-only
// `GET /media/artifacts/:id`. (The separate operator-authenticated Hub admin
// relay — `GET /api/browser/sessions/:sessionId/artifacts/:artifactId`,
// Phase 1 — does stream artifact bytes to the Web UI; it is not the agent
// path.) No binary frames exist in packages/wire; the only control-plane
// change is the HELLO capability below.
// ---------------------------------------------------------------------------

/**
 * HELLO capability a client advertises to receive media (e.g. screenshots) as
 * an artifact descriptor fetched over the direct :9444 media channel instead
 * of inline base64 in the op result. Clients that do not advertise it keep
 * the legacy inline base64 path (<= 96 KiB ops-frame budget).
 */
export const BROWSER_DIRECT_MEDIA_CAPABILITY = "browser_direct_media_v1";

/** Media artifact download path prefix on the egress ingress (:9444). */
export const MEDIA_ARTIFACTS_PATH_PREFIX = "/media/artifacts/";

/** Full media artifact path for one artifact id. */
export function mediaArtifactPath(artifactId: string): string {
  return `${MEDIA_ARTIFACTS_PATH_PREFIX}${artifactId}`;
}

/** Artifact id shape: 128-bit random, hex-encoded (16 bytes). */
export const MEDIA_ARTIFACT_ID_RE = /^[0-9a-f]{32}$/;

/** sha256 digest shape (lowercase hex, 32 bytes) — the shared wire shape. */
export { SHA256_HEX_RE as MEDIA_SHA256_RE } from "./wire-shapes";

/**
 * MIME types the navigator may store as a media artifact (Phase 0: still
 * images; Phase 1 adds the opt-in Playwright `recordVideo` .webm capture;
 * downloads are stored as application/octet-stream).
 */
export const MEDIA_ARTIFACT_MIME_TYPES = [
  "image/jpeg",
  "image/webp",
  "image/png",
  "video/webm",
  "application/octet-stream",
] as const;

/** The MIME type every browser file download is stored and served as. */
export const DOWNLOAD_ARTIFACT_MIME_TYPE = "application/octet-stream";

/** Hard per-artifact size cap for still images (Phase 0 screenshot budget: 2 MiB binary). */
export const MEDIA_MAX_ARTIFACT_BYTES = 2 * 1024 * 1024;

/**
 * Hard per-artifact size cap for recorded video (Phase 1 `.webm`). Bounded
 * SEPARATELY from the 2 MiB image cap but still within the ~25 MiB
 * per-session quota, so one recording can never crowd out the store or the
 * navigator's mem_limit on its own.
 */
export const MEDIA_MAX_VIDEO_ARTIFACT_BYTES = 20 * 1024 * 1024;

/**
 * Hard per-artifact size cap for a browser file download (20 MiB). Sized like
 * the video cap so a single download fits inside the 25 MiB per-session quota
 * without threatening the navigator container's mem_limit; larger files are
 * refused mid-stream, never truncated.
 */
export const MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES = 20 * 1024 * 1024;

/** Per-MIME hard per-artifact byte cap the ArtifactStore enforces (refuse, never truncate). */
export function mediaMaxArtifactBytes(mimeType: string): number {
  if (mimeType === "video/webm") return MEDIA_MAX_VIDEO_ARTIFACT_BYTES;
  if (mimeType === DOWNLOAD_ARTIFACT_MIME_TYPE) return MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES;
  return MEDIA_MAX_ARTIFACT_BYTES;
}

/** Hard per-session artifact store quota (~25 MiB of RAM/tmpfs). */
export const MEDIA_SESSION_QUOTA_BYTES = 25 * 1024 * 1024;

/** Short artifact expiry (epoch ms); artifacts die with the session anyway. */
export const MEDIA_ARTIFACT_TTL_MS = 5 * 60_000;

/** Max concurrent active media downloads per session (separate from CONNECT). */
export const MAX_ACTIVE_MEDIA_STREAMS_PER_SESSION = 4;

/** Media-path rejection codes answered on the ingress (X-Muzzle-Error). */
export const MEDIA_ERROR_CODES = [
  "bad_request",
  "auth",
  "boot_id_mismatch",
  "revoked",
  "grant_expired",
  "not_found",
  "media_stream_cap",
  "range_not_satisfiable",
] as const;
export type MediaErrorCode = (typeof MEDIA_ERROR_CODES)[number];

/** HTTP status answered per media-path rejection code. */
export const MEDIA_ERROR_STATUS: Record<MediaErrorCode, number> = {
  bad_request: 400,
  auth: 401,
  boot_id_mismatch: 409,
  revoked: 410,
  grant_expired: 410,
  not_found: 404,
  media_stream_cap: 429,
  range_not_satisfiable: 416,
};

// ---------------------------------------------------------------------------
// HTTP Range (RFC 9110 §14) for the media artifact routes — Phase 1
//
// Both artifact surfaces (the :9444 ingress `GET /media/artifacts/:id` and
// the :9300 control-API `GET /sessions/:id/artifacts/:id`) accept an
// optional single-range `Range` header and answer 206 with `Content-Range`,
// `Accept-Ranges: bytes` and an exact `Content-Length`. Multi-range requests
// and unsatisfiable ranges answer 416 with `Content-Range: bytes */total`;
// syntactically invalid Range headers answer 400 (bad_request). The header
// SHAPE is DTO-validated at each HTTP surface (@muzzle/validator); the
// classification below is the shared domain logic over the validated string.
// ---------------------------------------------------------------------------

/**
 * Charset-level shape of a Range header the media routes accept at the DTO
 * layer: unit `bytes=` plus a spec of digits, dashes and commas, with the
 * optional whitespace (OWS: space/tab) RFC 9110 allows around the commas of
 * a multi-range set. Finer classification (single vs multi, satisfiable vs
 * not) is domain logic in resolveMediaRange below — the DTO only guarantees
 * a well-typed string.
 *
 * The lookahead keeps the pre-OWS contract exactly: every header the old
 * `^bytes=[0-9,-]+$` accepted still matches (including empty list elements
 * like a trailing comma), and whitespace stays invalid everywhere EXCEPT
 * immediately around a comma — around the dash or after `bytes=` it is
 * still rejected, as RFC 9110 requires.
 */
export const MEDIA_RANGE_HEADER_RE =
  /^bytes=(?=[0-9 \t,-]*[0-9,-])[0-9-]*(?:[ \t]*,[ \t]*[0-9-]*)*$/;

/** Inclusive byte range [start, end] into an artifact of `total` bytes. */
export interface MediaByteRange {
  start: number;
  end: number;
}

export type MediaRangeResolution =
  | { kind: "none" }
  | { kind: "range"; start: number; end: number }
  | { kind: "syntax" }
  | { kind: "multi" }
  | { kind: "unsatisfiable" };

/**
 * Classify a (DTO-validated) Range header against a representation of
 * `totalBytes` bytes (>= 1 — artifacts are never empty). Supports exactly the
 * three single-range forms of RFC 9110: `bytes=start-end`, `bytes=start-` and
 * `bytes=-suffix`. Ranges are BOUNDED by the artifact size: `end` clamps to
 * total-1 and a suffix >= total yields the whole artifact. `bytes=0-` on an
 * empty representation or a zero suffix is unsatisfiable (416); a
 * last-byte-pos < first-byte-pos spec is invalid syntax (400); a comma
 * (multi-range) is rejected as 416 per the Phase 1 contract (single range
 * only — never a multipart/byteranges answer).
 *
 * This is wire semantics (packages/protocol is dependency-free), not DTO
 * shape validation — the AGENTS.md documented exception for low-level wire
 * framing; every HTTP surface still DTO-validates the header string first.
 */
export function resolveMediaRange(
  header: string | null | undefined,
  totalBytes: number,
): MediaRangeResolution {
  if (header === null || header === undefined || header === "") return { kind: "none" };
  if (!MEDIA_RANGE_HEADER_RE.test(header)) return { kind: "syntax" };
  const spec = header.slice("bytes=".length);
  if (spec.includes(",")) return { kind: "multi" };
  const dash = spec.indexOf("-");
  if (dash === -1) return { kind: "syntax" };
  const startText = spec.slice(0, dash);
  const endText = spec.slice(dash + 1);
  if (startText === "" && endText === "") return { kind: "syntax" };
  // A total that is not a safe positive integer is a caller bug, not a range
  // property — answer syntax (400), never let it flow into arithmetic.
  if (!Number.isSafeInteger(totalBytes) || totalBytes < 1) return { kind: "syntax" };
  if (startText === "") {
    // Suffix form: bytes=-N
    if (!/^[0-9]+$/.test(endText)) return { kind: "syntax" };
    const suffix = Number(endText);
    if (!Number.isSafeInteger(suffix)) return { kind: "syntax" };
    if (suffix === 0) return { kind: "unsatisfiable" };
    const start = suffix >= totalBytes ? 0 : totalBytes - suffix;
    return { kind: "range", start, end: totalBytes - 1 };
  }
  if (!/^[0-9]+$/.test(startText)) return { kind: "syntax" };
  const start = Number(startText);
  if (!Number.isSafeInteger(start)) return { kind: "syntax" };
  if (endText !== "") {
    if (!/^[0-9]+$/.test(endText)) return { kind: "syntax" };
    const end = Number(endText);
    if (!Number.isSafeInteger(end)) return { kind: "syntax" };
    if (end < start) return { kind: "syntax" };
    if (start >= totalBytes) return { kind: "unsatisfiable" };
    return { kind: "range", start, end: Math.min(end, totalBytes - 1) };
  }
  if (start >= totalBytes) return { kind: "unsatisfiable" };
  return { kind: "range", start, end: totalBytes - 1 };
}

/** `Content-Range` value for a satisfied single range: `bytes start-end/total`. */
export function mediaContentRange(start: number, end: number, total: number): string {
  return `bytes ${start}-${end}/${total}`;
}

/** `Content-Range` value for a 416 answer (unsatisfiable: star slash total). */
export function mediaUnsatisfiableContentRange(total: number): string {
  return `bytes */${total}`;
}

/** The Range header value for one client-side range request (single range). */
export function formatMediaRangeHeader(range: {
  start?: number;
  end?: number;
  suffix?: number;
}): string {
  if (range.suffix !== undefined) return `bytes=-${range.suffix}`;
  if (range.start === undefined) return "bytes=0-";
  return range.end === undefined ? `bytes=${range.start}-` : `bytes=${range.start}-${range.end}`;
}

/**
 * A media artifact descriptor: metadata ONLY — never the bytes or their
 * base64. The navigator stores the artifact (session-scoped RAM store) and
 * returns this; the Hub passes it through in the op result (clients that
 * advertised BROWSER_DIRECT_MEDIA_CAPABILITY) and records it in the audit
 * row before the exclave fetches the bytes. `artifactId` is a random 128-bit
 * id bound to (sessionId, exclaveId, hubBootId, expiresAt).
 */
export interface MediaArtifactDescriptor {
  artifactId: string;
  mimeType: string;
  byteLength: number;
  sha256: string;
  /** Epoch ms when the artifact expires (and the grant-bound fetch dies). */
  expiresAt: number;
  /**
   * Present on download artifacts only: the sanitized basename of the
   * downloaded file (never a path -- see sanitizeDownloadFilename). Kept
   * Unicode here (descriptor/UI/local path show the real name); the media
   * surfaces emit it as an ASCII-only `Content-Disposition: attachment`
   * header via downloadContentDisposition (RFC 5987 `filename*` when the
   * name is not printable ASCII).
   */
  filename?: string;
}

/**
 * A browser file download descriptor: a media artifact descriptor whose
 * `filename` is always present (metadata ONLY — never the bytes). navigate/
 * act return it under `download`; the exclave fetches the bytes separately
 * over the direct :9444 media path and verifies sha256.
 */
export interface DownloadArtifactDescriptor extends MediaArtifactDescriptor {
  filename: string;
}

/** Max length of a sanitized download filename (wire shape + store cap). */
export const DOWNLOAD_FILENAME_MAX_LENGTH = 128;

/** Fallback filename when sanitization leaves nothing usable. */
export const DOWNLOAD_FILENAME_FALLBACK = "download.bin";

/**
 * Wire shape of an ALREADY-SANITIZED download filename (the DTO layer checks
 * this; producers must run sanitizeDownloadFilename first): 1-128 chars, no
 * leading dot, no path separators, no control chars/DEL, no quotes or
 * semicolons — the set that is safe to echo into a quoted
 * `Content-Disposition` filename and to hand to a local filesystem API.
 */
// biome-ignore lint/suspicious/noControlCharactersInRegex: matching control characters is the point — they must be rejected
export const DOWNLOAD_FILENAME_RE = /^(?!\.)[^\x00-\x1f\x7f\\/"';]{1,128}$/;

/**
 * Sanitize an untrusted suggested download filename (e.g. Playwright's
 * `download.suggestedFilename()`, which mirrors the remote
 * `Content-Disposition`) into a safe basename:
 *
 * - basename only — everything up to the last `/` or `\` is dropped;
 * - path separators, control chars (\x00-\x1f), DEL, quotes and semicolons
 *   are stripped (header-injection and traversal safe);
 * - leading dots are stripped (".", ".." and dotfiles);
 * - capped at DOWNLOAD_FILENAME_MAX_LENGTH chars;
 * - falls back to DOWNLOAD_FILENAME_FALLBACK when nothing usable remains.
 *
 * The result always matches DOWNLOAD_FILENAME_RE. This is domain logic over
 * an untrusted external string, not DTO shape validation (AGENTS.md
 * documented exception: OS/external formats).
 */
export function sanitizeDownloadFilename(suggested: string): string {
  let name = suggested;
  const lastSep = Math.max(name.lastIndexOf("/"), name.lastIndexOf("\\"));
  if (lastSep !== -1) name = name.slice(lastSep + 1);
  // biome-ignore lint/suspicious/noControlCharactersInRegex: matching control characters is the point — they must be stripped
  name = name.replace(/[\x00-\x1f\x7f\\/"';]/g, "");
  name = name.replace(/^\.+/, "");
  if (name.length > DOWNLOAD_FILENAME_MAX_LENGTH) {
    name = name.slice(0, DOWNLOAD_FILENAME_MAX_LENGTH);
  }
  return name === "" ? DOWNLOAD_FILENAME_FALLBACK : name;
}

/**
 * RFC 5987 attr-char (section 3.2): the characters that may appear
 * unescaped in an ext-value -- ALPHA / DIGIT / "!" / "#" / "$" / "&" /
 * "+" / "-" / "." / "^" / "_" / "`" / "|" / "~".
 */
const RFC5987_ATTR_CHARS = new Set(
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$&+-.^_`|~",
);

/** Shared UTF-8 encoder for the RFC 5987 percent-encoding below. */
const UTF8_ENCODER = new TextEncoder();

/**
 * Percent-encode a string as an RFC 5987 ext-value (UTF-8, uppercase hex).
 * Attr-char code points ride through verbatim; everything else is encoded
 * byte-by-byte. Iterating code points (not UTF-16 units) keeps surrogate
 * pairs intact, and TextEncoder maps a lone surrogate to U+FFFD, so this
 * never throws -- a defensive property direct callers rely on.
 */
function encodeRFC5987Value(value: string): string {
  let out = "";
  for (const ch of value) {
    if (RFC5987_ATTR_CHARS.has(ch)) {
      out += ch;
      continue;
    }
    for (const byte of UTF8_ENCODER.encode(ch)) {
      out += `%${byte.toString(16).toUpperCase().padStart(2, "0")}`;
    }
  }
  return out;
}

/**
 * The ASCII-only `filename=` fallback for a name that cannot ride a header
 * verbatim: printable ASCII (0x20-0x7E) except `"` and `\` is kept, every
 * other code point becomes a single `_`. Never empty -- an empty input
 * yields `download`.
 */
function asciiFilenameFallback(filename: string): string {
  let out = "";
  for (const ch of filename) {
    const cp = ch.codePointAt(0) ?? 0;
    out += cp >= 0x20 && cp <= 0x7e && ch !== '"' && ch !== "\\" ? ch : "_";
  }
  return out === "" ? "download" : out;
}

/**
 * The `Content-Disposition` header value for a download artifact. The
 * result is ALWAYS plain ASCII (no code point above 0x7E, no CR/LF, no raw
 * quotes or backslashes inside the values), so `res.writeHead` can never
 * throw ERR_INVALID_CHAR on it -- a non-ASCII name used to destroy the
 * media socket mid-response ("socket hang up" on the fetch side).
 *
 * - A printable-ASCII name without `"` or `\` keeps the legacy quoted-string
 *   form verbatim: `attachment; filename="report.pdf"`.
 * - Any other name (non-ASCII Unicode, or header-unsafe characters from a
 *   direct caller that skipped sanitizeDownloadFilename) gets an ASCII-only
 *   fallback plus the RFC 5987/6266 `filename*` ext-value carrying the exact
 *   UTF-8 name, e.g. `attachment; filename="____.torrent";
 *   filename*=UTF-8''%D1%82%D0%B5%D1%81%D1%82.torrent`. Modern clients
 *   prefer `filename*` and recover the real name; legacy clients save under
 *   the fallback.
 *
 * The descriptor/UI/local filesystem keep the Unicode name itself -- only
 * the header value is ASCII-folded. Callers are expected to pass an
 * already-sanitized name (DOWNLOAD_FILENAME_RE); the fallback and the
 * ext-value encoding keep direct callers header-safe regardless.
 */
export function downloadContentDisposition(filename: string): string {
  if (/^[\x20-\x7e]+$/.test(filename) && !/["\\]/.test(filename)) {
    return `attachment; filename="${filename}"`;
  }
  if (filename === "") return 'attachment; filename="download"';
  return `attachment; filename="${asciiFilenameFallback(filename)}"; filename*=UTF-8''${encodeRFC5987Value(filename)}`;
}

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
  /** Per-session 256-bit random token (hex), compared timing-safe at phase 1. */
  token: string;
  /** Epoch milliseconds; the session lifetime bound (no renewal). */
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
  /** Destination ports the exclave policy dialer allows (HTTPS: [443]). */
  allowedPorts: number[];
}
