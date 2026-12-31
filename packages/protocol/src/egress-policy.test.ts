import { describe, expect, test } from "bun:test";
import net from "node:net";
import {
  DOWNLOAD_FILENAME_FALLBACK,
  DOWNLOAD_FILENAME_MAX_LENGTH,
  DOWNLOAD_FILENAME_RE,
  downloadContentDisposition,
  EGRESS_ALLOWED_PORTS,
  EGRESS_CONNECT_ERROR_CODES,
  EGRESS_CONNECT_ERROR_STATUS,
  EGRESS_HEADER_ERROR,
  EGRESS_HEADER_GRANT_EXPIRES_AT,
  EGRESS_HEADER_HUB_BOOT_ID,
  EGRESS_HEADER_SESSION_ID,
  EGRESS_READY_ERROR_CODES,
  EGRESS_READY_ERROR_STATUS,
  EGRESS_READY_PATH,
  EGRESS_UPGRADE_TOKEN,
  EgressOpenError,
  formatConnectAuthority,
  formatMediaRangeHeader,
  isEgressAllowedPorts,
  isIngressHost,
  isPublicIp,
  MEDIA_ARTIFACT_MIME_TYPES,
  MEDIA_ERROR_STATUS,
  MEDIA_MAX_ARTIFACT_BYTES,
  MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES,
  MEDIA_MAX_VIDEO_ARTIFACT_BYTES,
  MEDIA_RANGE_HEADER_RE,
  MEDIA_SESSION_QUOTA_BYTES,
  type MediaRangeResolution,
  mediaContentRange,
  mediaMaxArtifactBytes,
  mediaUnsatisfiableContentRange,
  parseConnectAuthority,
  resolveMediaRange,
  sanitizeDownloadFilename,
} from "./egress-policy";

describe("isPublicIp (DNS rebinding / SSRF protection)", () => {
  test("accepts public IPv4 and global-unicast IPv6 addresses", () => {
    for (const ip of [
      "8.8.8.8",
      "1.1.1.1",
      "93.184.216.34",
      "2001:4860:4860::8888",
      "2606:4700:4700::1111",
      "2000::1", // inside 2000::/3, not special-use
    ]) {
      expect(isPublicIp(ip), ip).toBe(true);
    }
  });

  test("denies IPv4 special-use ranges", () => {
    // loopback, RFC1918, link-local, CGNAT, multicast, reserved, unspecified,
    // documentation/test nets, 6to4 relay anycast.
    for (const ip of [
      "127.0.0.1",
      "127.1.2.3",
      "10.0.0.1",
      "10.255.255.255",
      "172.16.0.1",
      "172.31.255.255",
      "192.168.0.1",
      "192.168.255.255",
      "169.254.0.1",
      "100.64.0.1",
      "100.127.255.255",
      "224.0.0.1",
      "240.0.0.1",
      "0.0.0.0",
      "192.0.2.1",
      "198.51.100.1",
      "203.0.113.1",
      "192.88.99.1",
    ]) {
      expect(isPublicIp(ip), ip).toBe(false);
    }
  });

  test("denies IPv6 special-use, transition and non-global ranges", () => {
    // loopback, unspecified, link-local, ULA, multicast, outside 2000::/3,
    // IPv4-compatible, NAT64, Teredo, 6to4, site-local, discard-only,
    // benchmarking, ORCHID, documentation.
    for (const ip of [
      "::1",
      "::",
      "fe80::1",
      "fc00::1",
      "fd00::1",
      "ff02::1",
      "4000::1",
      "8000::1",
      "e000::1",
      "0::1",
      "0:0:0:0:0:0:0:1",
      "64:ff9b::7f00:1",
      "64:ff9b::808:808",
      "64:ff9b:1::1",
      "2001::1",
      "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
      "2002::1",
      "2002:7f00:1::1",
      "fec0::1",
      "fec0:0:0:1::1",
      "100::1",
      "2001:2::1",
      "2001:10::1",
      "2001:db8::1",
      "1:2:3:4:5:6:7:8",
    ]) {
      expect(isPublicIp(ip), ip).toBe(false);
    }
  });

  test("denies ALL IPv4-mapped IPv6, dotted-quad and hex forms (the /96 is blocked)", () => {
    // Even a public embedded IPv4 is denied — the 2000::/3 allowlist does not
    // enumerate mapped forms at all (RFC 2765).
    for (const ip of [
      "::ffff:127.0.0.1",
      "::ffff:192.168.1.1",
      "::ffff:10.0.0.1",
      "::ffff:8.8.8.8",
      "::ffff:7f00:1", // hex form of ::ffff:127.0.0.1
      "::ffff:a00:1",
      "::ffff:c0a8:101",
      "::ffff:808:808",
    ]) {
      expect(isPublicIp(ip), ip).toBe(false);
    }
  });

  test("denies strict-syntax violations, zone IDs and malformed IPs", () => {
    // Leading zeros/signs/spaces/out-of-range octets (also inside IPv6
    // dotted-quads), triple colons, bad compressions, malformed hex groups,
    // zone IDs (net.isIP accepts them; the range policy rejects them).
    for (const ip of [
      "01.2.3.4",
      "1.2.3.04",
      "1.2.3.4 ",
      " 1.2.3.4",
      "+1.2.3.4",
      "1.2.3.256",
      "1.2.3.-4",
      "2001:4860::0177.0.0.1",
      "2001:4860::0x7f.0.0.1",
      "2001:4860::1.2.3.256",
      "not-an-ip",
      "256.1.1.1",
      "1.2.3",
      "2001:4860:::8888",
      "2001:4860::8888:",
      ":2001:4860::8888",
      "2001::4860::8888",
      "2001:486g::1",
      "fe80::1%eth0",
      "fe80::1%25eth0",
      "2001:4860::8888%eth0",
      "12345::1",
      "1:2:3:4:5:6:7:8:9",
      "",
    ]) {
      expect(isPublicIp(ip), ip).toBe(false);
    }
  });

  test("isPublicIp agrees with net.isIP on syntax (net.isIP==0 => false)", () => {
    const invalid = [
      "2001:4860:::8888",
      "2001:4860::8888:",
      ":2001:4860::8888",
      "2001::4860::8888",
      "2001:486g::1",
      "12345::1",
      "1:2:3:4:5:6:7:8:9",
      "2001:4860::0177.0.0.1",
      "2001:4860::0x7f.0.0.1",
      "2001:4860::1.2.3.256",
      "not-an-ip",
      "1.2.3",
      "256.1.1.1",
      "01.2.3.4",
      "",
    ];
    for (const c of invalid) {
      expect(net.isIP(c)).toBe(0);
      expect(isPublicIp(c)).toBe(false);
    }
    // Syntactically valid addresses still follow the range policy
    // (valid syntax does not imply public).
    const valid: Array<[string, number, boolean]> = [
      ["2001:4860:4860::8888", 6, true],
      ["2606:4700:4700::1111", 6, true],
      ["2000::1", 6, true],
      ["1:2:3:4:5:6:7:8", 6, false], // outside 2000::/3
      ["::1", 6, false], // loopback
      ["fe80::1", 6, false], // link-local
      ["::ffff:8.8.8.8", 6, false], // IPv4-mapped
      ["8.8.8.8", 4, true],
      ["127.0.0.1", 4, false],
    ];
    for (const [c, isip, expected] of valid) {
      expect(net.isIP(c)).toBe(isip);
      expect(isPublicIp(c)).toBe(expected);
    }
  });
});

describe("HTTP CONNECT over TLS wire constants", () => {
  test("upgrade token, ready path and allowed ports are stable wire contract", () => {
    expect(EGRESS_UPGRADE_TOKEN).toBe("muzzle-egress-connect");
    expect(EGRESS_READY_PATH).toBe("/egress/ready");
    expect([...EGRESS_ALLOWED_PORTS]).toEqual([443]);
  });

  test("header names are lower-case wire contract", () => {
    expect(EGRESS_HEADER_SESSION_ID).toBe("x-muzzle-session-id");
    expect(EGRESS_HEADER_HUB_BOOT_ID).toBe("x-muzzle-hub-boot-id");
    expect(EGRESS_HEADER_GRANT_EXPIRES_AT).toBe("x-muzzle-grant-expires-at");
    expect(EGRESS_HEADER_ERROR).toBe("x-muzzle-error");
  });

  test("phase-1 error codes map to standard statuses", () => {
    expect([...EGRESS_READY_ERROR_CODES]).toEqual([
      "bad_request",
      "auth",
      "boot_id_mismatch",
      "revoked",
      "grant_expired",
      "pool_full",
    ]);
    const statuses: Array<[keyof typeof EGRESS_READY_ERROR_STATUS, number]> = [
      ["bad_request", 400],
      ["auth", 401],
      ["boot_id_mismatch", 409],
      ["revoked", 410],
      ["grant_expired", 410],
      ["pool_full", 429],
    ];
    for (const [code, status] of statuses) {
      expect(EGRESS_READY_ERROR_STATUS[code], code).toBe(status);
    }
  });

  test("phase-2 error codes map to standard statuses", () => {
    expect([...EGRESS_CONNECT_ERROR_CODES]).toEqual([
      "bad_authority",
      "policy_denied",
      "dial_failed",
    ]);
    const statuses: Array<[keyof typeof EGRESS_CONNECT_ERROR_STATUS, number]> = [
      ["bad_authority", 400],
      ["policy_denied", 403],
      ["dial_failed", 502],
    ];
    for (const [code, status] of statuses) {
      expect(EGRESS_CONNECT_ERROR_STATUS[code], code).toBe(status);
    }
  });

  test("EgressOpenError carries code + httpStatus", () => {
    const err = new EgressOpenError("policy_denied", 403);
    expect(err.code).toBe("policy_denied");
    expect(err.httpStatus).toBe(403);
    expect(err.message).toBe("policy_denied");
    expect(err.name).toBe("EgressOpenError");
  });

  describe("isEgressAllowedPorts (shared grant-boundary predicate)", () => {
    test("accepts the canonical HTTPS-only list", () => {
      expect(isEgressAllowedPorts([443])).toBe(true);
      expect(isEgressAllowedPorts([...EGRESS_ALLOWED_PORTS])).toBe(true);
    });

    test("rejects every other port list and non-array value", () => {
      const rejected: unknown[] = [
        [80],
        [8443],
        [443, 80],
        [80, 443],
        [0],
        [65_536],
        [1],
        [44.3],
        [Number.NaN],
        [Number.POSITIVE_INFINITY],
        ["443"],
        [null],
        [undefined],
        [true],
        [{}],
        [],
        "443",
        443,
        null,
        undefined,
        { length: 1, 0: 443 },
      ];
      for (const value of rejected) {
        expect(isEgressAllowedPorts(value), JSON.stringify(value)).toBe(false);
      }
    });
  });
});

describe("parseConnectAuthority", () => {
  test("parses host:port, bracketed IPv6 and valid hostname characters", () => {
    const valid: Array<[string, { host: string; port: number }]> = [
      ["example.com:443", { host: "example.com", port: 443 }],
      ["127.0.0.1:8443", { host: "127.0.0.1", port: 8443 }],
      ["[2001:4860:4860::8888]:443", { host: "2001:4860:4860::8888", port: 443 }],
      ["[::1]:443", { host: "::1", port: 443 }],
      ["[::ffff:8.8.8.8]:8443", { host: "::ffff:8.8.8.8", port: 8443 }],
      // Underscores, hyphens and digits remain valid hostname characters.
      ["my_host-example.com:443", { host: "my_host-example.com", port: 443 }],
      // Re-pinned from the pre-parameterization suite, which asserted these
      // twice (once per rejecting test that ends on a valid control).
      ["127.0.0.1:8443", { host: "127.0.0.1", port: 8443 }],
      ["[2001:4860:4860::8888]:443", { host: "2001:4860:4860::8888", port: 443 }],
    ];
    for (const [authority, expected] of valid) {
      expect(parseConnectAuthority(authority), authority).toEqual(expected);
    }
  });

  test("rejects malformed authorities", () => {
    for (const authority of [
      "",
      "example.com", // no port
      ":443", // empty host
      "example.com:", // empty port
      "example.com:0", // port 0
      "example.com:65536", // port too big
      "example.com:44a3", // non-digit port
      "example.com:+443", // signed port
      "[::1]443", // missing colon after bracket
      "[example.com]:443", // brackets without IPv6
      "[::1", // unclosed bracket
      "2001:4860::8888:443", // unbracketed IPv6 must not parse as host + port
      "::1:443",
      "[not-an-ip]:443", // bracketed hosts are validated as strict IPv6
      "[2001:4860:::8888]:443",
      "[2001:4860::8888:]:443",
      "[127.0.0.1]:443", // brackets are for IPv6
    ]) {
      expect(parseConnectAuthority(authority), authority).toBeNull();
    }
  });

  test("rejects CR/LF/NUL/whitespace anywhere in the authority", () => {
    for (const authority of [
      "example.com:443\r\n",
      "example.com:443\r\nX-Evil: 1",
      "example.com:443\n",
      "exa\rmple.com:443",
      "example.com:443\u0000",
      "exam ple.com:443",
      " example.com:443",
      "example.com :443",
      "example.com:44 3",
      "example.com:443\t",
      "[::1]:44 3",
    ]) {
      expect(parseConnectAuthority(authority), JSON.stringify(authority)).toBeNull();
    }
  });

  test("rejects invalid host characters and empty labels", () => {
    for (const authority of [
      "a..b:443", // empty label
      ".example.com:443", // leading dot
      "example.com.:443", // trailing dot
      "exa%mple.com:443", // bad charset
      "exa/mple.com:443",
      "user@example.com:443",
    ]) {
      expect(parseConnectAuthority(authority), authority).toBeNull();
    }
  });
});

describe("isIngressHost (port-less grant host, F04)", () => {
  test("accepts DNS hostnames, IPv4 literals and bare IPv6 literals", () => {
    for (const host of [
      "navigator.example",
      "example.com",
      "my_host-example.com",
      "127.0.0.1",
      "192.168.0.1",
      "a",
      "::1",
      "2001:4860:4860::8888",
      "::ffff:8.8.8.8",
      "2001:db8::1",
      "fe80::1",
    ]) {
      expect(isIngressHost(host), host).toBe(true);
    }
  });

  test("rejects bracketed IPv6, control characters, bad charset and malformed IPv6", () => {
    for (const host of [
      "[::1]",
      "[2001:4860::8888]",
      "[::1",
      "::1]",
      "exa mple.com",
      " example.com",
      "example.com ",
      "exam\tple.com",
      "evil\r\nhost",
      "host\u0000",
      "host\u007f",
      "",
      "a..b",
      ".example.com",
      "example.com.",
      "exa%mple.com",
      "exa/mple.com",
      "user@example.com",
      "host:9444",
      "x".repeat(254),
      "2001:4860:::8888",
      "2001:4860::8888:",
      ":2001:4860::8888",
      "1::2::3",
      "fe80::1%eth0",
      "12345::1",
      "gg::1",
      "::ffff:999.1.1.1",
    ]) {
      expect(isIngressHost(host), host).toBe(false);
    }
  });

  test("every accepted host round-trips through the CONNECT authority wire", () => {
    // The navigator formats the dial target with formatConnectAuthority and
    // the exclave parses it with parseConnectAuthority — a host the grant
    // DTO accepts must survive that round-trip exactly.
    for (const host of ["navigator.example", "127.0.0.1", "2001:4860:4860::8888", "::1"]) {
      expect(isIngressHost(host)).toBe(true);
      expect(parseConnectAuthority(formatConnectAuthority(host, 9444))).toEqual({
        host,
        port: 9444,
      });
    }
  });
});

describe("media artifacts: MIME types, per-MIME caps, error statuses", () => {
  test("video/webm is an accepted artifact MIME with its own bounded cap", () => {
    expect(MEDIA_ARTIFACT_MIME_TYPES).toContain("video/webm");
    expect(mediaMaxArtifactBytes("video/webm")).toBe(MEDIA_MAX_VIDEO_ARTIFACT_BYTES);
    expect(mediaMaxArtifactBytes("image/jpeg")).toBe(MEDIA_MAX_ARTIFACT_BYTES);
    expect(mediaMaxArtifactBytes("image/png")).toBe(MEDIA_MAX_ARTIFACT_BYTES);
    // The video cap stays within the per-session quota.
    expect(MEDIA_MAX_VIDEO_ARTIFACT_BYTES).toBeLessThanOrEqual(25 * 1024 * 1024);
    expect(MEDIA_MAX_VIDEO_ARTIFACT_BYTES).toBeGreaterThan(MEDIA_MAX_ARTIFACT_BYTES);
  });

  test("application/octet-stream is an accepted artifact MIME with the 20 MiB download cap", () => {
    expect(MEDIA_ARTIFACT_MIME_TYPES).toContain("application/octet-stream");
    expect(mediaMaxArtifactBytes("application/octet-stream")).toBe(
      MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES,
    );
    // The download cap stays within the per-session quota and above the
    // image cap, exactly like the video cap.
    expect(MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES).toBeLessThanOrEqual(MEDIA_SESSION_QUOTA_BYTES);
    expect(MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES).toBeGreaterThan(MEDIA_MAX_ARTIFACT_BYTES);
    // Images keep their 2 MiB cap.
    expect(mediaMaxArtifactBytes("image/jpeg")).toBe(MEDIA_MAX_ARTIFACT_BYTES);
  });

  test("the media error table answers 416 for unsatisfiable ranges", () => {
    expect(MEDIA_ERROR_STATUS.range_not_satisfiable).toBe(416);
  });
});

describe("resolveMediaRange (RFC 9110 single ranges, Phase 1)", () => {
  test("no header resolves to none (a plain 200 answer)", () => {
    for (const header of [undefined, null, ""]) {
      expect(resolveMediaRange(header, 100)).toEqual({ kind: "none" });
    }
  });

  test("range specs resolve inclusively, clamp and suffix from the end", () => {
    const cases: Array<[string, number, MediaRangeResolution]> = [
      ["bytes=0-9", 100, { kind: "range", start: 0, end: 9 }],
      ["bytes=10-999", 100, { kind: "range", start: 10, end: 99 }], // clamps end to total-1
      ["bytes=99-99", 100, { kind: "range", start: 99, end: 99 }],
      ["bytes=42-", 100, { kind: "range", start: 42, end: 99 }],
      ["bytes=0-", 100, { kind: "range", start: 0, end: 99 }],
      ["bytes=-10", 100, { kind: "range", start: 90, end: 99 }],
      ["bytes=-1", 100, { kind: "range", start: 99, end: 99 }],
      ["bytes=-1000", 100, { kind: "range", start: 0, end: 99 }], // suffix >= total
      ["bytes=0-99", 100, { kind: "range", start: 0, end: 99 }],
    ];
    for (const [header, total, expected] of cases) {
      expect(resolveMediaRange(header, total), header).toEqual(expected);
    }
  });

  test("unsatisfiable ranges resolve as unsatisfiable (416)", () => {
    for (const header of ["bytes=100-", "bytes=100-200", "bytes=-0"]) {
      expect(resolveMediaRange(header, 100).kind, header).toBe("unsatisfiable");
    }
    // Safe-integer bounds still resolve normally.
    expect(
      resolveMediaRange(`bytes=${Number.MAX_SAFE_INTEGER}-`, Number.MAX_SAFE_INTEGER).kind,
    ).toBe("unsatisfiable");
  });

  test("non-safe-integer totals and bounds resolve as syntax (no precision loss)", () => {
    // A total that is not a safe positive integer is a caller bug -> syntax.
    for (const total of [0, -5, Number.MAX_SAFE_INTEGER + 1, 1.5, Number.NaN]) {
      expect(resolveMediaRange("bytes=0-", total).kind, String(total)).toBe("syntax");
    }
    // Digit strings beyond the safe-integer range must not lose precision.
    const huge = String(Number.MAX_SAFE_INTEGER + 1);
    for (const header of [`bytes=${huge}-`, `bytes=0-${huge}`, `bytes=-${huge}`]) {
      expect(resolveMediaRange(header, 100).kind, header).toBe("syntax");
    }
  });

  test("invalid syntax resolves as syntax (400)", () => {
    for (const header of [
      "bytes=",
      "bytes=-",
      "bytes=5-2", // last < first
      "bytes=abc-def",
      "bytes=1-2-3",
      "items=0-1",
      "bytes= 0-1",
    ]) {
      expect(resolveMediaRange(header, 100).kind, header).toBe("syntax");
    }
  });

  test("multi-range requests resolve as multi (416, never multipart)", () => {
    // RFC 9110 optional whitespace around the commas is accepted and still
    // classified as multi (A37: an OWS multi-range must answer 416, not 400).
    for (const header of [
      "bytes=0-1,3-4",
      "bytes=0-1,",
      "bytes=0-1, 3-4",
      "bytes=0-1 , 3-4",
      "bytes=0-10, 20-30",
      "bytes=0-1,\t3-4",
    ]) {
      expect(resolveMediaRange(header, 100).kind, header).toBe("multi");
    }
  });

  test("the header charset regex accepts only bytes specs", () => {
    const cases: Array<[string, boolean]> = [
      ["bytes=0-1", true],
      ["bytes=-5", true],
      ["bytes=0-1,3-4", true], // classified as multi below
      ["bytes=0-1, 3-4", true], // OWS around commas (RFC 9110) is accepted
      ["bytes=0-1 ,3-4", true],
      ["bytes=0-1,\t3-4", true],
      ["bytes=abc", false],
      ["bytes=0-1 ", false], // ...but whitespace anywhere else stays invalid
      ["bytes=0 - 1", false],
      ["bytes= 0-1", false],
      ["items=0-1", false],
    ];
    for (const [header, expected] of cases) {
      expect(MEDIA_RANGE_HEADER_RE.test(header), header).toBe(expected);
    }
  });

  test("Content-Range formatters and the client Range header builder", () => {
    expect(mediaContentRange(0, 9, 100)).toBe("bytes 0-9/100");
    expect(mediaUnsatisfiableContentRange(100)).toBe("bytes */100");
    expect(formatMediaRangeHeader({ start: 5, end: 9 })).toBe("bytes=5-9");
    expect(formatMediaRangeHeader({ start: 5 })).toBe("bytes=5-");
    expect(formatMediaRangeHeader({ suffix: 10 })).toBe("bytes=-10");
    expect(formatMediaRangeHeader({})).toBe("bytes=0-");
    // Round-trip: a built header resolves to the requested range.
    expect(resolveMediaRange(formatMediaRangeHeader({ start: 5, end: 9 }), 100)).toEqual({
      kind: "range",
      start: 5,
      end: 9,
    });
    expect(resolveMediaRange(formatMediaRangeHeader({ suffix: 10 }), 100)).toEqual({
      kind: "range",
      start: 90,
      end: 99,
    });
  });
});

/** True when every code point of the value is plain ASCII (<= 0x7E). */
function isAsciiOnly(value: string): boolean {
  return [...value].every((ch) => (ch.codePointAt(0) ?? 0) <= 0x7e);
}

/** Extract and decode the RFC 5987 `filename*` ext-value of a disposition. */
function decodeFilenameStar(disposition: string): string | null {
  const match = /; filename\*=UTF-8''([^;]*)$/.exec(disposition);
  return match === null ? null : decodeURIComponent(match[1] ?? "");
}

/** Extract the ASCII fallback of the `filename="..."` parameter. */
function fallbackFilename(disposition: string): string | null {
  const match = /^attachment; filename="([^"]*)"/.exec(disposition);
  return match === null ? null : (match[1] ?? "");
}

describe("download artifacts: filename sanitization", () => {
  test("sanitizeDownloadFilename reduces traversal to a basename", () => {
    const cases: Array<[string, string]> = [
      ["../../etc/passwd", "passwd"],
      ["..\\..\\windows\\system32\\evil.exe", "evil.exe"],
      ["/abs/path/report.pdf", "report.pdf"],
      ["C:\\Users\\x\\file.zip", "file.zip"],
      ["a/b\\c.txt", "c.txt"],
    ];
    for (const [input, expected] of cases) {
      expect(sanitizeDownloadFilename(input), input).toBe(expected);
    }
  });

  test("sanitizeDownloadFilename strips controls, quotes and separators", () => {
    const cases: Array<[string, string]> = [
      ['evil";\u0000\u0007.json', "evil.json"],
      ["semi;colon.txt", "semicolon.txt"],
      ['quote"file.txt', "quotefile.txt"],
    ];
    for (const [input, expected] of cases) {
      expect(sanitizeDownloadFilename(input), input).toBe(expected);
    }
  });

  test("sanitizeDownloadFilename strips leading dots and falls back when empty", () => {
    const cases: Array<[string, string]> = [
      ["..", DOWNLOAD_FILENAME_FALLBACK],
      [".", DOWNLOAD_FILENAME_FALLBACK],
      [".hidden", "hidden"],
      ["...", DOWNLOAD_FILENAME_FALLBACK],
      ["", DOWNLOAD_FILENAME_FALLBACK],
      ["/", DOWNLOAD_FILENAME_FALLBACK],
      ["\u0000\u0001", DOWNLOAD_FILENAME_FALLBACK],
    ];
    for (const [input, expected] of cases) {
      expect(sanitizeDownloadFilename(input), JSON.stringify(input)).toBe(expected);
    }
  });

  test("sanitizeDownloadFilename caps at 128 chars and always matches the wire RE", () => {
    const long = `a${"b".repeat(200)}.txt`;
    const sanitized = sanitizeDownloadFilename(long);
    expect(sanitized.length).toBe(DOWNLOAD_FILENAME_MAX_LENGTH);
    expect(DOWNLOAD_FILENAME_RE.test(sanitized)).toBe(true);
    for (const name of [
      "report.pdf",
      "passwd",
      "evil.json",
      DOWNLOAD_FILENAME_FALLBACK,
      "with space.txt",
      "unicode-f\u00f6le.txt",
    ]) {
      expect(DOWNLOAD_FILENAME_RE.test(sanitizeDownloadFilename(name)), name).toBe(true);
    }
  });

  test("sanitizeDownloadFilename keeps non-ASCII Unicode (the descriptor keeps the real name)", () => {
    // Escaped literals only (repo rule: source stays ASCII). Cyrillic "test"
    // and an emoji survive sanitization verbatim -- only the
    // Content-Disposition header value is ASCII-folded, never the descriptor.
    expect(sanitizeDownloadFilename("\u0442\u0435\u0441\u0442.torrent")).toBe(
      "\u0442\u0435\u0441\u0442.torrent",
    );
    expect(sanitizeDownloadFilename("report-\u{1F680}.pdf")).toBe("report-\u{1F680}.pdf");
  });
});

describe("downloadContentDisposition (header safety)", () => {
  test("quotes the sanitized filename and keeps the legacy form for printable ASCII", () => {
    expect(downloadContentDisposition("report.pdf")).toBe('attachment; filename="report.pdf"');
    expect(downloadContentDisposition("with space.txt")).toBe(
      'attachment; filename="with space.txt"',
    );
    expect(downloadContentDisposition("it's*(v2).txt")).toBe(
      'attachment; filename="it\'s*(v2).txt"',
    );
  });

  test("RFC 5987-encodes a Cyrillic filename", () => {
    // Cyrillic "test" + .torrent -- the exact production 0.9.6 repro shape.
    const name = "\u0442\u0435\u0441\u0442.torrent";
    const out = downloadContentDisposition(name);
    expect(out).toBe(
      "attachment; filename=\"____.torrent\"; filename*=UTF-8''%D1%82%D0%B5%D1%81%D1%82.torrent",
    );
    expect(isAsciiOnly(out)).toBe(true);
    expect(fallbackFilename(out)).toBe("____.torrent");
    expect(decodeFilenameStar(out)).toBe(name);
  });

  test("RFC 5987-encodes East-Asian filenames", () => {
    // CJK "test" and katakana "test".
    const cjk = "\u6d4b\u8bd5.txt";
    const kana = "\u30c6\u30b9\u30c8.txt";
    const cjkOut = downloadContentDisposition(cjk);
    expect(cjkOut).toBe("attachment; filename=\"__.txt\"; filename*=UTF-8''%E6%B5%8B%E8%AF%95.txt");
    expect(isAsciiOnly(cjkOut)).toBe(true);
    expect(decodeFilenameStar(cjkOut)).toBe(cjk);
    const kanaOut = downloadContentDisposition(kana);
    expect(kanaOut).toBe(
      "attachment; filename=\"___.txt\"; filename*=UTF-8''%E3%83%86%E3%82%B9%E3%83%88.txt",
    );
    expect(isAsciiOnly(kanaOut)).toBe(true);
    expect(decodeFilenameStar(kanaOut)).toBe(kana);
  });

  test("RFC 5987-encodes an emoji filename (surrogate pair)", () => {
    const name = "report-\u{1F680}.pdf";
    const out = downloadContentDisposition(name);
    expect(out).toBe(
      "attachment; filename=\"report-_.pdf\"; filename*=UTF-8''report-%F0%9F%9A%80.pdf",
    );
    expect(isAsciiOnly(out)).toBe(true);
    // One code point (the surrogate pair) folds to a single underscore.
    expect(fallbackFilename(out)).toBe("report-_.pdf");
    expect(decodeFilenameStar(out)).toBe(name);
  });

  test("round-trips every non-ASCII name and stays header-safe", () => {
    const names = [
      "\u0442\u0435\u0441\u0442.torrent",
      "\u6d4b\u8bd5.txt",
      "\u30c6\u30b9\u30c8.txt",
      "report-\u{1F680}.pdf",
      "\u0444\u0430\u0439\u043b \u0441 \u043f\u0440\u043e\u0431\u0435\u043b\u0430\u043c\u0438.zip",
      "\u30c6\u30b9\u30c8",
    ];
    for (const name of names) {
      const out = downloadContentDisposition(name);
      expect(isAsciiOnly(out)).toBe(true);
      expect(out).not.toMatch(/[\r\n]/);
      expect(decodeFilenameStar(out)).toBe(name);
      const fallback = fallbackFilename(out);
      expect(fallback).not.toBeNull();
      expect(fallback?.length).toBeGreaterThan(0);
      // The fallback itself carries no raw quote or backslash.
      expect(fallback).not.toMatch(/["\\]/);
    }
  });

  test("is defensive for direct callers with unsafe input", () => {
    // A caller that skipped sanitizeDownloadFilename: raw quote, backslash,
    // semicolon and a control char must not break the header or throw.
    const unsafe = 'we"ird\\na;me\u0007.txt';
    const out = downloadContentDisposition(unsafe);
    expect(isAsciiOnly(out)).toBe(true);
    // biome-ignore lint/suspicious/noControlCharactersInRegex: matching control characters is the point -- they must be absent from the header
    expect(out).not.toMatch(/[\r\n\u0007]/);
    expect(decodeFilenameStar(out)).toBe(unsafe);
    const fallback = fallbackFilename(out);
    expect(fallback).not.toBeNull();
    expect(fallback?.length).toBeGreaterThan(0);
    expect(fallback).not.toMatch(/["\\]/);
    // An empty name still yields a non-empty fallback.
    expect(downloadContentDisposition("")).toBe('attachment; filename="download"');
    // An all-non-ASCII name still yields a non-empty fallback.
    const allUnicode = downloadContentDisposition("\u0442\u0435\u0441\u0442");
    expect(fallbackFilename(allUnicode)).toBe("____");
    expect(isAsciiOnly(allUnicode)).toBe(true);
  });
});
