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
  mediaContentRange,
  mediaMaxArtifactBytes,
  mediaUnsatisfiableContentRange,
  parseConnectAuthority,
  resolveMediaRange,
  sanitizeDownloadFilename,
} from "./egress-policy";

describe("isPublicIp (DNS rebinding / SSRF protection)", () => {
  test("accepts public IPv4 addresses", () => {
    expect(isPublicIp("8.8.8.8")).toBe(true);
    expect(isPublicIp("1.1.1.1")).toBe(true);
    expect(isPublicIp("93.184.216.34")).toBe(true);
  });

  test("denies loopback IPv4", () => {
    expect(isPublicIp("127.0.0.1")).toBe(false);
    expect(isPublicIp("127.1.2.3")).toBe(false);
  });

  test("denies RFC1918 private IPv4", () => {
    expect(isPublicIp("10.0.0.1")).toBe(false);
    expect(isPublicIp("10.255.255.255")).toBe(false);
    expect(isPublicIp("172.16.0.1")).toBe(false);
    expect(isPublicIp("172.31.255.255")).toBe(false);
    expect(isPublicIp("192.168.0.1")).toBe(false);
    expect(isPublicIp("192.168.255.255")).toBe(false);
  });

  test("denies link-local, CGNAT, multicast, reserved IPv4", () => {
    expect(isPublicIp("169.254.0.1")).toBe(false); // link-local
    expect(isPublicIp("100.64.0.1")).toBe(false); // CGNAT
    expect(isPublicIp("100.127.255.255")).toBe(false); // CGNAT
    expect(isPublicIp("224.0.0.1")).toBe(false); // multicast
    expect(isPublicIp("240.0.0.1")).toBe(false); // reserved
    expect(isPublicIp("0.0.0.0")).toBe(false); // unspecified
  });

  test("denies documentation/test IPv4 ranges", () => {
    expect(isPublicIp("192.0.2.1")).toBe(false); // TEST-NET-1
    expect(isPublicIp("198.51.100.1")).toBe(false); // TEST-NET-2
    expect(isPublicIp("203.0.113.1")).toBe(false); // TEST-NET-3
  });

  test("accepts public IPv6 addresses", () => {
    expect(isPublicIp("2001:4860:4860::8888")).toBe(true);
    expect(isPublicIp("2606:4700:4700::1111")).toBe(true);
  });

  test("denies loopback, link-local, ULA, multicast IPv6", () => {
    expect(isPublicIp("::1")).toBe(false); // loopback
    expect(isPublicIp("::")).toBe(false); // unspecified
    expect(isPublicIp("fe80::1")).toBe(false); // link-local
    expect(isPublicIp("fc00::1")).toBe(false); // ULA
    expect(isPublicIp("fd00::1")).toBe(false); // ULA
    expect(isPublicIp("ff02::1")).toBe(false); // multicast
  });

  test("denies ALL IPv4-mapped IPv6 (allowlist blocks ::ffff:0:0/96)", () => {
    expect(isPublicIp("::ffff:127.0.0.1")).toBe(false);
    expect(isPublicIp("::ffff:192.168.1.1")).toBe(false);
    expect(isPublicIp("::ffff:10.0.0.1")).toBe(false);
    // Even a public embedded IPv4 is denied — the 2000::/3 allowlist does
    // not enumerate mapped forms at all (RFC 2765).
    expect(isPublicIp("::ffff:8.8.8.8")).toBe(false);
  });

  test("denies strict-syntax IPv4 violations", () => {
    expect(isPublicIp("01.2.3.4")).toBe(false); // leading zero
    expect(isPublicIp("1.2.3.04")).toBe(false); // leading zero
    expect(isPublicIp("1.2.3.4 ")).toBe(false); // trailing space
    expect(isPublicIp(" 1.2.3.4")).toBe(false); // leading space
    expect(isPublicIp("+1.2.3.4")).toBe(false); // sign
    expect(isPublicIp("1.2.3.256")).toBe(false); // out of range
    expect(isPublicIp("1.2.3.-4")).toBe(false); // negative
    // Embedded dotted-quad in an IPv6 literal must obey the same octet rules.
    expect(isPublicIp("2001:4860::0177.0.0.1")).toBe(false);
    expect(isPublicIp("2001:4860::0x7f.0.0.1")).toBe(false);
    expect(isPublicIp("2001:4860::1.2.3.256")).toBe(false);
  });

  test("denies IPv6 outside the 2000::/3 global-unicast allowlist", () => {
    expect(isPublicIp("4000::1")).toBe(false); // outside 2000::/3
    expect(isPublicIp("8000::1")).toBe(false); // outside 2000::/3
    expect(isPublicIp("e000::1")).toBe(false); // outside 2000::/3
    expect(isPublicIp("2000::1")).toBe(true); // inside, not special-use
  });

  test("denies malformed IPs", () => {
    expect(isPublicIp("not-an-ip")).toBe(false);
    expect(isPublicIp("256.1.1.1")).toBe(false);
    expect(isPublicIp("1.2.3")).toBe(false);
  });

  test("denies malformed IPv6 syntax the old parser accepted", () => {
    // Triple colon — the old parser filtered empty groups and accepted it.
    expect(isPublicIp("2001:4860:::8888")).toBe(false);
    // Trailing colon after a compression.
    expect(isPublicIp("2001:4860::8888:")).toBe(false);
    // Leading colon before a compression.
    expect(isPublicIp(":2001:4860::8888")).toBe(false);
    // More than one "::" compression.
    expect(isPublicIp("2001::4860::8888")).toBe(false);
    // Malformed hex group.
    expect(isPublicIp("2001:486g::1")).toBe(false);
    // Zone IDs stay rejected even though net.isIP accepts them (range
    // policy, not syntax).
    expect(isPublicIp("fe80::1%eth0")).toBe(false);
    expect(isPublicIp("2001:4860::8888%eth0")).toBe(false);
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

  // Table-driven tests for IPv6 transition/non-global mechanisms.
  test("denies hex-form IPv4-mapped (allowlist blocks the whole /96)", () => {
    // ::ffff:7f00:1 = ::ffff:127.0.0.1 (hex form, no dotted-quad)
    expect(isPublicIp("::ffff:7f00:1")).toBe(false);
    expect(isPublicIp("::ffff:a00:1")).toBe(false); // ::ffff:10.0.0.1
    expect(isPublicIp("::ffff:c0a8:101")).toBe(false); // ::ffff:192.168.1.1
    expect(isPublicIp("::ffff:808:808")).toBe(false); // ::ffff:8.8.8.8 (public, still denied)
  });

  test("denies 0::1 (IPv4-compatible loopback)", () => {
    expect(isPublicIp("0::1")).toBe(false);
    expect(isPublicIp("0:0:0:0:0:0:0:1")).toBe(false);
  });

  test("denies zone IDs", () => {
    expect(isPublicIp("fe80::1%eth0")).toBe(false);
    expect(isPublicIp("fe80::1%25eth0")).toBe(false);
  });

  test("denies NAT64 ranges", () => {
    expect(isPublicIp("64:ff9b::7f00:1")).toBe(false); // NAT64 WKP → 127.0.0.1
    expect(isPublicIp("64:ff9b::808:808")).toBe(false); // NAT64 WKP → 8.8.8.8
    expect(isPublicIp("64:ff9b:1::1")).toBe(false); // NAT64 local-use
  });

  test("denies Teredo", () => {
    expect(isPublicIp("2001::1")).toBe(false);
    expect(isPublicIp("2001:0000:4136:e378:8000:63bf:3fff:fdd2")).toBe(false);
  });

  test("denies 6to4", () => {
    expect(isPublicIp("2002::1")).toBe(false);
    expect(isPublicIp("2002:7f00:1::1")).toBe(false); // 6to4 with 127.0.0.1 embedded
  });

  test("denies site-local (deprecated)", () => {
    expect(isPublicIp("fec0::1")).toBe(false);
    expect(isPublicIp("fec0:0:0:1::1")).toBe(false);
  });

  test("denies discard-only and benchmarking", () => {
    expect(isPublicIp("100::1")).toBe(false);
    expect(isPublicIp("2001:2::1")).toBe(false);
  });

  test("denies ORCHID (deprecated)", () => {
    expect(isPublicIp("2001:10::1")).toBe(false);
  });

  test("denies 6to4 relay anycast IPv4", () => {
    expect(isPublicIp("192.88.99.1")).toBe(false);
  });

  test("accepts global unicast IPv6", () => {
    expect(isPublicIp("2001:4860:4860::8888")).toBe(true);
    expect(isPublicIp("2606:4700:4700::1111")).toBe(true);
    expect(isPublicIp("2001:db8::1")).toBe(false); // documentation
  });
});

describe("HTTP CONNECT over TLS wire constants", () => {
  test("upgrade token and ready path are stable wire contract", () => {
    expect(EGRESS_UPGRADE_TOKEN).toBe("muzzle-egress-connect");
    expect(EGRESS_READY_PATH).toBe("/egress/ready");
  });

  test("allowed ports are HTTPS-only", () => {
    expect([...EGRESS_ALLOWED_PORTS]).toEqual([443]);
  });

  describe("isEgressAllowedPorts (shared grant-boundary predicate)", () => {
    test("accepts the canonical HTTPS-only list", () => {
      expect(isEgressAllowedPorts([443])).toBe(true);
      expect(isEgressAllowedPorts([...EGRESS_ALLOWED_PORTS])).toBe(true);
    });

    test("rejects ports outside EGRESS_ALLOWED_PORTS", () => {
      expect(isEgressAllowedPorts([80])).toBe(false);
      expect(isEgressAllowedPorts([8443])).toBe(false);
      expect(isEgressAllowedPorts([443, 80])).toBe(false);
      expect(isEgressAllowedPorts([80, 443])).toBe(false);
      expect(isEgressAllowedPorts([0])).toBe(false);
      expect(isEgressAllowedPorts([65_536])).toBe(false);
      expect(isEgressAllowedPorts([1])).toBe(false);
    });

    test("rejects non-integer and non-number entries", () => {
      expect(isEgressAllowedPorts([44.3])).toBe(false);
      expect(isEgressAllowedPorts([Number.NaN])).toBe(false);
      expect(isEgressAllowedPorts([Number.POSITIVE_INFINITY])).toBe(false);
      expect(isEgressAllowedPorts(["443"])).toBe(false);
      expect(isEgressAllowedPorts([null])).toBe(false);
      expect(isEgressAllowedPorts([undefined])).toBe(false);
      expect(isEgressAllowedPorts([true])).toBe(false);
      expect(isEgressAllowedPorts([{}])).toBe(false);
    });

    test("rejects empty arrays and non-arrays", () => {
      expect(isEgressAllowedPorts([])).toBe(false);
      expect(isEgressAllowedPorts("443")).toBe(false);
      expect(isEgressAllowedPorts(443)).toBe(false);
      expect(isEgressAllowedPorts(null)).toBe(false);
      expect(isEgressAllowedPorts(undefined)).toBe(false);
      expect(isEgressAllowedPorts({ length: 1, 0: 443 })).toBe(false);
    });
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
    expect(EGRESS_READY_ERROR_STATUS.bad_request).toBe(400);
    expect(EGRESS_READY_ERROR_STATUS.auth).toBe(401);
    expect(EGRESS_READY_ERROR_STATUS.boot_id_mismatch).toBe(409);
    expect(EGRESS_READY_ERROR_STATUS.revoked).toBe(410);
    expect(EGRESS_READY_ERROR_STATUS.grant_expired).toBe(410);
    expect(EGRESS_READY_ERROR_STATUS.pool_full).toBe(429);
  });

  test("phase-2 error codes map to standard statuses", () => {
    expect([...EGRESS_CONNECT_ERROR_CODES]).toEqual([
      "bad_authority",
      "policy_denied",
      "dial_failed",
    ]);
    expect(EGRESS_CONNECT_ERROR_STATUS.bad_authority).toBe(400);
    expect(EGRESS_CONNECT_ERROR_STATUS.policy_denied).toBe(403);
    expect(EGRESS_CONNECT_ERROR_STATUS.dial_failed).toBe(502);
  });

  test("EgressOpenError carries code + httpStatus", () => {
    const err = new EgressOpenError("policy_denied", 403);
    expect(err.code).toBe("policy_denied");
    expect(err.httpStatus).toBe(403);
    expect(err.message).toBe("policy_denied");
    expect(err.name).toBe("EgressOpenError");
  });
});

describe("parseConnectAuthority", () => {
  test("parses host:port", () => {
    expect(parseConnectAuthority("example.com:443")).toEqual({ host: "example.com", port: 443 });
    expect(parseConnectAuthority("127.0.0.1:8443")).toEqual({ host: "127.0.0.1", port: 8443 });
  });

  test("parses bracketed IPv6", () => {
    expect(parseConnectAuthority("[2001:4860:4860::8888]:443")).toEqual({
      host: "2001:4860:4860::8888",
      port: 443,
    });
  });

  test("rejects malformed authorities", () => {
    expect(parseConnectAuthority("")).toBeNull();
    expect(parseConnectAuthority("example.com")).toBeNull(); // no port
    expect(parseConnectAuthority(":443")).toBeNull(); // empty host
    expect(parseConnectAuthority("example.com:")).toBeNull(); // empty port
    expect(parseConnectAuthority("example.com:0")).toBeNull(); // port 0
    expect(parseConnectAuthority("example.com:65536")).toBeNull(); // port too big
    expect(parseConnectAuthority("example.com:44a3")).toBeNull(); // non-digit port
    expect(parseConnectAuthority("example.com:+443")).toBeNull(); // signed port
    expect(parseConnectAuthority("[::1]443")).toBeNull(); // missing colon after bracket
    expect(parseConnectAuthority("[example.com]:443")).toBeNull(); // brackets without IPv6
    expect(parseConnectAuthority("[::1")).toBeNull(); // unclosed bracket
  });

  test("rejects CR/LF/NUL/whitespace anywhere in the authority", () => {
    expect(parseConnectAuthority("example.com:443\r\n")).toBeNull();
    expect(parseConnectAuthority("example.com:443\r\nX-Evil: 1")).toBeNull();
    expect(parseConnectAuthority("example.com:443\n")).toBeNull();
    expect(parseConnectAuthority("exa\rmple.com:443")).toBeNull();
    expect(parseConnectAuthority("example.com:443\u0000")).toBeNull();
    expect(parseConnectAuthority("exam ple.com:443")).toBeNull();
    expect(parseConnectAuthority(" example.com:443")).toBeNull();
    expect(parseConnectAuthority("example.com :443")).toBeNull();
    expect(parseConnectAuthority("example.com:44 3")).toBeNull();
    expect(parseConnectAuthority("example.com:443\t")).toBeNull();
    expect(parseConnectAuthority("[::1]:44 3")).toBeNull();
  });

  test("rejects invalid host characters and empty labels", () => {
    expect(parseConnectAuthority("a..b:443")).toBeNull(); // empty label
    expect(parseConnectAuthority(".example.com:443")).toBeNull(); // leading dot
    expect(parseConnectAuthority("example.com.:443")).toBeNull(); // trailing dot
    expect(parseConnectAuthority("exa%mple.com:443")).toBeNull(); // bad charset
    expect(parseConnectAuthority("exa/mple.com:443")).toBeNull(); // bad charset
    expect(parseConnectAuthority("user@example.com:443")).toBeNull(); // bad charset
    // Underscores, hyphens and digits remain valid hostname characters.
    expect(parseConnectAuthority("my_host-example.com:443")).toEqual({
      host: "my_host-example.com",
      port: 443,
    });
    expect(parseConnectAuthority("127.0.0.1:8443")).toEqual({ host: "127.0.0.1", port: 8443 });
  });

  test("rejects unbracketed IPv6 and malformed bracketed hosts", () => {
    // Unbracketed IPv6 must not parse as host + port.
    expect(parseConnectAuthority("2001:4860::8888:443")).toBeNull();
    expect(parseConnectAuthority("::1:443")).toBeNull();
    // Bracketed hosts are validated as strict IPv6.
    expect(parseConnectAuthority("[not-an-ip]:443")).toBeNull();
    expect(parseConnectAuthority("[2001:4860:::8888]:443")).toBeNull();
    expect(parseConnectAuthority("[2001:4860::8888:]:443")).toBeNull();
    expect(parseConnectAuthority("[127.0.0.1]:443")).toBeNull(); // brackets are for IPv6
    // Valid bracketed IPv6 is still accepted.
    expect(parseConnectAuthority("[2001:4860:4860::8888]:443")).toEqual({
      host: "2001:4860:4860::8888",
      port: 443,
    });
    expect(parseConnectAuthority("[::1]:443")).toEqual({ host: "::1", port: 443 });
    expect(parseConnectAuthority("[::ffff:8.8.8.8]:8443")).toEqual({
      host: "::ffff:8.8.8.8",
      port: 8443,
    });
  });
});

describe("isIngressHost (port-less grant host, F04)", () => {
  test("accepts DNS hostnames and IPv4 literals", () => {
    for (const host of [
      "navigator.example",
      "example.com",
      "my_host-example.com",
      "127.0.0.1",
      "192.168.0.1",
      "a",
    ]) {
      expect(isIngressHost(host)).toBe(true);
    }
  });

  test("accepts bare IPv6 literals (no brackets — the port is a separate field)", () => {
    for (const host of [
      "::1",
      "2001:4860:4860::8888",
      "::ffff:8.8.8.8",
      "2001:db8::1",
      "fe80::1",
    ]) {
      expect(isIngressHost(host)).toBe(true);
    }
  });

  test("rejects bracketed IPv6 (authority syntax, not a port-less host)", () => {
    for (const host of ["[::1]", "[2001:4860::8888]", "[::1", "::1]"]) {
      expect(isIngressHost(host)).toBe(false);
    }
  });

  test("rejects control characters and whitespace", () => {
    for (const host of [
      "exa mple.com",
      " example.com",
      "example.com ",
      "exam\tple.com",
      "evil\r\nhost",
      "host\u0000",
      "host\u007f",
    ]) {
      expect(isIngressHost(host)).toBe(false);
    }
  });

  test("rejects empty labels and bad charset", () => {
    for (const host of [
      "",
      "a..b",
      ".example.com",
      "example.com.",
      "exa%mple.com",
      "exa/mple.com",
      "user@example.com",
      "host:9444",
      "x".repeat(254),
    ]) {
      expect(isIngressHost(host)).toBe(false);
    }
  });

  test("rejects malformed IPv6", () => {
    for (const host of [
      "2001:4860:::8888",
      "2001:4860::8888:",
      ":2001:4860::8888",
      "1::2::3",
      "fe80::1%eth0",
      "12345::1",
      "gg::1",
      "::ffff:999.1.1.1",
    ]) {
      expect(isIngressHost(host)).toBe(false);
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

  test("the media error table answers 416 for unsatisfiable ranges", () => {
    expect(MEDIA_ERROR_STATUS.range_not_satisfiable).toBe(416);
  });
});

describe("resolveMediaRange (RFC 9110 single ranges, Phase 1)", () => {
  test("no header resolves to none (a plain 200 answer)", () => {
    expect(resolveMediaRange(undefined, 100)).toEqual({ kind: "none" });
    expect(resolveMediaRange(null, 100)).toEqual({ kind: "none" });
    expect(resolveMediaRange("", 100)).toEqual({ kind: "none" });
  });

  test("bytes=start-end resolves inclusively and clamps end to total-1", () => {
    expect(resolveMediaRange("bytes=0-9", 100)).toEqual({ kind: "range", start: 0, end: 9 });
    expect(resolveMediaRange("bytes=10-999", 100)).toEqual({ kind: "range", start: 10, end: 99 });
    expect(resolveMediaRange("bytes=99-99", 100)).toEqual({ kind: "range", start: 99, end: 99 });
  });

  test("bytes=start- resolves to the tail of the artifact", () => {
    expect(resolveMediaRange("bytes=42-", 100)).toEqual({ kind: "range", start: 42, end: 99 });
    expect(resolveMediaRange("bytes=0-", 100)).toEqual({ kind: "range", start: 0, end: 99 });
  });

  test("bytes=-suffix resolves from the end; a suffix >= total yields the whole artifact", () => {
    expect(resolveMediaRange("bytes=-10", 100)).toEqual({ kind: "range", start: 90, end: 99 });
    expect(resolveMediaRange("bytes=-1", 100)).toEqual({ kind: "range", start: 99, end: 99 });
    expect(resolveMediaRange("bytes=-1000", 100)).toEqual({ kind: "range", start: 0, end: 99 });
  });

  test("unsatisfiable ranges resolve as unsatisfiable (416)", () => {
    expect(resolveMediaRange("bytes=100-", 100).kind).toBe("unsatisfiable");
    expect(resolveMediaRange("bytes=100-200", 100).kind).toBe("unsatisfiable");
    expect(resolveMediaRange("bytes=-0", 100).kind).toBe("unsatisfiable");
  });

  test("non-safe-integer totals and bounds resolve as syntax (no precision loss)", () => {
    // A total that is not a safe positive integer is a caller bug -> syntax.
    expect(resolveMediaRange("bytes=0-", 0).kind).toBe("syntax");
    expect(resolveMediaRange("bytes=0-", -5).kind).toBe("syntax");
    expect(resolveMediaRange("bytes=0-", Number.MAX_SAFE_INTEGER + 1).kind).toBe("syntax");
    expect(resolveMediaRange("bytes=0-", 1.5).kind).toBe("syntax");
    expect(resolveMediaRange("bytes=0-", Number.NaN).kind).toBe("syntax");
    // Digit strings beyond the safe-integer range must not lose precision.
    const huge = String(Number.MAX_SAFE_INTEGER + 1);
    expect(resolveMediaRange(`bytes=${huge}-`, 100).kind).toBe("syntax");
    expect(resolveMediaRange(`bytes=0-${huge}`, 100).kind).toBe("syntax");
    expect(resolveMediaRange(`bytes=-${huge}`, 100).kind).toBe("syntax");
    // Safe-integer bounds still resolve normally.
    expect(
      resolveMediaRange(`bytes=${Number.MAX_SAFE_INTEGER}-`, Number.MAX_SAFE_INTEGER).kind,
    ).toBe("unsatisfiable");
    expect(resolveMediaRange("bytes=0-99", 100)).toEqual({ kind: "range", start: 0, end: 99 });
  });

  test("invalid syntax resolves as syntax (400)", () => {
    expect(resolveMediaRange("bytes=", 100).kind).toBe("syntax");
    expect(resolveMediaRange("bytes=-", 100).kind).toBe("syntax");
    expect(resolveMediaRange("bytes=5-2", 100).kind).toBe("syntax"); // last < first
    expect(resolveMediaRange("bytes=abc-def", 100).kind).toBe("syntax");
    expect(resolveMediaRange("bytes=1-2-3", 100).kind).toBe("syntax");
    expect(resolveMediaRange("items=0-1", 100).kind).toBe("syntax");
    expect(resolveMediaRange("bytes= 0-1", 100).kind).toBe("syntax");
  });

  test("multi-range requests resolve as multi (416, never multipart)", () => {
    expect(resolveMediaRange("bytes=0-1,3-4", 100).kind).toBe("multi");
    expect(resolveMediaRange("bytes=0-1,", 100).kind).toBe("multi");
    // RFC 9110 optional whitespace around the commas is accepted and still
    // classified as multi (A37: an OWS multi-range must answer 416, not 400).
    expect(resolveMediaRange("bytes=0-1, 3-4", 100).kind).toBe("multi");
    expect(resolveMediaRange("bytes=0-1 , 3-4", 100).kind).toBe("multi");
    expect(resolveMediaRange("bytes=0-10, 20-30", 100).kind).toBe("multi");
    expect(resolveMediaRange("bytes=0-1,\t3-4", 100).kind).toBe("multi");
  });

  test("the header charset regex accepts only bytes specs", () => {
    expect(MEDIA_RANGE_HEADER_RE.test("bytes=0-1")).toBe(true);
    expect(MEDIA_RANGE_HEADER_RE.test("bytes=-5")).toBe(true);
    expect(MEDIA_RANGE_HEADER_RE.test("bytes=0-1,3-4")).toBe(true); // classified as multi below
    expect(MEDIA_RANGE_HEADER_RE.test("bytes=0-1")).toBe(true);
    // OWS around commas (RFC 9110) is accepted...
    expect(MEDIA_RANGE_HEADER_RE.test("bytes=0-1, 3-4")).toBe(true);
    expect(MEDIA_RANGE_HEADER_RE.test("bytes=0-1 ,3-4")).toBe(true);
    expect(MEDIA_RANGE_HEADER_RE.test("bytes=0-1,\t3-4")).toBe(true);
    // ...but whitespace anywhere else stays invalid.
    expect(MEDIA_RANGE_HEADER_RE.test("bytes=abc")).toBe(false);
    expect(MEDIA_RANGE_HEADER_RE.test("bytes=0-1 ")).toBe(false);
    expect(MEDIA_RANGE_HEADER_RE.test("bytes=0 - 1")).toBe(false);
    expect(MEDIA_RANGE_HEADER_RE.test("bytes= 0-1")).toBe(false);
    expect(MEDIA_RANGE_HEADER_RE.test("items=0-1")).toBe(false);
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

describe("download artifacts: MIME, cap, filename sanitization", () => {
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

  test("sanitizeDownloadFilename reduces traversal to a basename", () => {
    expect(sanitizeDownloadFilename("../../etc/passwd")).toBe("passwd");
    expect(sanitizeDownloadFilename("..\\..\\windows\\system32\\evil.exe")).toBe("evil.exe");
    expect(sanitizeDownloadFilename("/abs/path/report.pdf")).toBe("report.pdf");
    expect(sanitizeDownloadFilename("C:\\Users\\x\\file.zip")).toBe("file.zip");
  });

  test("sanitizeDownloadFilename strips controls, quotes and separators", () => {
    expect(sanitizeDownloadFilename('evil";\u0000\u0007.json')).toBe("evil.json");
    expect(sanitizeDownloadFilename("a/b\\c.txt")).toBe("c.txt");
    expect(sanitizeDownloadFilename("semi;colon.txt")).toBe("semicolon.txt");
    expect(sanitizeDownloadFilename('quote"file.txt')).toBe("quotefile.txt");
  });

  test("sanitizeDownloadFilename strips leading dots and falls back when empty", () => {
    expect(sanitizeDownloadFilename("..")).toBe(DOWNLOAD_FILENAME_FALLBACK);
    expect(sanitizeDownloadFilename(".")).toBe(DOWNLOAD_FILENAME_FALLBACK);
    expect(sanitizeDownloadFilename(".hidden")).toBe("hidden");
    expect(sanitizeDownloadFilename("...")).toBe(DOWNLOAD_FILENAME_FALLBACK);
    expect(sanitizeDownloadFilename("")).toBe(DOWNLOAD_FILENAME_FALLBACK);
    expect(sanitizeDownloadFilename("/")).toBe(DOWNLOAD_FILENAME_FALLBACK);
    expect(sanitizeDownloadFilename("\u0000\u0001")).toBe(DOWNLOAD_FILENAME_FALLBACK);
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
      expect(DOWNLOAD_FILENAME_RE.test(sanitizeDownloadFilename(name))).toBe(true);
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

  test("downloadContentDisposition quotes the sanitized filename", () => {
    expect(downloadContentDisposition("report.pdf")).toBe('attachment; filename="report.pdf"');
  });

  test("downloadContentDisposition keeps the legacy form for printable ASCII names", () => {
    expect(downloadContentDisposition("with space.txt")).toBe(
      'attachment; filename="with space.txt"',
    );
    expect(downloadContentDisposition("it's*(v2).txt")).toBe(
      'attachment; filename="it\'s*(v2).txt"',
    );
  });

  test("downloadContentDisposition RFC 5987-encodes a Cyrillic filename", () => {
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

  test("downloadContentDisposition RFC 5987-encodes East-Asian filenames", () => {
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

  test("downloadContentDisposition RFC 5987-encodes an emoji filename (surrogate pair)", () => {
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

  test("downloadContentDisposition round-trips every non-ASCII name and stays header-safe", () => {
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

  test("downloadContentDisposition is defensive for direct callers with unsafe input", () => {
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
