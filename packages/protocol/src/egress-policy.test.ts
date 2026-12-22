import { describe, expect, test } from "bun:test";
import net from "node:net";
import {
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
  hostAllowed,
  isPublicIp,
  parseConnectAuthority,
} from "./egress-policy";

describe("hostAllowed", () => {
  const list = ["Example.com", "*.example.org"];

  test("matches exact hosts case-insensitively", () => {
    expect(hostAllowed(list, "example.com")).toBe(true);
    expect(hostAllowed(list, "EXAMPLE.COM")).toBe(true);
    expect(hostAllowed(list, "www.example.com")).toBe(false);
  });

  test("wildcard matches subdomains only, not the bare domain", () => {
    expect(hostAllowed(list, "a.example.org")).toBe(true);
    expect(hostAllowed(list, "a.b.example.org")).toBe(true);
    expect(hostAllowed(list, "example.org")).toBe(false);
    expect(hostAllowed(list, "notexample.org")).toBe(false);
  });

  test("denies unlisted hosts", () => {
    expect(hostAllowed(list, "evil.example.net")).toBe(false);
    expect(hostAllowed([], "example.com")).toBe(false);
  });

  test("explicit * entry allows any non-empty host", () => {
    expect(hostAllowed(["*"], "example.com")).toBe(true);
    expect(hostAllowed(["*"], "a.b.example.org")).toBe(true);
    expect(hostAllowed(["*"], "192.0.2.10")).toBe(true);
    expect(hostAllowed(["*"], "")).toBe(false);
    expect(hostAllowed(["example.com", "*"], "anything.test")).toBe(true);
  });

  test("degenerate allowlist entries never match anything", () => {
    // "*." has an empty suffix — it must not match hosts ending in a dot.
    expect(hostAllowed(["*."], "example.com")).toBe(false);
    expect(hostAllowed(["*."], "a.example.com")).toBe(false);
    expect(hostAllowed(["*."], "example.com.")).toBe(false);
    expect(hostAllowed(["*."], ".")).toBe(false);
    // Empty and whitespace-only entries must not become an allow-all.
    expect(hostAllowed([""], "example.com")).toBe(false);
    expect(hostAllowed([""], "")).toBe(false);
    expect(hostAllowed(["   "], "example.com")).toBe(false);
    expect(hostAllowed(["   "], "   ")).toBe(false);
    expect(hostAllowed(["\t\r\n"], "example.com")).toBe(false);
    // A degenerate entry must not poison the valid entries around it.
    expect(hostAllowed(["*.", "", "example.com"], "example.com")).toBe(true);
    expect(hostAllowed(["  *.example.org  "], "a.example.org")).toBe(true);
  });
});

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
