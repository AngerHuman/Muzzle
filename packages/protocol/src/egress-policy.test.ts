import { describe, expect, test } from "bun:test";
import {
  EGRESS_ALLOWED_PORTS,
  EGRESS_HELLO_ERROR_CODES,
  EGRESS_OPEN_ERROR_CODES,
  EGRESS_PROTOCOL_VERSION,
  hostAllowed,
  isPublicIp,
  MAX_EGRESS_CONTROL_LINE,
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

  test("denies IPv4-mapped IPv6 with private embedded IPv4", () => {
    expect(isPublicIp("::ffff:127.0.0.1")).toBe(false);
    expect(isPublicIp("::ffff:192.168.1.1")).toBe(false);
    expect(isPublicIp("::ffff:10.0.0.1")).toBe(false);
  });

  test("accepts IPv4-mapped IPv6 with public embedded IPv4", () => {
    expect(isPublicIp("::ffff:8.8.8.8")).toBe(true);
  });

  test("denies malformed IPs", () => {
    expect(isPublicIp("not-an-ip")).toBe(false);
    expect(isPublicIp("256.1.1.1")).toBe(false);
    expect(isPublicIp("1.2.3")).toBe(false);
  });

  // P0-5: table-driven tests for IPv6 transition/non-global mechanisms.
  test("P0-5: denies hex-form IPv4-mapped with private embedded IPv4", () => {
    // ::ffff:7f00:1 = ::ffff:127.0.0.1 (hex form, no dotted-quad)
    expect(isPublicIp("::ffff:7f00:1")).toBe(false);
    expect(isPublicIp("::ffff:a00:1")).toBe(false); // ::ffff:10.0.0.1
    expect(isPublicIp("::ffff:c0a8:101")).toBe(false); // ::ffff:192.168.1.1
  });

  test("P0-5: accepts hex-form IPv4-mapped with public embedded IPv4", () => {
    expect(isPublicIp("::ffff:808:808")).toBe(true); // ::ffff:8.8.8.8
  });

  test("P0-5: denies 0::1 (IPv4-compatible loopback)", () => {
    expect(isPublicIp("0::1")).toBe(false);
    expect(isPublicIp("0:0:0:0:0:0:0:1")).toBe(false);
  });

  test("P0-5: denies zone IDs", () => {
    expect(isPublicIp("fe80::1%eth0")).toBe(false);
    expect(isPublicIp("fe80::1%25eth0")).toBe(false);
  });

  test("P0-5: denies NAT64 ranges", () => {
    expect(isPublicIp("64:ff9b::7f00:1")).toBe(false); // NAT64 WKP → 127.0.0.1
    expect(isPublicIp("64:ff9b::808:808")).toBe(false); // NAT64 WKP → 8.8.8.8
    expect(isPublicIp("64:ff9b:1::1")).toBe(false); // NAT64 local-use
  });

  test("P0-5: denies Teredo", () => {
    expect(isPublicIp("2001::1")).toBe(false);
    expect(isPublicIp("2001:0000:4136:e378:8000:63bf:3fff:fdd2")).toBe(false);
  });

  test("P0-5: denies 6to4", () => {
    expect(isPublicIp("2002::1")).toBe(false);
    expect(isPublicIp("2002:7f00:1::1")).toBe(false); // 6to4 with 127.0.0.1 embedded
  });

  test("P0-5: denies site-local (deprecated)", () => {
    expect(isPublicIp("fec0::1")).toBe(false);
    expect(isPublicIp("fec0:0:0:1::1")).toBe(false);
  });

  test("P0-5: denies discard-only and benchmarking", () => {
    expect(isPublicIp("100::1")).toBe(false);
    expect(isPublicIp("2001:2::1")).toBe(false);
  });

  test("P0-5: denies ORCHID (deprecated)", () => {
    expect(isPublicIp("2001:10::1")).toBe(false);
  });

  test("P0-5: denies 6to4 relay anycast IPv4", () => {
    expect(isPublicIp("192.88.99.1")).toBe(false);
  });

  test("P0-5: accepts global unicast IPv6", () => {
    expect(isPublicIp("2001:4860:4860::8888")).toBe(true);
    expect(isPublicIp("2606:4700:4700::1111")).toBe(true);
    expect(isPublicIp("2001:db8::1")).toBe(false); // documentation
  });
});

describe("egress wire constants", () => {
  test("protocol version and control-line cap are sane", () => {
    expect(EGRESS_PROTOCOL_VERSION).toBe(1);
    expect(MAX_EGRESS_CONTROL_LINE).toBe(64 * 1024);
  });

  test("allowed ports are HTTPS-only", () => {
    expect([...EGRESS_ALLOWED_PORTS]).toEqual([443]);
  });

  test("error code vocabularies are stable wire contract", () => {
    expect([...EGRESS_HELLO_ERROR_CODES]).toEqual([
      "bad_hello",
      "wrong_session",
      "auth",
      "grant_expired",
      "boot_id_mismatch",
      "revoked",
      "pool_full",
    ]);
    expect([...EGRESS_OPEN_ERROR_CODES]).toEqual([
      "bad_open",
      "not_allowed",
      "bad_port",
      "resolve_failed",
      "dns_denied",
      "dial_failed",
    ]);
  });
});
