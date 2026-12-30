import { describe, expect, test } from "bun:test";
import { classifyUrlScheme, isLoopbackHost } from "./network";

/**
 * DRY-04 / SSOT-03 (0.10.12): the shared loopback/scheme policy is the ONE
 * rule the Hub (server outbound + edge), the sudo-gate installer and the
 * enrollment channel all delegate to. These tests pin the unified matching
 * forms and the accepted/rejected schemes so no caller can drift back to a
 * local copy.
 */

describe("isLoopbackHost — the unified loopback forms", () => {
  test("accepts every loopback form all callers used to recognize", () => {
    for (const host of [
      "localhost",
      "LOCALHOST",
      "foo.localhost",
      "a.b.localhost",
      "127.0.0.1",
      "127.1.2.3",
      "127.255.255.254",
      "::1",
      "[::1]",
      "0:0:0:0:0:0:0:1",
      "  localhost  ",
      "  127.0.0.1 ",
    ]) {
      expect(isLoopbackHost(host), JSON.stringify(host)).toBe(true);
    }
  });

  test("rejects everything that is not loopback (fail-closed)", () => {
    for (const host of [
      "0.0.0.0",
      "192.168.1.1",
      "10.0.0.5",
      "169.254.169.254",
      "example.com",
      "localhost.example.com",
      "127.0.0.1.example.com",
      "127.1",
      "::2",
      "0:0:0:0:0:0:0:2",
      "fe80::1",
      "",
      "127.",
    ]) {
      expect(isLoopbackHost(host), JSON.stringify(host)).toBe(false);
    }
  });
});

describe("classifyUrlScheme — accepted and rejected schemes", () => {
  test("https always passes", () => {
    expect(classifyUrlScheme(new URL("https://hub.example.com:8081"))).toBe("https");
    expect(classifyUrlScheme(new URL("https://127.0.0.1:8081"))).toBe("https");
  });

  test("plain http passes only for loopback hosts", () => {
    expect(classifyUrlScheme(new URL("http://localhost:3000"))).toBe("loopback-http");
    expect(classifyUrlScheme(new URL("http://127.0.0.1:3000"))).toBe("loopback-http");
    expect(classifyUrlScheme(new URL("http://[::1]:3000"))).toBe("loopback-http");
    expect(classifyUrlScheme(new URL("http://foo.localhost:3000"))).toBe("loopback-http");
    expect(classifyUrlScheme(new URL("http://192.168.1.10:8081"))).toBeNull();
    expect(classifyUrlScheme(new URL("http://hub.example.com:8081"))).toBeNull();
  });

  test("the explicit opt-in allows plain http to any host", () => {
    expect(classifyUrlScheme(new URL("http://hub.example.com:8081"), { allowHttp: true })).toBe(
      "opt-in-http",
    );
    expect(classifyUrlScheme(new URL("http://192.168.1.10:8081"), { allowHttp: true })).toBe(
      "opt-in-http",
    );
    // Loopback still reports its own verdict under the opt-in.
    expect(classifyUrlScheme(new URL("http://localhost:3000"), { allowHttp: true })).toBe(
      "loopback-http",
    );
    // Absent/false opt-in stays fail-closed.
    expect(
      classifyUrlScheme(new URL("http://hub.example.com:8081"), { allowHttp: false }),
    ).toBeNull();
  });

  test("non-http(s) schemes are always refused", () => {
    expect(classifyUrlScheme(new URL("ftp://hub.example.com"))).toBeNull();
    expect(classifyUrlScheme(new URL("ftp://localhost:21"))).toBeNull();
    expect(classifyUrlScheme(new URL("ws://localhost:8080"))).toBeNull();
    expect(classifyUrlScheme(new URL("ftp://hub.example.com"), { allowHttp: true })).toBeNull();
  });
});
