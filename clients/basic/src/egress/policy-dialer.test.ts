/**
 * Unit tests for the exclave egress policy dialer
 * (clients/basic/src/egress/policy-dialer.ts): the port gate, the STRICT
 * all-address public-IP rule (DNS rebinding / SSRF), validated-IP dialing
 * and the explicit test-only private-target knob.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import net from "node:net";
import {
  checkHostPort,
  dialTarget,
  type PolicyDialerOptions,
  PolicyError,
  type PolicyErrorCode,
} from "./policy-dialer";

const BASE: PolicyDialerOptions = {
  allowedPorts: [443],
};

/** Assert a dial denies with the expected PolicyError code. */
async function expectDeny(promise: Promise<unknown>, code: PolicyErrorCode): Promise<void> {
  try {
    await promise;
  } catch (err) {
    expect(err).toBeInstanceOf(PolicyError);
    expect((err as PolicyError).code).toBe(code);
    return;
  }
  throw new Error(`expected denial with code ${code}`);
}

describe("checkHostPort", () => {
  test("allows a listed port", () => {
    expect(() => checkHostPort(BASE, 443)).not.toThrow();
  });

  test("denies unlisted ports with bad_port", () => {
    try {
      checkHostPort(BASE, 8443);
    } catch (err) {
      expect((err as PolicyError).code).toBe("bad_port");
    }
  });

  test("SSOT F03: denies a port in allowedPorts but outside EGRESS_ALLOWED_PORTS", () => {
    // Defense-in-depth: even when the grant's allowedPorts lists port 80,
    // the dialer refuses it because 80 is not in the shared EGRESS_ALLOWED_PORTS.
    const opts: PolicyDialerOptions = { allowedPorts: [80] };
    try {
      checkHostPort(opts, 80);
      throw new Error("expected bad_port");
    } catch (err) {
      expect(err).toBeInstanceOf(PolicyError);
      expect((err as PolicyError).code).toBe("bad_port");
    }
  });

  test("SSOT F03: denies [443, 80] grant dialing port 80", () => {
    const opts: PolicyDialerOptions = { allowedPorts: [443, 80] };
    expect(() => checkHostPort(opts, 443)).not.toThrow();
    try {
      checkHostPort(opts, 80);
      throw new Error("expected bad_port");
    } catch (err) {
      expect((err as PolicyError).code).toBe("bad_port");
    }
  });

  test("test-only allowNonEgressPorts knob skips the EGRESS_ALLOWED_PORTS check", () => {
    const opts: PolicyDialerOptions = { allowedPorts: [8080], allowNonEgressPorts: true };
    expect(() => checkHostPort(opts, 8080)).not.toThrow();
  });
});

describe("dialTarget policy gate (no dial happens on denial)", () => {
  const resolveAll = async (): Promise<string[]> => ["93.184.216.34"];

  test("denies a non-public IP literal with dns_denied", async () => {
    for (const ip of ["127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.0.1", "::1", "fe80::1"]) {
      await expectDeny(dialTarget({ ...BASE, resolveAll }, ip, 443), "dns_denied");
    }
  });

  test("STRICT rule: one non-public answer among public ones denies the dial", async () => {
    // DNS rebinding / mixed answers: the first answer is public, the second
    // is private — the whole dial must be denied (the retired connector
    // accepted the first public answer; this dialer must not).
    const mixed = async (): Promise<string[]> => ["93.184.216.34", "127.0.0.1"];
    await expectDeny(dialTarget({ ...BASE, resolveAll: mixed }, "example.com", 443), "dns_denied");
  });

  test("denies when every answer is non-public", async () => {
    const priv = async (): Promise<string[]> => ["10.0.0.1", "192.168.0.1"];
    await expectDeny(dialTarget({ ...BASE, resolveAll: priv }, "example.com", 443), "dns_denied");
  });

  test("denies unresolvable hosts with resolve_failed", async () => {
    const failing = async (): Promise<string[]> => {
      throw new Error("nxdomain");
    };
    await expectDeny(
      dialTarget({ ...BASE, resolveAll: failing }, "example.com", 443),
      "resolve_failed",
    );
    const empty = async (): Promise<string[]> => [];
    await expectDeny(
      dialTarget({ ...BASE, resolveAll: empty }, "example.com", 443),
      "resolve_failed",
    );
  });
});

describe("dialTarget dialing (test-only private knob)", () => {
  let server: net.Server;
  let port: number;

  beforeAll(async () => {
    server = net.createServer((sock) => {
      sock.on("data", (chunk) => sock.write(chunk));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    port = typeof address === "object" && address !== null ? address.port : 0;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  test("dials the validated IP, not the hostname (rebinding-safe)", async () => {
    // The hostname deliberately does NOT resolve in real DNS; only the
    // injected resolver knows it. A dial by hostname would fail — success
    // proves the dial went to the validated IP.
    const opts: PolicyDialerOptions = {
      allowedPorts: [port],
      allowPrivateTargets: true, // test-only knob, explicit
      allowNonEgressPorts: true, // test-only: ephemeral loopback port
      resolveAll: async () => ["127.0.0.1"],
      dialTimeoutMs: 2_000,
    };
    const sock = await dialTarget(opts, "login.poc.test", port);
    expect(sock.remoteAddress).toBe("127.0.0.1");
    sock.destroy();
  });

  test("without the test-only knob the same target is denied", async () => {
    const opts: PolicyDialerOptions = {
      allowedPorts: [port],
      allowNonEgressPorts: true, // test-only: ephemeral loopback port
      resolveAll: async () => ["127.0.0.1"],
      dialTimeoutMs: 2_000,
    };
    await expectDeny(dialTarget(opts, "login.poc.test", port), "dns_denied");
  });

  test("a blackholed address fails with dial_failed within the timeout", async () => {
    const opts: PolicyDialerOptions = {
      allowedPorts: [1],
      allowPrivateTargets: true,
      allowNonEgressPorts: true, // test-only: port 1 is not in EGRESS_ALLOWED_PORTS
      resolveAll: async () => ["127.0.0.1"],
      dialTimeoutMs: 300,
    };
    // Nothing listens on port 1 — connection refused maps to dial_failed.
    await expectDeny(dialTarget(opts, "example.com", 1), "dial_failed");
  });
});

describe("dialTarget address fallback (R3)", () => {
  let server: net.Server;
  let port: number;

  beforeAll(async () => {
    server = net.createServer((sock) => {
      sock.on("data", (chunk) => sock.write(chunk));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    port = typeof address === "object" && address !== null ? address.port : 0;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  test("falls back to the next validated address when the first is unreachable", async () => {
    // First answer refuses the connection (nothing listens on 127.0.0.2),
    // second answer is the live echo server. The dial must succeed via the
    // fallback instead of failing on answers[0].
    const opts: PolicyDialerOptions = {
      allowedPorts: [port],
      allowPrivateTargets: true, // test-only knob, explicit
      allowNonEgressPorts: true, // test-only: ephemeral loopback port
      resolveAll: async () => ["127.0.0.2", "127.0.0.1"],
      dialTimeoutMs: 1_000,
    };
    const sock = await dialTarget(opts, "example.com", port);
    expect(sock.remoteAddress).toBe("127.0.0.1");
    sock.destroy();
  });

  test("all validated addresses unreachable answers dial_failed", async () => {
    const opts: PolicyDialerOptions = {
      allowedPorts: [port],
      allowPrivateTargets: true,
      allowNonEgressPorts: true, // test-only: ephemeral loopback port
      resolveAll: async () => ["127.0.0.2", "127.0.0.3"],
      dialTimeoutMs: 1_000,
    };
    await expectDeny(dialTarget(opts, "example.com", port), "dial_failed");
  });

  test("the STRICT all-public rule still applies before any fallback dial", async () => {
    // One non-public answer among public ones denies the whole dial — the
    // fallback must never widen the validated target set.
    const mixed = async (): Promise<string[]> => ["93.184.216.34", "127.0.0.1"];
    await expectDeny(
      dialTarget({ ...BASE, resolveAll: mixed, dialTimeoutMs: 500 }, "example.com", 443),
      "dns_denied",
    );
  });
});
