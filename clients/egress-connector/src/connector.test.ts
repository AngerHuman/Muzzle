import { afterAll, describe, expect, test } from "bun:test";
import { execSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  Connector,
  isPublicIp,
  type LeaseSession,
  readLeaseDirectory,
  startLeasePoller,
} from "./connector";

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "muzzle-connector-test-"));
const leaseDir = path.join(tmpRoot, "leases");
const certsDir = path.join(tmpRoot, "certs");
fs.mkdirSync(leaseDir, { recursive: true });
fs.mkdirSync(certsDir, { recursive: true });

/** Self-signed connector identity + CA file (contents only need to parse). */
function genCert(exclaveId: string): void {
  execSync(
    `openssl req -x509 -newkey rsa:2048 -keyout ${path.join(certsDir, `connector-${exclaveId}.key`)} ` +
      `-out ${path.join(certsDir, `connector-${exclaveId}.crt`)} -days 1 -nodes -subj "/CN=${exclaveId}" 2>/dev/null`,
  );
  fs.copyFileSync(path.join(certsDir, `connector-${exclaveId}.crt`), path.join(certsDir, "ca.crt"));
}

function writeLease(name: string, value: unknown): void {
  fs.writeFileSync(
    path.join(leaseDir, name),
    typeof value === "string" ? value : JSON.stringify(value),
  );
}

const lease = (exclaveId: string, sessionId: string) => ({
  exclaveId,
  sessions: [
    {
      sessionId,
      token: "tok",
      allowlist: ["login.poc.test"],
      allowedPorts: [443],
    },
  ],
});

const silent = () => {};

afterAll(() => {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

describe("readLeaseDirectory", () => {
  test("returns null when the lease directory cannot be read", () => {
    const logs: string[] = [];
    const res = readLeaseDirectory(
      path.join(tmpRoot, "does-not-exist"),
      certsDir,
      (m) => logs.push(m),
      new Set(),
    );
    expect(res).toBeNull();
    expect(logs[0]).toContain("keeping current leases");
  });

  test("reads a valid lease file whose exclave cert exists", () => {
    genCert("e1");
    writeLease("e1.json", lease("e1", "s1"));
    const res = readLeaseDirectory(leaseDir, certsDir, silent, new Set());
    expect(res).toHaveLength(1);
    expect(res?.[0]).toEqual({
      exclaveId: "e1",
      sessionId: "s1",
      token: "tok",
      allowlist: ["login.poc.test"],
      allowedPorts: [443],
    });
  });

  test("skips malformed JSON and DTO-invalid files, keeps valid ones", () => {
    writeLease("broken.json", "{not json");
    writeLease("invalid.json", { exclaveId: 42, sessions: "nope" });
    writeLease("notes.txt", "ignored");
    const logs: string[] = [];
    const res = readLeaseDirectory(leaseDir, certsDir, (m) => logs.push(m), new Set());
    expect(res).toHaveLength(1);
    expect(res?.[0]?.sessionId).toBe("s1");
    expect(logs.some((m) => m.includes("malformed lease file"))).toBe(true);
    expect(logs.some((m) => m.includes("invalid lease file"))).toBe(true);
  });

  test("skips leases of an exclave without a cert, warning only once", () => {
    writeLease("e2.json", lease("e2", "s2"));
    const logs: string[] = [];
    const warned = new Set<string>();
    const first = readLeaseDirectory(leaseDir, certsDir, (m) => logs.push(m), warned);
    const second = readLeaseDirectory(leaseDir, certsDir, (m) => logs.push(m), warned);
    expect(first?.some((l) => l.exclaveId === "e2")).toBe(false);
    expect(second?.some((l) => l.exclaveId === "e2")).toBe(false);
    expect(logs.filter((m) => m.includes("no cert connector-e2"))).toHaveLength(1);
  });

  test("rejects exclaveId with path traversal characters (D2)", () => {
    const logs: string[] = [];
    // Path traversal attempts in the exclaveId — used as a cert file name
    // component, so "../" or "/" must be rejected by the DTO.
    writeLease("evil.json", lease("../etc", "s1"));
    writeLease("evil2.json", lease("a/b", "s1"));
    writeLease("evil3.json", lease("a".repeat(65), "s1"));
    const res = readLeaseDirectory(leaseDir, certsDir, (m) => logs.push(m), new Set());
    // None of the traversal leases are accepted.
    expect(res?.some((l) => l.exclaveId.includes("/") || l.exclaveId.includes(".."))).toBe(false);
    expect(logs.some((m) => m.includes("invalid lease file"))).toBe(true);
    // Clean up.
    fs.rmSync(path.join(leaseDir, "evil.json"), { force: true });
    fs.rmSync(path.join(leaseDir, "evil2.json"), { force: true });
    fs.rmSync(path.join(leaseDir, "evil3.json"), { force: true });
  });
});

describe("Connector sync", () => {
  test("adds, removes and re-adds session channels as leases change", () => {
    const logs: string[] = [];
    const connector = new Connector({
      gwHost: "127.0.0.1",
      gwPort: 1, // nothing listens here: dials fail, channel map still tracks leases
      certsDir,
      log: (m) => logs.push(m),
    });
    const l: LeaseSession = {
      exclaveId: "e1",
      sessionId: "s1",
      token: "tok",
      allowlist: ["login.poc.test"],
      allowedPorts: [443],
    };

    connector.sync([l]);
    expect(connector.activeSessions).toEqual(["e1/s1"]);

    connector.sync([l]); // idempotent while the lease is present
    expect(connector.activeSessions).toEqual(["e1/s1"]);

    connector.sync([]);
    expect(connector.activeSessions).toEqual([]);
    expect(logs.some((m) => m.includes("lease acquired"))).toBe(true);
    expect(logs.some((m) => m.includes("session channel torn down"))).toBe(true);

    connector.sync([l]); // a re-issued lease dials again
    expect(connector.activeSessions).toEqual(["e1/s1"]);

    connector.stop();
    expect(connector.activeSessions).toEqual([]);
  });
});

describe("startLeasePoller", () => {
  test("picks up lease files dropped into the directory and stops cleanly", async () => {
    const logs: string[] = [];
    const poller = startLeasePoller({
      gwHost: "127.0.0.1",
      gwPort: 1,
      certsDir,
      leaseDir,
      pollMs: 50,
      log: (m) => logs.push(m),
    });
    try {
      writeLease("e1.json", lease("e1", "s9"));
      const deadline = Date.now() + 5000;
      while (!poller.connector.activeSessions.includes("e1/s9") && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(poller.connector.activeSessions).toContain("e1/s9");
    } finally {
      poller.stop();
    }
    expect(poller.connector.activeSessions).toEqual([]);
    fs.rmSync(path.join(leaseDir, "e1.json"), { force: true });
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
