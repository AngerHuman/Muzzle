import { afterAll, describe, expect, test } from "bun:test";
import { execSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Connector, type LeaseSession, readLeaseDirectory, startLeasePoller } from "./connector";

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
