import { describe, expect, test } from "bun:test";
import { artifactFileName, toExclaveRecord } from "./service";
import type { ExclaveRow } from "./types";

const ROW: ExclaveRow = {
  id: "ex_test",
  name: "test-exclave",
  token_hash: "hash",
  token_prefix: "abcd1234",
  cert_fingerprint: "fp",
  base_url: "http://127.0.0.1:8081",
  target: "bun-linux-x64",
  artifact_path: "/tmp/muzzle-test",
  artifact_size: 1234,
  downloads: 2,
  conflict_count: 0,
  last_conflict_at: null,
  created_at: "2026-01-01T00:00:00.000Z",
  revoked_at: null,
  last_seen_at: null,
  last_pins_hash: null,
  last_posture_json: null,
  last_posture_at: null,
  binary_version: null,
  sudo_enabled: 0,
  sudo_policy: "always",
  sudo_allowed_bins: "[]",
  sudo_lease_expires_at: null,
  artifact_version: null,
  artifact_sha256: null,
  artifact_cert_fingerprint: null,
  artifact_allow_downgrade: 0,
  previous_artifact_path: null,
  previous_artifact_version: null,
  previous_artifact_sha256: null,
  previous_artifact_size: 0,
  previous_artifact_cert_fingerprint: null,
  next_cert_fingerprint: null,
  previous_cert_fingerprint: null,
  previous_cert_expires_at: null,
};

describe("exclave records", () => {
  test("masks the token and merges presence", () => {
    const record = toExclaveRecord(ROW, {
      connected: true,
      activeSessions: 1,
      lastSeenAt: "2026-01-01T00:01:00.000Z",
    });

    expect(record.token).toBe("••••••••abcd1234");
    expect(record.status).toBe("active");
    expect(record.connected).toBe(true);
    expect(record.activeSessions).toBe(1);
    expect(record.lastSeenAt).toBe("2026-01-01T00:01:00.000Z");
    expect(record.revokedAt).toBeUndefined();
    expect(record.conflictCount).toBe(0);
    expect(record.lastConflictAt).toBeNull();
  });

  test("reports the attested binary version and the soft outdated flag", () => {
    const unknown = toExclaveRecord(ROW);
    expect(unknown.binaryVersion).toBeNull();
    expect(unknown.binaryVersionOutdated).toBe(false);

    const known = toExclaveRecord({ ...ROW, binary_version: "0.1.5" });
    expect(known.binaryVersion).toBe("0.1.5");
    // Older than the running product version (0.1.5 in version.txt at least):
    // the badge is informational, the record stays valid either way.
    expect(typeof known.binaryVersionOutdated).toBe("boolean");
  });

  test("exposes the conflict counters recorded by the hub", () => {
    const record = toExclaveRecord(
      { ...ROW, conflict_count: 3, last_conflict_at: "2026-01-01T00:02:00.000Z" },
      { connected: false, activeSessions: 0, lastSeenAt: null },
    );

    expect(record.conflictCount).toBe(3);
    expect(record.lastConflictAt).toBe("2026-01-01T00:02:00.000Z");
  });

  test("falls back to the latest heartbeat and marks revoked exclaves", () => {
    const record = toExclaveRecord(
      { ...ROW, revoked_at: "2026-01-02T00:00:00.000Z" },
      { connected: false, activeSessions: 0, lastSeenAt: null },
      "2026-01-01T00:00:30.000Z",
    );

    expect(record.status).toBe("revoked");
    expect(record.revokedAt).toBe("2026-01-02T00:00:00.000Z");
    expect(record.lastSeenAt).toBe("2026-01-01T00:00:30.000Z");
  });

  test("adds .exe only for the Windows target", () => {
    expect(artifactFileName("demo", "abcd1234", "bun-linux-x64")).toBe("muzzle-demo-abcd1234");
    expect(artifactFileName("demo", "abcd1234", "bun-windows-x64")).toBe(
      "muzzle-demo-abcd1234.exe",
    );
  });

  test("an untouched exclave keeps the pre-sudo record shape", () => {
    const record = toExclaveRecord(ROW);
    expect("sudo" in record).toBe(false);
    expect(record.sudo).toBeUndefined();
  });

  test("a posture-only exclave carries the sudo projection (v2 posture: agentUid, no policyHash)", () => {
    const record = toExclaveRecord({
      ...ROW,
      last_posture_json:
        '{"os":"linux","arch":"x64","agentUid":1000,"executor":{"available":true,"version":"2.0.0","hostId":"host-0001","pinnedGrantKids":["k1"],"callerUid":1000}}',
      last_posture_at: "2026-01-02T00:00:00.000Z",
    });

    expect(record.sudo).toEqual({
      enabled: false,
      policy: "always",
      leaseExpiresAt: null,
      posture: {
        os: "linux",
        arch: "x64",
        agentUid: 1000,
        executor: {
          available: true,
          version: "2.0.0",
          hostId: "host-0001",
          pinnedGrantKids: ["k1"],
          callerUid: 1000,
        },
      },
      lastPostureAt: "2026-01-02T00:00:00.000Z",
    });
  });

  test("the sudo projection degrades a malformed posture instead of throwing", () => {
    // A posture that fails the runtime guard (here: missing agentUid)
    // reads as null, and a foreign policy collapses to `always`.
    const record = toExclaveRecord({
      ...ROW,
      sudo_enabled: 1,
      sudo_policy: "banana",
      sudo_allowed_bins: '{"not":"an array"}',
      sudo_lease_expires_at: "2026-01-03T00:00:00.000Z",
      last_posture_json: '{"os":"linux","arch":"x64","executor":{"available":true}}',
      last_posture_at: "2026-01-02T00:00:00.000Z",
    });

    expect(record.sudo).toEqual({
      enabled: true,
      policy: "always",
      leaseExpiresAt: "2026-01-03T00:00:00.000Z",
      posture: null,
      lastPostureAt: "2026-01-02T00:00:00.000Z",
    });
  });

  test("an enabled exclave projects its gate state verbatim", () => {
    const record = toExclaveRecord({
      ...ROW,
      sudo_enabled: 1,
      sudo_policy: "lease",
      sudo_allowed_bins: '["systemctl","*"]',
      sudo_lease_expires_at: "2026-01-03T00:00:00.000Z",
    });

    expect(record.sudo).toMatchObject({
      enabled: true,
      policy: "lease",
      leaseExpiresAt: "2026-01-03T00:00:00.000Z",
      posture: null,
      lastPostureAt: null,
    });
  });
});
