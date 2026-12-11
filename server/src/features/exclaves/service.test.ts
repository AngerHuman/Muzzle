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
});
