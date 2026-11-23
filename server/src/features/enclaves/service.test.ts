import { describe, expect, test } from "bun:test";
import { artifactFileName, toEnclaveRecord } from "./service";
import type { EnclaveRow } from "./types";

const ROW: EnclaveRow = {
  id: "cl_test",
  name: "test-enclave",
  token_hash: "hash",
  token_prefix: "abcd1234",
  base_url: "http://127.0.0.1:8081",
  target: "bun-linux-x64",
  artifact_path: "/tmp/muzzle-test",
  artifact_size: 1234,
  downloads: 2,
  created_at: "2026-01-01T00:00:00.000Z",
  revoked_at: null,
};

describe("enclave records", () => {
  test("masks the token and merges presence", () => {
    const record = toEnclaveRecord(ROW, {
      connected: true,
      activeSessions: 2,
      lastSeenAt: "2026-01-01T00:01:00.000Z",
    });

    expect(record.token).toBe("••••••••abcd1234");
    expect(record.status).toBe("active");
    expect(record.connected).toBe(true);
    expect(record.activeSessions).toBe(2);
    expect(record.lastSeenAt).toBe("2026-01-01T00:01:00.000Z");
    expect(record.revokedAt).toBeUndefined();
  });

  test("falls back to the latest heartbeat and marks revoked enclaves", () => {
    const record = toEnclaveRecord(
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
