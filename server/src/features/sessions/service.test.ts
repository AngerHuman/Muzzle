import { describe, expect, test } from "bun:test";
import { openDatabase } from "../../core/db";
import {
  closeSession,
  countSessionsSummary,
  createSession,
  listSessions,
  toSessionRecord,
} from "./service";
import type { SessionRow } from "./types";

const ROW: SessionRow = {
  id: "session-1",
  exclave_id: "ex_test",
  connected_at: "2026-01-01T00:00:00.000Z",
  disconnected_at: "2026-01-01T00:01:30.000Z",
  last_heartbeat_at: "2026-01-01T00:01:20.000Z",
  remote_addr: "127.0.0.1",
  user_agent: "test",
  close_reason: "exclave_closed",
  exclave_name: "test-exclave",
};

describe("session records", () => {
  test("computes durationSeconds and keeps null for open sessions", () => {
    expect(toSessionRecord(ROW).durationSeconds).toBe(90);
    expect(toSessionRecord({ ...ROW, disconnected_at: null }).durationSeconds).toBeNull();
  });

  test("creates, lists and closes a session", () => {
    const db = openDatabase(":memory:");
    try {
      db.query(
        `INSERT INTO exclaves
          (id, name, token_hash, token_prefix, base_url, target, artifact_path,
           artifact_size, downloads, created_at, revoked_at)
         VALUES ('ex_test', 'test-exclave', 'hash', 'abcd1234', 'http://127.0.0.1:8081',
                 'bun-linux-x64', NULL, 0, 0, '2026-01-01T00:00:00.000Z', NULL)`,
      ).run();

      const session = createSession(db, {
        exclaveId: "ex_test",
        remoteAddr: "127.0.0.1",
        userAgent: "test",
      });
      expect(session.exclave_name).toBe("test-exclave");
      expect(countSessionsSummary(db).active).toBe(1);
      expect(listSessions(db, { exclaveId: "ex_test" })).toHaveLength(1);

      expect(closeSession(db, session.id, "exclave_closed")).toBe(true);
      expect(countSessionsSummary(db).active).toBe(0);

      const closed = listSessions(db)[0];
      expect(closed?.closeReason).toBe("exclave_closed");
      expect(closed?.disconnectedAt).not.toBeNull();
    } finally {
      db.close();
    }
  });
});
