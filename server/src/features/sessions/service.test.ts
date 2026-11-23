import { describe, expect, test } from "bun:test";
import { openDatabase } from "../../core/db";
import {
  closeSession,
  countSessions,
  createSession,
  listSessions,
  toSessionRecord,
} from "./service";
import type { SessionRow } from "./types";

const ROW: SessionRow = {
  id: "session-1",
  client_id: "cl_test",
  connected_at: "2026-01-01T00:00:00.000Z",
  disconnected_at: "2026-01-01T00:01:30.000Z",
  last_heartbeat_at: "2026-01-01T00:01:20.000Z",
  remote_addr: "127.0.0.1",
  user_agent: "test",
  close_reason: "client_closed",
  client_name: "test-client",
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
        `INSERT INTO clients
          (id, name, token_hash, token_prefix, base_url, target, artifact_path,
           artifact_size, downloads, created_at, revoked_at)
         VALUES ('cl_test', 'test-client', 'hash', 'abcd1234', 'http://127.0.0.1:8081',
                 'bun-linux-x64', NULL, 0, 0, '2026-01-01T00:00:00.000Z', NULL)`,
      ).run();

      const session = createSession(db, {
        clientId: "cl_test",
        remoteAddr: "127.0.0.1",
        userAgent: "test",
      });
      expect(session.client_name).toBe("test-client");
      expect(countSessions(db, true)).toBe(1);
      expect(listSessions(db, { clientId: "cl_test" })).toHaveLength(1);

      expect(closeSession(db, session.id, "client_closed")).toBe(true);
      expect(countSessions(db, true)).toBe(0);

      const closed = listSessions(db)[0];
      expect(closed?.closeReason).toBe("client_closed");
      expect(closed?.disconnectedAt).not.toBeNull();
    } finally {
      db.close();
    }
  });
});
