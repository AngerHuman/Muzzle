import { describe, expect, test } from "bun:test";
import { openDatabase } from "../../core/db";
import { getStats } from "./service";

describe("stats read model", () => {
  test("aggregates exclaves, secrets and sessions", () => {
    const db = openDatabase(":memory:");
    try {
      db.query(
        `INSERT INTO exclaves
          (id, name, token_hash, token_prefix, base_url, target, artifact_path,
           artifact_size, downloads, created_at, revoked_at)
         VALUES
          ('ex_a', 'active-exclave', 'hash-a', 'aaaaaaaa', 'http://127.0.0.1:8081',
           'bun-linux-x64', NULL, 0, 0, '2026-01-01T00:00:00.000Z', NULL),
          ('ex_b', 'revoked-exclave', 'hash-b', 'bbbbbbbb', 'http://127.0.0.1:8081',
           'bun-linux-x64', NULL, 0, 0, '2026-01-01T00:00:00.000Z',
           '2026-01-02T00:00:00.000Z')`,
      ).run();

      db.query(
        `INSERT INTO secrets
          (id, key, type, plain, inject, browser, allowed_domains, allowed_bins,
           created_at, updated_at)
         VALUES ('sec_a', 'key', 'text', 0, 1, 1, '[]', '[]',
                 '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')`,
      ).run();
      db.query(
        `INSERT INTO secret_values (secret_id, data, updated_at)
         VALUES ('sec_a', '{"type":"text","value":"value"}', '2026-01-01T00:00:00.000Z')`,
      ).run();

      db.query(
        `INSERT INTO sessions
          (id, exclave_id, connected_at, disconnected_at, last_heartbeat_at,
           remote_addr, user_agent, close_reason)
         VALUES
          ('s_open', 'ex_a', '2026-01-01T00:00:00.000Z', NULL,
           '2026-01-01T00:00:00.000Z', NULL, NULL, NULL),
          ('s_closed', 'ex_b', '2026-01-01T00:00:00.000Z', '2026-01-01T00:01:00.000Z',
           '2026-01-01T00:00:00.000Z', NULL, NULL, 'exclave_closed')`,
      ).run();

      expect(getStats(db, 1)).toEqual({
        exclaves: { total: 2, active: 1, revoked: 1, connected: 1 },
        secrets: { total: 1 },
        sessions: { active: 1, total: 2 },
      });
    } finally {
      db.close();
    }
  });
});
