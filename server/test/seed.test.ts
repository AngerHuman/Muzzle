import { describe, expect, test } from "bun:test";
import { openDatabase } from "../src/core/db";
import { seedDemo } from "../src/seed";

describe("demo seed", () => {
  test("inserts the demo dataset and refuses a second run without --force", async () => {
    const db = openDatabase(":memory:");

    try {
      const first = await seedDemo(db);
      expect(first).toEqual({ secrets: 6, enclaves: 4, sessions: 3 });

      const counts = db
        .query(
          `SELECT
             (SELECT COUNT(*) FROM secrets) AS secrets,
             (SELECT COUNT(*) FROM enclaves) AS enclaves,
             (SELECT COUNT(*) FROM sessions) AS sessions,
             (SELECT COUNT(*) FROM sessions WHERE disconnected_at IS NULL) AS open`,
        )
        .get() as { secrets: number; enclaves: number; sessions: number; open: number };
      expect(counts).toEqual({ secrets: 6, enclaves: 4, sessions: 3, open: 1 });

      const hashes = db.query("SELECT token_hash FROM enclaves").all() as Array<{
        token_hash: string;
      }>;
      expect(hashes).toHaveLength(4);
      for (const row of hashes) {
        expect(row.token_hash).toMatch(/^[a-f0-9]{64}$/);
      }

      await expect(seedDemo(db)).rejects.toThrow("Database is not empty");

      const forced = await seedDemo(db, { force: true });
      expect(forced).toEqual({ secrets: 6, enclaves: 4, sessions: 3 });

      const after = db
        .query(
          `SELECT
             (SELECT COUNT(*) FROM secrets) AS secrets,
             (SELECT COUNT(*) FROM enclaves) AS enclaves,
             (SELECT COUNT(*) FROM sessions) AS sessions`,
        )
        .get() as { secrets: number; enclaves: number; sessions: number };
      expect(after).toEqual({ secrets: 6, enclaves: 4, sessions: 3 });
    } finally {
      db.close();
    }
  });
});
