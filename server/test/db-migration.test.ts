import { Database } from "bun:sqlite";
import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDatabase } from "../src/core/db";

const dirs: string[] = [];

function tempDbPath(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-db-migration-"));
  dirs.push(dir);
  return join(dir, "muzzle.db");
}

afterEach(() => {
  for (const dir of dirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** Creates a current-schema database with one exclave and one live session. */
function createCurrentDatabase(path: string): void {
  const db = openDatabase(path);
  db.exec(`
    INSERT INTO exclaves (id, name, token_hash, token_prefix, base_url, target, created_at)
    VALUES ('cl_abc', 'laptop', 'hash-1', 'ag_live_x', 'http://host:8081', '/app', '2026-01-01');
  `);
  db.exec(`
    INSERT INTO sessions (id, exclave_id, connected_at, last_heartbeat_at)
    VALUES ('s1', 'cl_abc', '2026-01-01', '2026-01-01');
  `);
  db.close();
}

/**
 * Rewrites the current schema back to the pre-exclave one, optionally stopping
 * after one ALTER — the state a crash between the two statements used to leave.
 */
function downgrade(path: string, steps: { table?: boolean; column?: boolean }): void {
  const db = new Database(path);
  if (steps.table !== false) {
    db.exec("ALTER TABLE exclaves RENAME TO enclaves");
  }
  if (steps.column !== false) {
    db.exec("ALTER TABLE sessions RENAME COLUMN exclave_id TO enclave_id");
  }
  db.exec("DROP INDEX IF EXISTS idx_sessions_exclave");
  db.close();
}

function indexes(db: Database): string[] {
  return (
    db
      .query("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'sessions'")
      .all() as { name: string }[]
  ).map((row) => row.name);
}

function columns(db: Database, table: string): string[] {
  return (db.query(`PRAGMA table_info(${table})`).all() as { name: string }[]).map(
    (column) => column.name,
  );
}

describe("exclave naming migration", () => {
  test("renames a legacy database in place and keeps rows, FK and index", () => {
    const path = tempDbPath();
    createCurrentDatabase(path);
    downgrade(path, { table: true, column: true });

    const db = openDatabase(path);
    expect(columns(db, "exclaves")).toContain("cert_fingerprint");
    expect(columns(db, "sessions")).toContain("exclave_id");
    expect(columns(db, "sessions")).not.toContain("enclave_id");
    expect(indexes(db)).toContain("idx_sessions_exclave");
    expect(indexes(db)).not.toContain("idx_sessions_enclave");

    const exclave = db.query("SELECT id, name FROM exclaves WHERE id = 'cl_abc'").get() as {
      id: string;
      name: string;
    } | null;
    expect(exclave).toEqual({ id: "cl_abc", name: "laptop" });

    // The foreign key followed the rename and still cascades.
    db.exec("DELETE FROM exclaves WHERE id = 'cl_abc'");
    const sessions = db.query("SELECT COUNT(*) AS count FROM sessions").get() as { count: number };
    expect(sessions.count).toBe(0);
    db.close();

    // Running the migration again is a no-op.
    const again = openDatabase(path);
    expect(columns(again, "sessions")).toContain("exclave_id");
    again.close();
  });

  test("repairs the half-renamed state left by a crash between ALTERs", () => {
    const path = tempDbPath();
    createCurrentDatabase(path);
    // Table renamed, column not: this is where the old code could stop.
    downgrade(path, { table: true, column: false });

    const db = openDatabase(path);
    expect(columns(db, "exclaves")).toContain("token_hash");
    expect(columns(db, "sessions")).toContain("exclave_id");
    expect(columns(db, "sessions")).not.toContain("enclave_id");
    const sessions = db.query("SELECT COUNT(*) AS count FROM sessions").get() as { count: number };
    expect(sessions.count).toBe(1);
    db.close();
  });

  test("repairs a legacy column even when the table was already renamed", () => {
    const path = tempDbPath();
    createCurrentDatabase(path);
    downgrade(path, { table: false, column: true });

    const db = openDatabase(path);
    expect(columns(db, "sessions")).toContain("exclave_id");
    expect(columns(db, "sessions")).not.toContain("enclave_id");
    db.close();
  });

  test("refuses the ambiguous state with both tables and explains recovery", () => {
    const path = tempDbPath();
    createCurrentDatabase(path);
    const raw = new Database(path);
    raw.exec("CREATE TABLE enclaves (id TEXT PRIMARY KEY)");
    raw.close();

    expect(() => openDatabase(path)).toThrow(/both `enclaves` and `exclaves` tables/);
  });
});

describe("ops window schema migration", () => {
  /** Rewrites `ops_log` to the first shape this feature shipped. */
  function downgradeOpsLog(path: string): void {
    const raw = new Database(path);
    raw.exec("PRAGMA foreign_keys = ON;");
    raw.exec("DROP TABLE ops_log;");
    raw.exec(`
      CREATE TABLE ops_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        exclave_id TEXT NOT NULL REFERENCES exclaves(id) ON DELETE CASCADE,
        session_id TEXT,
        method TEXT,
        params TEXT,
        status TEXT NOT NULL CHECK (status IN ('ok','err')),
        error_code TEXT,
        duration_ms INTEGER NOT NULL DEFAULT 0
      );
      CREATE INDEX idx_ops_log_id ON ops_log(id DESC);
      INSERT INTO ops_log (ts, exclave_id, session_id, method, params, status, duration_ms)
      VALUES ('2026-01-01', 'cl_abc', 's1', 'secrets.get', '{"key":"k"}', 'ok', 3);
    `);
    raw.close();
  }

  test("adds the missing columns, drops the FK and keeps the rows", () => {
    const path = tempDbPath();
    createCurrentDatabase(path);
    downgradeOpsLog(path);

    const db = openDatabase(path);
    expect(columns(db, "ops_log")).toEqual([
      "id",
      "ts",
      "exclave_id",
      "session_id",
      "op_id",
      "method",
      "params",
      "params_truncated",
      "status",
      "error_code",
      "delivered",
      "duration_ms",
    ]);

    const ddl = db
      .query("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'ops_log'")
      .get() as {
      sql: string;
    };
    expect(ddl.sql).not.toContain("REFERENCES");
    expect(
      (
        db
          .query("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'ops_log'")
          .all() as {
          name: string;
        }[]
      ).map((row) => row.name),
    ).toEqual([]);

    const row = db.query("SELECT id, exclave_id, method, status FROM ops_log").get() as {
      id: number;
      exclave_id: string;
      method: string;
      status: string;
    };
    expect(row).toMatchObject({ exclave_id: "cl_abc", method: "secrets.get", status: "ok" });
    db.close();
  });

  test("op rows outlive the exclave after the migration", () => {
    const path = tempDbPath();
    createCurrentDatabase(path);
    downgradeOpsLog(path);

    const db = openDatabase(path);
    const migrated = db.query("SELECT id FROM ops_log").get() as { id: number };

    db.exec("DELETE FROM exclaves WHERE id = 'cl_abc'");
    const kept = db.query("SELECT COUNT(*) AS count FROM ops_log").get() as { count: number };
    expect(kept.count).toBe(1);

    // Ids keep increasing across the rebuild instead of restarting at 1.
    db.exec("INSERT INTO ops_log (ts, exclave_id, status) VALUES ('2026-01-02','cl_new','ok')");
    const last = db.query("SELECT MAX(id) AS id FROM ops_log").get() as { id: number };
    expect(last.id).toBeGreaterThan(migrated.id);
    db.close();
  });
});
