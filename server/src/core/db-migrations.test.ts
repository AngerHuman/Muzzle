import { Database } from "bun:sqlite";
import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DB_SCHEMA_VERSION, openDatabase } from "./db";

/**
 * Regression tests for the 0.10.5 non-destructive migration batch
 * (`fix(db): make migrations non-destructive and persist build metadata`):
 *
 * - an unrecognized `ops_log` layout is backed up with a loud diagnostic,
 *   never dropped (the pre-0.10.5 `DROP TABLE ops_log` hazard);
 * - the `secret_sources` provider-CHECK rebuild copies whatever columns the
 *   old table has, so operator-set `default_*` modes survive;
 * - every step is transactional: a failed copy rolls back and leaves the
 *   original table untouched;
 * - the schema version stamp is recorded and upgraded.
 *
 * Each test builds a legacy-layout database file with raw SQL (the shape an
 * older binary would have left behind), then opens it through the real
 * `openDatabase` so the full migration pipeline runs.
 */

const NOW = "2026-01-01T00:00:00.000Z";

/** The `ops_log` column layout this build reads and writes (mirrors db.ts). */
const OPS_LOG_CURRENT_COLUMNS = [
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
  "duration_ms",
  "source_id",
  "traffic_tag",
];

/** The pre-0.9.13 `ops_log` layout (no `source_id`, no `traffic_tag`). */
const OPS_LOG_BASE_DDL = `
CREATE TABLE ops_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  exclave_id TEXT NOT NULL,
  session_id TEXT,
  op_id INTEGER,
  method TEXT,
  params TEXT,
  params_truncated INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL CHECK (status IN ('ok','err')),
  error_code TEXT,
  duration_ms INTEGER NOT NULL DEFAULT 0
);
`;

/** The 0.9.13 `ops_log` layout (`source_id` added, no `traffic_tag` yet). */
const OPS_LOG_WITH_SOURCE_DDL = `
CREATE TABLE ops_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  exclave_id TEXT NOT NULL,
  session_id TEXT,
  op_id INTEGER,
  method TEXT,
  params TEXT,
  params_truncated INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL CHECK (status IN ('ok','err')),
  error_code TEXT,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  source_id TEXT
);
`;

/** An `ops_log` layout no released binary ever created. */
const OPS_LOG_UNFAMILIAR_DDL = `
CREATE TABLE ops_log (
  id INTEGER PRIMARY KEY,
  ts TEXT,
  exclave_id TEXT,
  payload BLOB,
  mystery TEXT
);
`;

/** The pre-`source_kinds` `secret_sources` layout (kind named providers in a CHECK). */
const SECRET_SOURCES_CHECK_DDL = `
CREATE TABLE secret_sources (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  kind TEXT NOT NULL CHECK (kind IN ('bitwarden-cli','http','vaultwarden')),
  base_url TEXT,
  config_json TEXT NOT NULL DEFAULT '{}',
  credential_ref TEXT,
  refresh_mode TEXT NOT NULL DEFAULT 'cache' CHECK (refresh_mode IN ('op','cache')),
  refresh_ttl_ms INTEGER,
  max_concurrent INTEGER NOT NULL DEFAULT 4,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  decryptable INTEGER NOT NULL DEFAULT 1 CHECK (decryptable IN (0,1)),
  last_sync_at TEXT,
  last_error TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
`;

const dirs: string[] = [];

afterEach(() => {
  while (dirs.length > 0) {
    const dir = dirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-db-migrations-test-"));
  dirs.push(dir);
  return dir;
}

/** Creates a legacy-layout database file and returns its path. */
function legacyDb(ddl: string, seed?: (db: Database) => void): string {
  const path = join(tempDir(), "legacy.db");
  const db = new Database(path);
  try {
    db.exec(ddl);
    seed?.(db);
  } finally {
    db.close();
  }
  return path;
}

function columnList(db: Database, table: string): string[] {
  return (db.query(`PRAGMA table_info(${table})`).all() as { name: string }[]).map(
    (column) => column.name,
  );
}

function tableExists(db: Database, table: string): boolean {
  return (
    db.query("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?").get(table) !== null
  );
}

function tableSql(db: Database, table: string): string {
  const row = db
    .query("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?")
    .get(table) as { sql: string } | null;
  return row?.sql ?? "";
}

describe("migrateOpsLogTable", () => {
  test("adds source_id and traffic_tag in place to the pre-0.9.13 layout, rows preserved", () => {
    const path = legacyDb(OPS_LOG_BASE_DDL, (db) => {
      db.query(
        `INSERT INTO ops_log (ts, exclave_id, session_id, op_id, method, params, params_truncated, status, error_code, duration_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(NOW, "ex_1", "s_1", 7, "secrets.get", '{"key":"k"}', 0, "ok", null, 3);
    });

    const db = openDatabase(path);
    try {
      expect(columnList(db, "ops_log")).toEqual(OPS_LOG_CURRENT_COLUMNS);
      const row = db.query("SELECT * FROM ops_log").get() as Record<string, unknown>;
      expect(row.ts).toBe(NOW);
      expect(row.exclave_id).toBe("ex_1");
      expect(row.method).toBe("secrets.get");
      expect(row.params).toBe('{"key":"k"}');
      expect(row.duration_ms).toBe(3);
      expect(row.source_id).toBeNull();
      expect(row.traffic_tag).toBeNull();
      // The upgrade happened in place: no backup table was needed.
      expect(tableExists(db, "ops_log_backup")).toBe(false);
    } finally {
      db.close();
    }
  });

  test("adds only traffic_tag to the 0.9.13 layout, rows preserved", () => {
    const path = legacyDb(OPS_LOG_WITH_SOURCE_DDL, (db) => {
      db.query(
        `INSERT INTO ops_log (ts, exclave_id, method, status, duration_ms, source_id)
         VALUES (?, ?, ?, ?, ?, ?)`,
      ).run(NOW, "ex_1", "secrets.get", "err", 1, "src_1");
    });

    const db = openDatabase(path);
    try {
      expect(columnList(db, "ops_log")).toEqual(OPS_LOG_CURRENT_COLUMNS);
      const row = db.query("SELECT * FROM ops_log").get() as Record<string, unknown>;
      expect(row.source_id).toBe("src_1");
      expect(row.traffic_tag).toBeNull();
      expect(row.status).toBe("err");
    } finally {
      db.close();
    }
  });

  test("preserves an unrecognized layout as a backup table with a loud diagnostic, never drops it", () => {
    const path = legacyDb(OPS_LOG_UNFAMILIAR_DDL, (db) => {
      db.query(
        "INSERT INTO ops_log (id, ts, exclave_id, payload, mystery) VALUES (?, ?, ?, ?, ?)",
      ).run(1, NOW, "ex_1", "payload-bytes", "keep-me");
    });
    const warn = spyOn(console, "warn").mockImplementation(() => {});
    try {
      const db = openDatabase(path);
      try {
        // The server still boots: a fresh current-layout ops_log exists.
        expect(columnList(db, "ops_log")).toEqual(OPS_LOG_CURRENT_COLUMNS);
        expect(db.query("SELECT COUNT(*) AS n FROM ops_log").get()).toEqual({ n: 0 });

        // The original table survived intact under the backup name.
        expect(tableExists(db, "ops_log_backup")).toBe(true);
        expect(columnList(db, "ops_log_backup")).toEqual([
          "id",
          "ts",
          "exclave_id",
          "payload",
          "mystery",
        ]);
        const backed = db.query("SELECT * FROM ops_log_backup").get() as Record<string, unknown>;
        expect(backed.payload).toBe("payload-bytes");
        expect(backed.mystery).toBe("keep-me");

        // The fresh table got its indexes: the stale index names followed the
        // renamed table and were dropped so SCHEMA could recreate them here.
        const indexes = db
          .query(
            "SELECT name, tbl_name FROM sqlite_master WHERE type = 'index' AND name IN ('idx_ops_log_ts','idx_ops_log_exclave_id')",
          )
          .all() as Array<{ name: string; tbl_name: string }>;
        expect(indexes).toHaveLength(2);
        for (const index of indexes) expect(index.tbl_name).toBe("ops_log");

        // The diagnostic names the actual layout and the backup table.
        expect(warn).toHaveBeenCalledTimes(1);
        const message = String(warn.mock.calls[0]?.[0] ?? "");
        expect(message).toContain("unrecognized layout");
        expect(message).toContain("ops_log_backup");
        expect(message).toContain("payload");
      } finally {
        db.close();
      }
    } finally {
      warn.mockRestore();
    }
  });

  test("a repeated unrecognized layout never clobbers an earlier backup", () => {
    const path = legacyDb(
      `
      CREATE TABLE ops_log_backup (marker TEXT);
      INSERT INTO ops_log_backup (marker) VALUES ('first-backup');
      ${OPS_LOG_UNFAMILIAR_DDL}
      `,
      (db) => {
        db.query(
          "INSERT INTO ops_log (id, ts, exclave_id, payload, mystery) VALUES (1, ?, 'ex_1', 'p', 'm')",
        ).run(NOW);
      },
    );
    const warn = spyOn(console, "warn").mockImplementation(() => {});
    try {
      const db = openDatabase(path);
      try {
        expect(tableExists(db, "ops_log_backup")).toBe(true);
        expect(tableExists(db, "ops_log_backup_2")).toBe(true);
        expect(db.query("SELECT marker FROM ops_log_backup").get()).toEqual({
          marker: "first-backup",
        });
        expect(db.query("SELECT mystery FROM ops_log_backup_2").get()).toEqual({ mystery: "m" });
      } finally {
        db.close();
      }
    } finally {
      warn.mockRestore();
    }
  });

  test("re-opening a migrated database is a no-op: no new backup, no repeated diagnostic", () => {
    const path = legacyDb(OPS_LOG_UNFAMILIAR_DDL, (db) => {
      db.query(
        "INSERT INTO ops_log (id, ts, exclave_id, payload, mystery) VALUES (1, ?, 'ex_1', 'p', 'm')",
      ).run(NOW);
    });
    const warn = spyOn(console, "warn").mockImplementation(() => {});
    try {
      const first = openDatabase(path);
      first.close();
      expect(warn).toHaveBeenCalledTimes(1);

      const db = openDatabase(path);
      try {
        expect(warn).toHaveBeenCalledTimes(1);
        expect(tableExists(db, "ops_log_backup")).toBe(true);
        expect(tableExists(db, "ops_log_backup_2")).toBe(false);
        expect(db.query("SELECT mystery FROM ops_log_backup").get()).toEqual({ mystery: "m" });
        expect(columnList(db, "ops_log")).toEqual(OPS_LOG_CURRENT_COLUMNS);
      } finally {
        db.close();
      }
    } finally {
      warn.mockRestore();
    }
  });
});

describe("migrateSourceKindsTable", () => {
  test("rebuilds the provider-CHECK layout, preserving rows and registering their kinds", () => {
    const path = legacyDb(SECRET_SOURCES_CHECK_DDL, (db) => {
      const insert = db.query(
        `INSERT INTO secret_sources (id, name, kind, base_url, config_json, credential_ref, refresh_mode, refresh_ttl_ms, max_concurrent, enabled, decryptable, last_sync_at, last_error, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      insert.run(
        "src_1",
        "Bitwarden CLI",
        "bitwarden-cli",
        null,
        '{"x":1}',
        null,
        "op",
        5000,
        2,
        1,
        1,
        null,
        null,
        NOW,
        NOW,
      );
      insert.run(
        "src_2",
        "Vaultwarden",
        "vaultwarden",
        "https://vw.example",
        "{}",
        "cred-ref",
        "cache",
        null,
        4,
        1,
        0,
        null,
        "sync failed",
        NOW,
        NOW,
      );
    });

    const db = openDatabase(path);
    try {
      // The provider-naming CHECK is gone; the kind now references source_kinds.
      expect(tableSql(db, "secret_sources")).not.toContain("CHECK (kind IN");
      expect(tableSql(db, "secret_sources")).toContain("REFERENCES source_kinds(kind)");

      const rows = db.query("SELECT * FROM secret_sources ORDER BY id").all() as Array<
        Record<string, unknown>
      >;
      expect(rows).toHaveLength(2);
      expect(rows[0]?.name).toBe("Bitwarden CLI");
      expect(rows[0]?.kind).toBe("bitwarden-cli");
      expect(rows[0]?.config_json).toBe('{"x":1}');
      expect(rows[0]?.refresh_mode).toBe("op");
      expect(rows[0]?.refresh_ttl_ms).toBe(5000);
      expect(rows[0]?.max_concurrent).toBe(2);
      expect(rows[1]?.name).toBe("Vaultwarden");
      expect(rows[1]?.kind).toBe("vaultwarden");
      expect(rows[1]?.credential_ref).toBe("cred-ref");
      expect(rows[1]?.decryptable).toBe(0);
      expect(rows[1]?.last_error).toBe("sync failed");

      // Kinds were registered from the rows themselves.
      const kinds = db.query("SELECT kind FROM source_kinds ORDER BY kind").all() as Array<{
        kind: string;
      }>;
      expect(kinds.map((row) => row.kind)).toEqual(["bitwarden-cli", "vaultwarden"]);

      // Columns the old layout never had arrive with the fresh-DDL defaults.
      expect(rows[0]?.default_plain).toBe(0);
      expect(rows[0]?.default_inject).toBe(1);
      expect(rows[0]?.default_browser).toBe(0);

      // The rebuild left no unresolved foreign keys anywhere.
      expect(db.query("PRAGMA foreign_key_check").all()).toEqual([]);
      // Fully copied: no backup table was needed.
      expect(tableExists(db, "secret_sources_backup")).toBe(false);
    } finally {
      db.close();
    }
  });

  test("carries operator-set default_* values across the rebuild (regression: a fixed column list reset them)", () => {
    const path = legacyDb(
      `${SECRET_SOURCES_CHECK_DDL}
       ALTER TABLE secret_sources ADD COLUMN default_plain INTEGER NOT NULL DEFAULT 0;
       ALTER TABLE secret_sources ADD COLUMN default_inject INTEGER NOT NULL DEFAULT 1;
       ALTER TABLE secret_sources ADD COLUMN default_browser INTEGER NOT NULL DEFAULT 0;
      `,
      (db) => {
        db.query(
          `INSERT INTO secret_sources (id, name, kind, created_at, updated_at, default_plain, default_inject, default_browser)
           VALUES ('src_1', 'Bitwarden CLI', 'bitwarden-cli', ?, ?, 1, 0, 1)`,
        ).run(NOW, NOW);
      },
    );

    const db = openDatabase(path);
    try {
      const row = db.query("SELECT * FROM secret_sources").get() as Record<string, unknown>;
      expect(row.default_plain).toBe(1);
      expect(row.default_inject).toBe(0);
      expect(row.default_browser).toBe(1);
      expect(tableExists(db, "secret_sources_backup")).toBe(false);
    } finally {
      db.close();
    }
  });

  test("carries default_rest onto default_browser across the rebuild", () => {
    const path = legacyDb(
      `${SECRET_SOURCES_CHECK_DDL}
       ALTER TABLE secret_sources ADD COLUMN default_rest INTEGER NOT NULL DEFAULT 0;
      `,
      (db) => {
        db.query(
          `INSERT INTO secret_sources (id, name, kind, created_at, updated_at, default_rest)
           VALUES ('src_1', 'Bitwarden CLI', 'bitwarden-cli', ?, ?, 1)`,
        ).run(NOW, NOW);
      },
    );

    const db = openDatabase(path);
    try {
      const columns = columnList(db, "secret_sources");
      expect(columns).not.toContain("default_rest");
      expect(columns).toContain("default_browser");
      const row = db.query("SELECT * FROM secret_sources").get() as Record<string, unknown>;
      expect(row.default_browser).toBe(1);
    } finally {
      db.close();
    }
  });

  test("preserves a table with columns the current layout cannot hold as a backup, with a diagnostic", () => {
    const path = legacyDb(
      `${SECRET_SOURCES_CHECK_DDL}
       ALTER TABLE secret_sources ADD COLUMN legacy_blob TEXT;
      `,
      (db) => {
        db.query(
          `INSERT INTO secret_sources (id, name, kind, created_at, updated_at, legacy_blob)
           VALUES ('src_1', 'Bitwarden CLI', 'bitwarden-cli', ?, ?, 'keep-me')`,
        ).run(NOW, NOW);
      },
    );
    const warn = spyOn(console, "warn").mockImplementation(() => {});
    try {
      const db = openDatabase(path);
      try {
        // The live table was rebuilt without the unmappable column.
        expect(columnList(db, "secret_sources")).not.toContain("legacy_blob");
        const row = db.query("SELECT * FROM secret_sources").get() as Record<string, unknown>;
        expect(row.name).toBe("Bitwarden CLI");
        expect(row.kind).toBe("bitwarden-cli");

        // The original rows (including the unmappable value) survived.
        expect(tableExists(db, "secret_sources_backup")).toBe(true);
        const backed = db.query("SELECT * FROM secret_sources_backup").get() as Record<
          string,
          unknown
        >;
        expect(backed.legacy_blob).toBe("keep-me");

        // The backup diagnostic is among the warnings. (The 0.10.9 T23
        // unencrypted-storage warning may fire alongside it for the plaintext
        // rows, so the call count is not pinned.)
        const messages = warn.mock.calls.map((call) => String(call[0] ?? ""));
        const diagnostic = messages.find(
          (message) => message.includes("legacy_blob") && message.includes("secret_sources_backup"),
        );
        expect(diagnostic).toBeDefined();
      } finally {
        db.close();
      }
    } finally {
      warn.mockRestore();
    }
  });

  test("rolls back cleanly when the copy violates the current layout: the original table is untouched", () => {
    // default_plain added without its CHECK, holding a value the current
    // layout rejects: the copy into the rebuilt table must fail.
    const path = legacyDb(
      `${SECRET_SOURCES_CHECK_DDL}
       ALTER TABLE secret_sources ADD COLUMN default_plain INTEGER NOT NULL DEFAULT 0;
      `,
      (db) => {
        db.query(
          `INSERT INTO secret_sources (id, name, kind, created_at, updated_at, default_plain)
           VALUES ('src_1', 'Bitwarden CLI', 'bitwarden-cli', ?, ?, 5)`,
        ).run(NOW, NOW);
      },
    );

    expect(() => openDatabase(path)).toThrow();

    // Fail closed: the original table, rows and half-finished names are exactly
    // as the legacy binary left them (the whole rebuild is one transaction).
    const db = new Database(path);
    try {
      expect(tableSql(db, "secret_sources")).toContain("CHECK (kind IN");
      const row = db.query("SELECT * FROM secret_sources").get() as Record<string, unknown>;
      expect(row.name).toBe("Bitwarden CLI");
      expect(row.default_plain).toBe(5);
      expect(tableExists(db, "secret_sources_new")).toBe(false);
      expect(tableExists(db, "secret_sources_backup")).toBe(false);
    } finally {
      db.close();
    }
  });
});

describe("schema version stamp", () => {
  test("a future-stamped database is refused before any write (downgrade guard)", () => {
    // e2e/db-downgrade.e2e.ts pins the same guard against a real older
    // binary at the release/E2E gate; this unit test pins the Hub-side
    // half: the exact stable refusal message and a byte-identical file.
    const futureVersion = DB_SCHEMA_VERSION + 1;
    const path = join(tempDir(), "future.db");
    const newer = new Database(path);
    try {
      newer.exec(`PRAGMA user_version = ${futureVersion}`);
      newer.exec("CREATE TABLE sentinel (id TEXT PRIMARY KEY)");
      newer.exec("INSERT INTO sentinel VALUES ('untouched')");
    } finally {
      newer.close();
    }
    const before = readFileSync(path);

    expect(() => openDatabase(path)).toThrow(
      `Refusing to open database: schema version ${futureVersion} is newer than supported version ${DB_SCHEMA_VERSION} (downgrade not supported)`,
    );
    // The guard reads the stamp before any pragma or migration that could
    // write: the file is exactly what the "newer binary" left.
    expect(readFileSync(path)).toEqual(before);
  });

  test("stamps fresh and upgraded databases with DB_SCHEMA_VERSION", () => {
    expect(DB_SCHEMA_VERSION).toBe(3);

    // Fresh database.
    const freshPath = join(tempDir(), "fresh.db");
    const fresh = openDatabase(freshPath);
    try {
      expect(
        (fresh.query("PRAGMA user_version").get() as { user_version: number }).user_version,
      ).toBe(DB_SCHEMA_VERSION);
      expect(fresh.query("SELECT value FROM schema_meta WHERE key = 'version'").get()).toEqual({
        value: String(DB_SCHEMA_VERSION),
      });
    } finally {
      fresh.close();
    }

    // Databases stamped by older binaries are upgraded, not refused.
    for (const oldVersion of [1, 2]) {
      const path = join(tempDir(), `v${oldVersion}.db`);
      const legacy = new Database(path);
      try {
        legacy.exec(`PRAGMA user_version = ${oldVersion}`);
      } finally {
        legacy.close();
      }
      const db = openDatabase(path);
      try {
        expect(
          (db.query("PRAGMA user_version").get() as { user_version: number }).user_version,
        ).toBe(DB_SCHEMA_VERSION);
        expect(db.query("SELECT value FROM schema_meta WHERE key = 'version'").get()).toEqual({
          value: String(DB_SCHEMA_VERSION),
        });
      } finally {
        db.close();
      }
    }
  });
});

// --- 0.10.8 T22: the per-exclave secret ACL migration -------------------------------------

/** The pre-T22 `secrets` layout (every current column except exclave_scope). */
const SECRETS_PRE_ACL_DDL = `
CREATE TABLE secrets (
  id TEXT PRIMARY KEY,
  key TEXT NOT NULL UNIQUE,
  type TEXT NOT NULL DEFAULT 'text',
  plain INTEGER NOT NULL DEFAULT 0 CHECK (plain IN (0,1)),
  inject INTEGER NOT NULL DEFAULT 1 CHECK (inject IN (0,1)),
  browser INTEGER NOT NULL DEFAULT 1 CHECK (browser IN (0,1)),
  require_approval INTEGER NOT NULL DEFAULT 0 CHECK (require_approval IN (0,1)),
  allowed_domains TEXT NOT NULL DEFAULT '[]',
  allowed_bins TEXT NOT NULL DEFAULT '[]',
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
`;

describe("migrateSecretsExclaveScope (0.10.8 T22 per-exclave ACL)", () => {
  test("grandfathers legacy rows to scope 'all', keeps every other column, warns once", () => {
    const path = legacyDb(SECRETS_PRE_ACL_DDL, (db) => {
      const insert = db.query(
        `INSERT INTO secrets
          (id, key, type, plain, inject, browser, require_approval, allowed_domains, allowed_bins, note, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      insert.run(
        "sec_legacy_1",
        "legacy_one",
        "login",
        1,
        0,
        1,
        1,
        '["example.com"]',
        '["curl"]',
        "keep-this-note",
        NOW,
        NOW,
      );
      insert.run("sec_legacy_2", "legacy_two", "text", 0, 1, 1, 0, "[]", "[]", "", NOW, NOW);
    });

    const warn = spyOn(console, "warn").mockImplementation(() => {});
    try {
      const db = openDatabase(path);
      try {
        // The column exists and every legacy row was grandfathered to 'all'.
        expect(columnList(db, "secrets")).toContain("exclave_scope");
        const rows = db.query("SELECT * FROM secrets ORDER BY key").all() as Array<
          Record<string, unknown>
        >;
        expect(rows).toHaveLength(2);
        for (const row of rows) expect(row.exclave_scope).toBe("all");

        // Every other column is untouched: modes, require_approval, the
        // allowed_* lists and the note keep their stored values.
        const one = rows.find((row) => row.key === "legacy_one");
        expect(one).toMatchObject({
          type: "login",
          plain: 1,
          inject: 0,
          browser: 1,
          require_approval: 1,
          allowed_domains: '["example.com"]',
          allowed_bins: '["curl"]',
          note: "keep-this-note",
        });
        const two = rows.find((row) => row.key === "legacy_two");
        expect(two).toMatchObject({
          type: "text",
          plain: 0,
          inject: 1,
          browser: 1,
          require_approval: 0,
          allowed_domains: "[]",
          allowed_bins: "[]",
        });

        // The grant table exists (created by the fresh SCHEMA on every open).
        expect(tableExists(db, "secret_exclave_grants")).toBe(true);

        // The explicit grandfathering warning was emitted.
        expect(warn).toHaveBeenCalledTimes(1);
        const message = String(warn.mock.calls[0]?.[0] ?? "");
        expect(message).toContain("grandfathered");
        expect(message).toContain("exclave_scope='all'");
      } finally {
        db.close();
      }
    } finally {
      warn.mockRestore();
    }
  });

  test("is idempotent: a re-run never re-flips an operator's re-scope", () => {
    const path = legacyDb(SECRETS_PRE_ACL_DDL, (db) => {
      db.query(
        `INSERT INTO secrets (id, key, type, plain, inject, browser, require_approval, allowed_domains, allowed_bins, note, created_at, updated_at)
         VALUES ('sec_legacy_1', 'legacy_one', 'text', 0, 1, 1, 0, '[]', '[]', '', ?, ?)`,
      ).run(NOW, NOW);
    });

    // First open: the migration runs and grandfathers the row.
    const first = openDatabase(path);
    first.close();

    // The operator re-scopes the secret before the next startup.
    const between = new Database(path);
    between.query("UPDATE secrets SET exclave_scope = 'granted' WHERE id = 'sec_legacy_1'").run();
    between.close();

    // Second open: the column guard skips the migration entirely — the
    // operator's re-scope survives and no second warning is emitted.
    const warn = spyOn(console, "warn").mockImplementation(() => {});
    try {
      const db = openDatabase(path);
      try {
        const row = db
          .query("SELECT exclave_scope FROM secrets WHERE id = 'sec_legacy_1'")
          .get() as {
          exclave_scope: string;
        };
        expect(row.exclave_scope).toBe("granted");
        expect(warn).not.toHaveBeenCalled();
      } finally {
        db.close();
      }
    } finally {
      warn.mockRestore();
    }
  });

  test("fresh databases default new rows to deny-all ('none')", () => {
    const db = openDatabase(":memory:");
    try {
      expect(columnList(db, "secrets")).toContain("exclave_scope");
      expect(tableExists(db, "secret_exclave_grants")).toBe(true);
      // A raw insert that omits the column gets the deny-all DDL default.
      db.query(
        `INSERT INTO secrets (id, key, type, plain, inject, browser, require_approval, allowed_domains, allowed_bins, note, created_at, updated_at)
         VALUES ('sec_new', 'new_secret', 'text', 0, 0, 0, 1, '[]', '[]', '', ?, ?)`,
      ).run(NOW, NOW);
      const row = db.query("SELECT exclave_scope FROM secrets WHERE id = 'sec_new'").get() as {
        exclave_scope: string;
      };
      expect(row.exclave_scope).toBe("none");
    } finally {
      db.close();
    }
  });
});
