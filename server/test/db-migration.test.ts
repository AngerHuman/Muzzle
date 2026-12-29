import { Database, SQLiteError } from "bun:sqlite";
import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DB_SCHEMA_VERSION, isSqliteConstraintError, openDatabase } from "../src/core/db";
import {
  getExclaveRowByCertFingerprint,
  resolveExclaveByCertFingerprint,
  updateExclavePosture,
} from "../src/features/exclaves/repository";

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

describe("ops window schema guard", () => {
  /** The FK-bound shape an earlier build of this unreleased feature created. */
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

  test("drops a stale window shape, recreates the current one, keeps the exclaves", () => {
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
      "duration_ms",
      "source_id",
      "traffic_tag",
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
      )
        .map((row) => row.name)
        .sort(),
    ).toEqual(["idx_ops_log_exclave_id", "idx_ops_log_ts"]);

    // Incompatible pre-release shapes are dropped rather than copied into
    // columns the old shape never had (`op_id`, `params_truncated`).
    expect(
      (db.query("SELECT COUNT(*) AS count FROM ops_log").get() as { count: number }).count,
    ).toBe(0);
    expect(
      (db.query("SELECT COUNT(*) AS count FROM exclaves").get() as { count: number }).count,
    ).toBe(1);
    db.close();
  });

  test("leaves a current-shape window and its rows alone", () => {
    const path = tempDbPath();
    createCurrentDatabase(path);
    let db = openDatabase(path);
    db.exec("INSERT INTO ops_log (ts, exclave_id, status) VALUES ('2026-01-02','cl_abc','ok')");
    db.close();

    db = openDatabase(path);
    expect(
      (db.query("SELECT COUNT(*) AS count FROM ops_log").get() as { count: number }).count,
    ).toBe(1);
    db.close();
  });

  /**
   * Rewrites ops_log to an older released shape (0.9.12: with `source_id`,
   * without `traffic_tag`; or the pre-source_id base shape) with one live row,
   * so the in-place ADD COLUMN migration is exercised against real data.
   */
  function downgradeOpsLogColumns(path: string, shape: "with-source" | "base"): void {
    const raw = new Database(path);
    raw.exec("DROP TABLE ops_log;");
    raw.exec(`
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
        ${shape === "with-source" ? ", source_id TEXT" : ""}
      );
    `);
    raw.exec(
      shape === "with-source"
        ? `INSERT INTO ops_log (ts, exclave_id, method, status, duration_ms, source_id)
           VALUES ('2026-01-01', 'cl_abc', 'secrets.get', 'ok', 3, 'src_1')`
        : `INSERT INTO ops_log (ts, exclave_id, method, status, duration_ms)
           VALUES ('2026-01-01', 'cl_abc', 'secrets.get', 'ok', 3)`,
    );
    raw.close();
  }

  test("adds traffic_tag in place to a 0.9.12 ops_log and preserves its rows", () => {
    const path = tempDbPath();
    createCurrentDatabase(path);
    downgradeOpsLogColumns(path, "with-source");

    const db = openDatabase(path);
    expect(columns(db, "ops_log")).toContain("traffic_tag");
    const row = db.query("SELECT method, source_id, traffic_tag FROM ops_log").get() as {
      method: string;
      source_id: string | null;
      traffic_tag: string | null;
    };
    // The existing row survives with its provenance intact and no tag.
    expect(row.method).toBe("secrets.get");
    expect(row.source_id).toBe("src_1");
    expect(row.traffic_tag).toBeNull();
    db.close();
  });

  test("adds source_id and traffic_tag in place to a pre-source_id ops_log", () => {
    const path = tempDbPath();
    createCurrentDatabase(path);
    downgradeOpsLogColumns(path, "base");

    const db = openDatabase(path);
    const cols = columns(db, "ops_log");
    expect(cols).toContain("source_id");
    expect(cols).toContain("traffic_tag");
    const row = db.query("SELECT method, source_id, traffic_tag FROM ops_log").get() as {
      method: string;
      source_id: string | null;
      traffic_tag: string | null;
    };
    expect(row.method).toBe("secrets.get");
    expect(row.source_id).toBeNull();
    expect(row.traffic_tag).toBeNull();
    db.close();
  });
});

describe("source kinds migration", () => {
  /**
   * A database from the build whose CHECK enumerated the supported providers:
   * the old table, a legacy kind with no driver, a live binding child row, and
   * no `provider_item_type` column.
   */
  function createCheckLayoutDatabase(path: string, options: { strayTable?: boolean } = {}): void {
    const db = openDatabase(path);
    db.exec("PRAGMA foreign_keys = OFF");
    db.exec(`
      DROP TABLE secret_sources;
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
      INSERT INTO secret_sources (id, name, kind, base_url, config_json, created_at, updated_at)
      VALUES ('src_old', 'legacy', 'bitwarden-cli', 'https://legacy.example.com/', '{}',
              '2026-01-01', '2026-01-01');

      INSERT INTO secrets (id, key, type, plain, inject, browser, allowed_domains, allowed_bins,
                           note, created_at, updated_at)
      VALUES ('sec_1', 'ext_legacy', 'text', 1, 1, 1, '[]', '[]', '', '2026-01-01', '2026-01-01');
      INSERT INTO secret_bindings (secret_id, source_id, external_ref, item_type, presence_json,
                                   uris_json, revision, created_at, updated_at)
      VALUES ('sec_1', 'src_old', 'item-1', 'text', '{"value":true}', '[]', 'rev-1',
              '2026-01-01', '2026-01-01');

      ALTER TABLE secret_bindings DROP COLUMN provider_item_type;
    `);
    if (options.strayTable) {
      db.exec("CREATE TABLE secret_sources_new (id TEXT)");
    }
    db.close();
  }

  test("rebuilds the CHECK layout, keeps the row and its child, and enforces the reference table", () => {
    const path = tempDbPath();
    createCheckLayoutDatabase(path);

    const db = openDatabase(path);
    try {
      const ddl = (
        db.query("SELECT sql FROM sqlite_master WHERE name = 'secret_sources'").get() as {
          sql: string;
        }
      ).sql;
      // The provider list is gone; the kind now references a table of kinds.
      expect(ddl).not.toContain("CHECK (kind IN");
      expect(ddl).toContain("REFERENCES source_kinds");

      // The row and its binding survived the rebuild.
      expect(db.query("SELECT id, kind FROM secret_sources").get()).toEqual({
        id: "src_old",
        kind: "bitwarden-cli",
      });
      expect(
        db.query("SELECT source_id, external_ref, revision FROM secret_bindings").get(),
      ).toEqual({ source_id: "src_old", external_ref: "item-1", revision: "rev-1" });
      expect(db.query("PRAGMA foreign_key_check").all()).toEqual([]);

      // The legacy kind was registered during the rebuild, so status can report
      // `no_driver` instead of the row disappearing.
      const kinds = (db.query("SELECT kind FROM source_kinds").all() as { kind: string }[]).map(
        (entry) => entry.kind,
      );
      expect(kinds).toContain("bitwarden-cli");

      // The rebuild's new table carries the default-mode columns with their
      // fresh-table defaults, filled without the legacy rows knowing about them.
      expect(
        db.query("SELECT default_plain, default_inject, default_browser FROM secret_sources").get(),
      ).toEqual({
        default_plain: 0,
        default_inject: 1,
        default_browser: 0,
      });

      // A raw insert with an unregistered kind is refused by the foreign key.
      expect(() =>
        db
          .query(
            `INSERT INTO secret_sources (id, name, kind, config_json, created_at, updated_at)
             VALUES ('src_bad', 'bad', 'no-such-provider', '{}', '2026-01-01', '2026-01-01')`,
          )
          .run(),
      ).toThrow(/FOREIGN KEY/i);
    } finally {
      db.close();
    }

    // Second start: the migration is behind us and must not duplicate anything.
    const again = openDatabase(path);
    try {
      expect(
        (again.query("SELECT COUNT(*) AS n FROM secret_sources").get() as { n: number }).n,
      ).toBe(1);
      expect((again.query("SELECT COUNT(*) AS n FROM source_kinds").get() as { n: number }).n).toBe(
        1,
      );
      expect(again.query("PRAGMA foreign_key_check").all()).toEqual([]);
    } finally {
      again.close();
    }
  });

  test("a leftover rebuild table does not brick the next start", () => {
    const path = tempDbPath();
    createCheckLayoutDatabase(path, { strayTable: true });

    const db = openDatabase(path);
    try {
      expect(db.query("SELECT kind FROM secret_sources").get()).toEqual({ kind: "bitwarden-cli" });
      expect(
        (db.query("SELECT name FROM sqlite_master WHERE name = 'secret_sources_new'").get() as {
          name: string;
        } | null) ?? null,
      ).toBeNull();
    } finally {
      db.close();
    }
  });

  test("bindings from an older build gain the raw provider item type", () => {
    const path = tempDbPath();
    // Start from a database that predates the column, so the ADD COLUMN branch
    // actually runs (a fresh database gets it from CREATE TABLE).
    const first = openDatabase(path);
    first.exec("ALTER TABLE secret_bindings DROP COLUMN provider_item_type");
    first.close();

    const db = openDatabase(path);
    try {
      const columns = (
        db.query("PRAGMA table_info(secret_bindings)").all() as { name: string }[]
      ).map((column) => column.name);
      expect(columns).toContain("provider_item_type");
      expect(db.query("SELECT value FROM schema_meta WHERE key = 'version'").get()).toEqual({
        value: String(DB_SCHEMA_VERSION),
      });
    } finally {
      db.close();
    }
  });

  test("a v1-stamped database upgrades schema_meta.version to the current schema version", () => {
    const path = tempDbPath();
    // Simulate a v1 database: the previous schema stamp in BOTH places.
    const first = openDatabase(path);
    first.exec("PRAGMA user_version = 1");
    first.exec("INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('version', '1')");
    first.close();

    const db = openDatabase(path);
    try {
      // INSERT OR REPLACE (not OR IGNORE): the upgrade must UPDATE the stale
      // '1', not keep it next to a version-2 user_version.
      expect(db.query("PRAGMA user_version").get()).toEqual({ user_version: DB_SCHEMA_VERSION });
      expect(db.query("SELECT value FROM schema_meta WHERE key = 'version'").get()).toEqual({
        value: String(DB_SCHEMA_VERSION),
      });
      // The v2 operations table exists after the upgrade.
      const tables = (
        db.query("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[]
      ).map((row) => row.name);
      expect(tables).toContain("operations");
    } finally {
      db.close();
    }
  });
});

describe("default modes and binding bookkeeping migration", () => {
  /**
   * A post-`source_kinds` database from before default modes and per-item
   * bookkeeping existed: the kind references the table, but neither the
   * `default_*` columns nor the binding's `decryptable`/`missing_since` are
   * there. Built with raw SQL because the current build's fresh schema already
   * carries the columns and they cannot all be dropped in place.
   */
  function createPreDefaultsLayoutDatabase(path: string): void {
    const db = openDatabase(path);
    db.exec("PRAGMA foreign_keys = OFF;");
    db.exec("INSERT OR IGNORE INTO source_kinds (kind) VALUES ('vaultwarden');");
    db.exec(`
      DROP TABLE secret_bindings;
      DROP TABLE secret_sources;
      CREATE TABLE secret_sources (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE COLLATE NOCASE,
        kind TEXT NOT NULL REFERENCES source_kinds(kind),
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
      INSERT INTO secret_sources (id, name, kind, base_url, config_json, created_at, updated_at)
      VALUES ('src_old', 'legacy', 'vaultwarden', 'https://legacy.example.com/', '{}',
              '2026-01-01', '2026-01-01');

      CREATE TABLE secret_bindings (
        secret_id TEXT PRIMARY KEY REFERENCES secrets(id) ON DELETE CASCADE,
        source_id TEXT NOT NULL REFERENCES secret_sources(id) ON DELETE RESTRICT,
        external_ref TEXT NOT NULL,
        item_type TEXT NOT NULL,
        provider_item_type TEXT,
        presence_json TEXT NOT NULL DEFAULT '{}',
        uris_json TEXT NOT NULL DEFAULT '[]',
        revision TEXT,
        external_updated_at TEXT,
        external_deleted_at TEXT,
        last_check_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (source_id, external_ref)
      );
      INSERT INTO secret_bindings (secret_id, source_id, external_ref, item_type, presence_json,
                                    uris_json, revision, created_at, updated_at)
      VALUES ('sec_1', 'src_old', 'item-1', 'text', '{"value":true}', '[]', 'rev-1',
              '2026-01-01', '2026-01-01');
    `);
    db.close();
  }

  test("older sources gain inject-only defaults and bindings gain readable/present bookkeeping", () => {
    const path = tempDbPath();
    // The source row needs a live secrets row to satisfy the binding's FK.
    const seeded = openDatabase(path);
    seeded.exec(`
      INSERT INTO secrets (id, key, type, plain, inject, browser, allowed_domains, allowed_bins,
                           note, created_at, updated_at)
      VALUES ('sec_1', 'ext_legacy', 'text', 1, 1, 0, '[]', '[]', '', '2026-01-01', '2026-01-01');
    `);
    seeded.close();
    createPreDefaultsLayoutDatabase(path);

    const db = openDatabase(path);
    try {
      // The source kept its identity and gained the fresh-table defaults.
      expect(
        db
          .query("SELECT id, default_plain, default_inject, default_browser FROM secret_sources")
          .get(),
      ).toEqual({ id: "src_old", default_plain: 0, default_inject: 1, default_browser: 0 });

      // The binding kept its observation and gained the new bookkeeping.
      expect(
        db
          .query(
            "SELECT external_ref, decryptable, missing_since, presence_json FROM secret_bindings",
          )
          .get(),
      ).toEqual({
        external_ref: "item-1",
        decryptable: 1,
        missing_since: null,
        presence_json: '{"value":true}',
      });
      expect(db.query("PRAGMA foreign_key_check").all()).toEqual([]);
    } finally {
      db.close();
    }

    // Second start: idempotent.
    const again = openDatabase(path);
    try {
      expect(
        again.query("SELECT default_inject FROM secret_sources WHERE id = 'src_old'").get(),
      ).toEqual({ default_inject: 1 });
    } finally {
      again.close();
    }
  });
});

describe("exclave self-update columns migration", () => {
  /** Every column the self-update release/fingerprint state is stored in. */
  const UPDATE_COLUMNS = [
    "artifact_version",
    "artifact_sha256",
    "artifact_cert_fingerprint",
    "artifact_allow_downgrade",
    "previous_artifact_path",
    "previous_artifact_version",
    "previous_artifact_sha256",
    "previous_artifact_size",
    "previous_artifact_cert_fingerprint",
    "next_cert_fingerprint",
    "previous_cert_fingerprint",
    "previous_cert_expires_at",
  ];

  /** Rewrites the current schema back to the pre-self-update state. */
  function dropUpdateColumns(path: string): void {
    const raw = new Database(path);
    for (const column of UPDATE_COLUMNS) {
      raw.exec(`ALTER TABLE exclaves DROP COLUMN ${column};`);
    }
    raw.close();
  }

  test("adds every self-update column to an older database, idempotently", () => {
    const path = tempDbPath();
    createCurrentDatabase(path);
    dropUpdateColumns(path);

    const db = openDatabase(path);
    try {
      const cols = columns(db, "exclaves");
      for (const column of UPDATE_COLUMNS) expect(cols).toContain(column);
      // A pre-existing row keeps its identity and reads as "no release
      // metadata": it is simply never offered by update.check.
      expect(
        db
          .query(
            `SELECT cert_fingerprint, artifact_version, artifact_sha256,
                    artifact_allow_downgrade, next_cert_fingerprint
               FROM exclaves WHERE id = 'cl_abc'`,
          )
          .get(),
      ).toEqual({
        cert_fingerprint: null,
        artifact_version: null,
        artifact_sha256: null,
        artifact_allow_downgrade: 0,
        next_cert_fingerprint: null,
      });
    } finally {
      db.close();
    }

    // Second start: each column exists exactly once.
    const again = openDatabase(path);
    try {
      const cols = columns(again, "exclaves");
      for (const column of UPDATE_COLUMNS) {
        expect(cols.filter((name) => name === column)).toEqual([column]);
      }
    } finally {
      again.close();
    }
  });

  test("the single-fingerprint lookup keeps working on a migrated row", () => {
    const path = tempDbPath();
    createCurrentDatabase(path);
    dropUpdateColumns(path);

    const db = openDatabase(path);
    try {
      db.exec("UPDATE exclaves SET cert_fingerprint = 'fp-current' WHERE id = 'cl_abc';");
      expect(getExclaveRowByCertFingerprint(db, "fp-current")?.id).toBe("cl_abc");
      // Nothing is accepted besides the current identity until an update
      // records a next one.
      expect(resolveExclaveByCertFingerprint(db, "fp-other")).toBeUndefined();
    } finally {
      db.close();
    }
  });
});

describe("exclave posture columns migration", () => {
  /** Rewrites the current schema back to the pre-posture state. */
  function dropPostureColumns(path: string): void {
    const raw = new Database(path);
    raw.exec("ALTER TABLE exclaves DROP COLUMN last_posture_json;");
    raw.exec("ALTER TABLE exclaves DROP COLUMN last_posture_at;");
    raw.close();
  }

  test("adds both posture columns as NULL for a database created before them, idempotently", () => {
    const path = tempDbPath();
    createCurrentDatabase(path);
    dropPostureColumns(path);

    const db = openDatabase(path);
    try {
      const cols = columns(db, "exclaves");
      expect(cols).toContain("last_posture_json");
      expect(cols).toContain("last_posture_at");
      expect(
        db
          .query("SELECT last_posture_json, last_posture_at FROM exclaves WHERE id = 'cl_abc'")
          .get(),
      ).toEqual({ last_posture_json: null, last_posture_at: null });
    } finally {
      db.close();
    }

    // Second start: the columns exist exactly once and the rows are untouched.
    const again = openDatabase(path);
    try {
      const cols = columns(again, "exclaves");
      expect(cols.filter((name) => name === "last_posture_json")).toEqual(["last_posture_json"]);
      expect(cols.filter((name) => name === "last_posture_at")).toEqual(["last_posture_at"]);
      expect(
        again
          .query("SELECT last_posture_json, last_posture_at FROM exclaves WHERE id = 'cl_abc'")
          .get(),
      ).toEqual({ last_posture_json: null, last_posture_at: null });
    } finally {
      again.close();
    }
  });

  test("updateExclavePosture persists the JSON and timestamp; unknown id is a no-op", () => {
    const path = tempDbPath();
    const db = openDatabase(path);
    try {
      db.exec(`
        INSERT INTO exclaves (id, name, token_hash, token_prefix, base_url, target, created_at)
        VALUES ('cl_abc', 'laptop', 'hash-1', 'ag_live_x', 'http://host:8081', '/app', '2026-01-01');
      `);

      updateExclavePosture(db, "cl_abc", '{"os":"linux"}', "2026-01-02T03:04:05.000Z");
      expect(
        db
          .query("SELECT last_posture_json, last_posture_at FROM exclaves WHERE id = 'cl_abc'")
          .get(),
      ).toEqual({
        last_posture_json: '{"os":"linux"}',
        last_posture_at: "2026-01-02T03:04:05.000Z",
      });

      // An unknown id matches zero rows: no error, no row created, nothing moved.
      updateExclavePosture(db, "cl_missing", '{"os":"windows"}', "2026-01-03T00:00:00.000Z");
      expect((db.query("SELECT COUNT(*) AS n FROM exclaves").get() as { n: number }).n).toBe(1);
      expect(db.query("SELECT last_posture_at FROM exclaves WHERE id = 'cl_abc'").get()).toEqual({
        last_posture_at: "2026-01-02T03:04:05.000Z",
      });
    } finally {
      db.close();
    }
  });
});

describe("sudo gate schema migration", () => {
  /** Rewrites the current schema back to the pre-sudo state. */
  function dropSudoColumns(path: string): void {
    const raw = new Database(path);
    raw.exec(`
      DROP TABLE IF EXISTS sudo_requests;
      DROP TABLE IF EXISTS sudo_executions;
      ALTER TABLE exclaves DROP COLUMN sudo_enabled;
      ALTER TABLE exclaves DROP COLUMN sudo_policy;
      ALTER TABLE exclaves DROP COLUMN sudo_allowed_bins;
      ALTER TABLE exclaves DROP COLUMN sudo_lease_expires_at;
    `);
    raw.close();
  }

  /** Inserts one `sudo_executions` row (with its operations parent); overrides replace defaults. */
  function insertSudoExecution(
    db: Database,
    overrides: Partial<Record<string, string | number | null>> = {},
  ): void {
    const operation: Record<string, string | number | null> = {
      id:
        typeof overrides.operation_id === "string"
          ? overrides.operation_id
          : "op_000000000000000000000000000000000000000000000001",
      exclave_id: "cl_abc",
      kind: "sudo.exec",
      requires_approval: 0,
      request_hash: "ab".repeat(32),
      status: "consumed",
      summary: "sudo systemctl",
      details_json: "{}",
      created_at: "2026-01-01T00:00:00.000Z",
      updated_at: "2026-01-01T00:00:00.000Z",
    };
    const opNames = Object.keys(operation);
    db.query(
      `INSERT INTO operations (${opNames.join(", ")}) VALUES (${opNames.map(() => "?").join(", ")})`,
    ).run(...Object.values(operation));
    const row: Record<string, string | number | null> = {
      operation_id: operation.id as string,
      host_id: "host-1",
      caller_uid: 1000,
      command: "systemctl",
      exec_path: "/usr/bin/systemctl",
      binary_sha256: "ab".repeat(32),
      cwd: "/home/operator",
      reason: "restart the service",
      timeout_ms: 60_000,
      ...overrides,
    };
    const names = Object.keys(row);
    db.query(
      `INSERT INTO sudo_executions (${names.join(", ")}) VALUES (${names.map(() => "?").join(", ")})`,
    ).run(...Object.values(row));
  }

  test("adds fail-closed sudo defaults for existing exclaves, idempotently", () => {
    const path = tempDbPath();
    createCurrentDatabase(path);
    dropSudoColumns(path);

    const db = openDatabase(path);
    try {
      const cols = columns(db, "exclaves");
      expect(cols).toContain("sudo_enabled");
      expect(cols).toContain("sudo_policy");
      expect(cols).toContain("sudo_allowed_bins");
      expect(cols).toContain("sudo_lease_expires_at");

      // The pre-existing exclave fails closed: sudo off, `always` policy,
      // deny-all bins, no lease.
      expect(
        db
          .query(
            `SELECT sudo_enabled, sudo_policy, sudo_allowed_bins, sudo_lease_expires_at
             FROM exclaves WHERE id = 'cl_abc'`,
          )
          .get(),
      ).toEqual({
        sudo_enabled: 0,
        sudo_policy: "always",
        sudo_allowed_bins: "[]",
        sudo_lease_expires_at: null,
      });

      // PR 2: the sudo projection table comes with the schema; the legacy
      // sudo_requests table is gone (migrated and dropped, see
      // db-sudo-migration.test.ts).
      expect(
        db
          .query("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'sudo_executions'")
          .get(),
      ).toEqual({ name: "sudo_executions" });
      expect(
        db
          .query("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'sudo_requests'")
          .get(),
      ).toBeNull();
    } finally {
      db.close();
    }

    // Second start: every column exists exactly once and the rows are untouched.
    const again = openDatabase(path);
    try {
      const cols = columns(again, "exclaves");
      for (const name of [
        "sudo_enabled",
        "sudo_policy",
        "sudo_allowed_bins",
        "sudo_lease_expires_at",
      ]) {
        expect(cols.filter((entry) => entry === name)).toEqual([name]);
      }
      expect(
        again
          .query(
            `SELECT sudo_enabled, sudo_policy, sudo_allowed_bins, sudo_lease_expires_at
             FROM exclaves WHERE id = 'cl_abc'`,
          )
          .get(),
      ).toEqual({
        sudo_enabled: 0,
        sudo_policy: "always",
        sudo_allowed_bins: "[]",
        sudo_lease_expires_at: null,
      });
    } finally {
      again.close();
    }
  });

  test("a fresh database carries the sudo columns and the sudo_executions projection", () => {
    const path = tempDbPath();
    const db = openDatabase(path);
    try {
      const cols = columns(db, "exclaves");
      expect(cols).toContain("sudo_enabled");
      expect(cols).toContain("sudo_lease_expires_at");
      expect(
        db
          .query("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'sudo_requests'")
          .get(),
      ).toBeNull();
      const execCols = columns(db, "sudo_executions");
      for (const name of [
        "operation_id",
        "host_id",
        "caller_uid",
        "command",
        "exec_path",
        "binary_sha256",
        "args_json",
        "cwd",
        "reason",
        "timeout_ms",
        "jti",
        "grant_expires_at",
        "exit_code",
        "signal",
        "duration_ms",
        "stdout_bytes",
        "stderr_bytes",
        "truncated",
        "output_sha256",
        "reported_at",
      ]) {
        expect(execCols).toContain(name);
      }
      // PR 2: the signed grant is never stored.
      expect(execCols).not.toContain("grant_payload_b64");
      expect(execCols).not.toContain("grant_sig_b64");
    } finally {
      db.close();
    }
  });

  test("recreates the operations created_at index on a database that predates it", () => {
    const path = tempDbPath();
    const db = openDatabase(path);
    // A pre-index database: the schema is additive, so the next open recreates
    // the index from SCHEMA and the rows are untouched.
    db.exec("DROP INDEX idx_operations_created;");
    insertSudoExecution(db, {
      operation_id: "op_000000000000000000000000000000000000000000000002",
    });
    db.close();

    const again = openDatabase(path);
    try {
      const indexes = (
        again
          .query("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'operations'")
          .all() as { name: string }[]
      ).map((row) => row.name);
      expect(indexes.filter((name) => name === "idx_operations_created")).toEqual([
        "idx_operations_created",
      ]);
      expect((again.query("SELECT COUNT(*) AS n FROM operations").get() as { n: number }).n).toBe(
        1,
      );
      // And the listing/prune order it serves is index-backed.
      const plan = again
        .query("EXPLAIN QUERY PLAN SELECT id FROM operations ORDER BY created_at DESC, id DESC")
        .all() as { detail: string }[];
      expect(plan[0]?.detail).toContain("idx_operations_created");
    } finally {
      again.close();
    }
  });

  test("sudo_executions enforces jti uniqueness and the caller_uid check", () => {
    const path = tempDbPath();
    const db = openDatabase(path);
    try {
      insertSudoExecution(db, { jti: "jti-1" });

      // One-shot grants: a second row may not reuse a jti.
      expect(() =>
        insertSudoExecution(db, {
          operation_id: "op_000000000000000000000000000000000000000000000003",
          jti: "jti-1",
        }),
      ).toThrow(/UNIQUE/i);

      // A sudo call never widens an already-root invocation.
      expect(() =>
        insertSudoExecution(db, {
          operation_id: "op_000000000000000000000000000000000000000000000004",
          caller_uid: 0,
        }),
      ).toThrow(/CHECK/i);
      expect(() =>
        insertSudoExecution(db, {
          operation_id: "op_000000000000000000000000000000000000000000000005",
          caller_uid: -1,
        }),
      ).toThrow(/CHECK/i);
      expect(() =>
        insertSudoExecution(db, {
          operation_id: "op_000000000000000000000000000000000000000000000006",
          truncated: 2,
        }),
      ).toThrow(/CHECK/i);

      // The projection cascades with its operations parent.
      expect((db.query("SELECT COUNT(*) AS n FROM sudo_executions").get() as { n: number }).n).toBe(
        1,
      );
    } finally {
      db.close();
    }
  });

  test("operations enforces the per-exclave idempotency scope", () => {
    const path = tempDbPath();
    const db = openDatabase(path);
    const insertOp = (id: string, exclaveId: string, key: string | null) =>
      db
        .query(
          `INSERT INTO operations (id, exclave_id, kind, requires_approval, idempotency_key,
             request_hash, status, summary, details_json, created_at, updated_at)
           VALUES (?, ?, 'sudo.exec', 0, ?, ?, 'consumed', 's', '{}', '2026-01-01', '2026-01-01')`,
        )
        .run(id, exclaveId, key, "ab".repeat(32));
    try {
      insertOp("op_000000000000000000000000000000000000000000000011", "cl_abc", "idem-1");
      // The same key under another exclave is a different operation.
      insertOp("op_000000000000000000000000000000000000000000000012", "cl_other", "idem-1");
      // A missing key repeats freely.
      insertOp("op_000000000000000000000000000000000000000000000013", "cl_abc", null);
      insertOp("op_000000000000000000000000000000000000000000000014", "cl_abc", null);
      // ...but the same (exclave, key) pair may not repeat.
      expect(() =>
        insertOp("op_000000000000000000000000000000000000000000000015", "cl_abc", "idem-1"),
      ).toThrow(/UNIQUE/i);
    } finally {
      db.close();
    }
  });

  test("the sudo audit outlives a hard-deleted exclave and cascades with its operation", () => {
    const path = tempDbPath();
    const db = openDatabase(path);
    try {
      insertSudoExecution(db);
      // An exclave id this table never saw is fine: the audit is not bound to it.
      insertSudoExecution(db, {
        operation_id: "op_000000000000000000000000000000000000000000000021",
      });
      db.query("UPDATE operations SET exclave_id = 'cl_never_existed' WHERE id = ?").run(
        "op_000000000000000000000000000000000000000000000021",
      );

      db.exec("DELETE FROM exclaves WHERE id = 'cl_abc'");
      expect((db.query("SELECT COUNT(*) AS n FROM operations").get() as { n: number }).n).toBe(2);
      expect((db.query("SELECT COUNT(*) AS n FROM sudo_executions").get() as { n: number }).n).toBe(
        2,
      );

      // Deleting the operations parent cascades the sudo_executions projection.
      db.exec("DELETE FROM operations");
      expect((db.query("SELECT COUNT(*) AS n FROM sudo_executions").get() as { n: number }).n).toBe(
        0,
      );
    } finally {
      db.close();
    }
  });
});

describe("legacy update.fetch ops_log purge", () => {
  const MARKER = "purge_legacy_update_fetch_ops_log";

  function insertOpLogRow(db: Database, opId: number | null, method = "update.fetch"): void {
    db.query(
      `INSERT INTO ops_log (ts, exclave_id, session_id, op_id, method, params, status, duration_ms)
       VALUES ('2026-01-01T00:00:00.000Z', 'cl_abc', NULL, ?, ?, '{}', 'ok', 0)`,
    ).run(opId, method);
  }

  function countWhere(db: Database, where: string): number {
    const row = db.query(`SELECT COUNT(*) AS count FROM ops_log ${where}`).get() as {
      count: number;
    };
    return row.count;
  }

  test("purges legacy per-chunk rows exactly once; new rows survive every later startup", () => {
    const path = tempDbPath();

    // Simulate a pre-purge database: accumulated per-chunk rows (op_id set),
    // one synthetic-shaped row (op_id NULL) and no marker yet.
    let db = openDatabase(path);
    insertOpLogRow(db, 1);
    insertOpLogRow(db, 2);
    insertOpLogRow(db, null);
    insertOpLogRow(db, 3, "secrets.list");
    db.query("DELETE FROM schema_meta WHERE key = ?").run(MARKER);
    db.close();

    db = openDatabase(path);
    // Legacy per-chunk rows are gone; the synthetic row and other methods survive.
    expect(countWhere(db, "WHERE method = 'update.fetch' AND op_id IS NOT NULL")).toBe(0);
    expect(countWhere(db, "WHERE method = 'update.fetch' AND op_id IS NULL")).toBe(1);
    expect(countWhere(db, "WHERE method = 'secrets.list'")).toBe(1);
    expect(db.query("SELECT value FROM schema_meta WHERE key = ?").get(MARKER)).not.toBeNull();

    // Rows written after the purge — synthetic attempt rows (op_id NULL) and
    // ordinary error rows with an op id — must survive every later startup.
    insertOpLogRow(db, null);
    insertOpLogRow(db, 7);
    db.close();

    db = openDatabase(path);
    expect(countWhere(db, "")).toBe(4);
    expect(countWhere(db, "WHERE method = 'update.fetch' AND op_id IS NOT NULL")).toBe(1);
    db.close();
  });
});

describe("isSqliteConstraintError — typed SQLiteError classification", () => {
  test("UNIQUE constraint errors classify by SQLiteError.code, not message text", () => {
    const db = new Database(":memory:");
    db.exec("CREATE TABLE t (id TEXT PRIMARY KEY, name TEXT UNIQUE)");
    db.exec("INSERT INTO t VALUES ('1', 'a')");

    // UNIQUE column constraint → SQLITE_CONSTRAINT_UNIQUE (errno 2067)
    try {
      db.exec("INSERT INTO t VALUES ('2', 'a')");
      expect.unreachable("should have thrown");
    } catch (error) {
      expect(error).toBeInstanceOf(SQLiteError);
      expect((error as SQLiteError).code).toBe("SQLITE_CONSTRAINT_UNIQUE");
      expect(isSqliteConstraintError(error, "UNIQUE")).toBe(true);
      expect(isSqliteConstraintError(error, "FOREIGN KEY")).toBe(false);
      expect(isSqliteConstraintError(error, "CHECK")).toBe(false);
    }

    // PRIMARY KEY constraint → SQLITE_CONSTRAINT_PRIMARYKEY (errno 1555),
    // also classified as UNIQUE (a primary key is a uniqueness constraint).
    try {
      db.exec("INSERT INTO t VALUES ('1', 'b')");
      expect.unreachable("should have thrown");
    } catch (error) {
      expect(error).toBeInstanceOf(SQLiteError);
      expect((error as SQLiteError).code).toBe("SQLITE_CONSTRAINT_PRIMARYKEY");
      expect(isSqliteConstraintError(error, "UNIQUE")).toBe(true);
    }
    db.close();
  });

  test("FOREIGN KEY constraint errors classify by SQLiteError.code", () => {
    const db = new Database(":memory:");
    db.exec("PRAGMA foreign_keys = ON;");
    db.exec("CREATE TABLE parent (id TEXT PRIMARY KEY)");
    db.exec("CREATE TABLE child (id TEXT PRIMARY KEY, pid TEXT REFERENCES parent(id))");

    // FK violation on INSERT → SQLITE_CONSTRAINT_FOREIGNKEY (errno 787)
    try {
      db.exec("INSERT INTO child VALUES ('c1', 'nonexistent')");
      expect.unreachable("should have thrown");
    } catch (error) {
      expect(error).toBeInstanceOf(SQLiteError);
      expect((error as SQLiteError).code).toBe("SQLITE_CONSTRAINT_FOREIGNKEY");
      expect(isSqliteConstraintError(error, "FOREIGN KEY")).toBe(true);
      expect(isSqliteConstraintError(error, "UNIQUE")).toBe(false);
      expect(isSqliteConstraintError(error, "CHECK")).toBe(false);
    }

    // FK violation on DELETE with ON DELETE RESTRICT → SQLITE_CONSTRAINT_TRIGGER
    // (errno 1811): SQLite implements RESTRICT via an internal trigger.
    db.exec("CREATE TABLE parent2 (id TEXT PRIMARY KEY)");
    db.exec(
      "CREATE TABLE child2 (id TEXT PRIMARY KEY, pid TEXT REFERENCES parent2(id) ON DELETE RESTRICT)",
    );
    db.exec("INSERT INTO parent2 VALUES ('p1')");
    db.exec("INSERT INTO child2 VALUES ('c1', 'p1')");
    try {
      db.exec("DELETE FROM parent2 WHERE id = 'p1'");
      expect.unreachable("should have thrown");
    } catch (error) {
      expect(error).toBeInstanceOf(SQLiteError);
      expect((error as SQLiteError).code).toBe("SQLITE_CONSTRAINT_TRIGGER");
      expect(isSqliteConstraintError(error, "FOREIGN KEY")).toBe(true);
      expect(isSqliteConstraintError(error, "UNIQUE")).toBe(false);
      expect(isSqliteConstraintError(error, "CHECK")).toBe(false);
    }
    db.close();
  });

  test("CHECK constraint errors classify by SQLiteError.code", () => {
    const db = new Database(":memory:");
    db.exec("CREATE TABLE t (id TEXT PRIMARY KEY, v INTEGER CHECK (v > 0))");

    try {
      db.exec("INSERT INTO t VALUES ('1', -1)");
      expect.unreachable("should have thrown");
    } catch (error) {
      expect(error).toBeInstanceOf(SQLiteError);
      expect((error as SQLiteError).code).toBe("SQLITE_CONSTRAINT_CHECK");
      expect(isSqliteConstraintError(error, "CHECK")).toBe(true);
      expect(isSqliteConstraintError(error, "UNIQUE")).toBe(false);
      expect(isSqliteConstraintError(error, "FOREIGN KEY")).toBe(false);
    }
    db.close();
  });

  test("a plain Error with a misleading constraint message does NOT classify", () => {
    // The old message-matching implementation would have matched these.
    const misleading = new Error("UNIQUE constraint failed: t.name");
    expect(isSqliteConstraintError(misleading, "UNIQUE")).toBe(false);
    expect(isSqliteConstraintError(misleading, "FOREIGN KEY")).toBe(false);
    expect(isSqliteConstraintError(misleading, "CHECK")).toBe(false);

    const misleadingFk = new Error("FOREIGN KEY constraint failed");
    expect(isSqliteConstraintError(misleadingFk, "FOREIGN KEY")).toBe(false);

    const misleadingCheck = new Error("CHECK constraint failed: v > 0");
    expect(isSqliteConstraintError(misleadingCheck, "CHECK")).toBe(false);
  });

  test("non-error values and non-SQLite errors do NOT classify", () => {
    expect(isSqliteConstraintError(undefined, "UNIQUE")).toBe(false);
    expect(isSqliteConstraintError(null, "UNIQUE")).toBe(false);
    expect(isSqliteConstraintError(42, "UNIQUE")).toBe(false);
    expect(isSqliteConstraintError("UNIQUE constraint failed", "UNIQUE")).toBe(false);
    expect(isSqliteConstraintError(new TypeError("UNIQUE constraint failed"), "UNIQUE")).toBe(
      false,
    );
    expect(isSqliteConstraintError(new Error("some other error"), "UNIQUE")).toBe(false);
  });
});

describe("rest -> browser rename migration (0.10.0 PR 3)", () => {
  /**
   * Builds a pre-PR3 database: the secrets table with the legacy `rest`
   * column, secret_sources with `default_rest`, and four secrets — an
   * external-bound login (the alpha-fleet import that browser_fill_secret
   * already served despite rest = 0), an external-bound TEXT item (proves
   * the backfill's type='login' filter), a local login with rest = 1, and a
   * local login whose operator explicitly set rest = 0.
   */
  function createPreRenameDatabase(path: string): void {
    const db = new Database(path, { create: true });
    db.exec(`
      CREATE TABLE secrets (
        id TEXT PRIMARY KEY,
        key TEXT NOT NULL UNIQUE,
        type TEXT NOT NULL DEFAULT 'text',
        plain INTEGER NOT NULL DEFAULT 0 CHECK (plain IN (0,1)),
        inject INTEGER NOT NULL DEFAULT 1 CHECK (inject IN (0,1)),
        rest INTEGER NOT NULL DEFAULT 1 CHECK (rest IN (0,1)),
        require_approval INTEGER NOT NULL DEFAULT 0 CHECK (require_approval IN (0,1)),
        allowed_domains TEXT NOT NULL DEFAULT '[]',
        allowed_bins TEXT NOT NULL DEFAULT '[]',
        note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE secret_values (
        secret_id TEXT PRIMARY KEY REFERENCES secrets(id) ON DELETE CASCADE,
        data TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE source_kinds (kind TEXT PRIMARY KEY);
      CREATE TABLE secret_sources (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE COLLATE NOCASE,
        kind TEXT NOT NULL REFERENCES source_kinds(kind),
        base_url TEXT,
        config_json TEXT NOT NULL DEFAULT '{}',
        credential_ref TEXT,
        refresh_mode TEXT NOT NULL DEFAULT 'cache' CHECK (refresh_mode IN ('op','cache')),
        refresh_ttl_ms INTEGER,
        max_concurrent INTEGER NOT NULL DEFAULT 4,
        default_plain INTEGER NOT NULL DEFAULT 0 CHECK (default_plain IN (0,1)),
        default_inject INTEGER NOT NULL DEFAULT 1 CHECK (default_inject IN (0,1)),
        default_rest INTEGER NOT NULL DEFAULT 0 CHECK (default_rest IN (0,1)),
        enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
        decryptable INTEGER NOT NULL DEFAULT 1 CHECK (decryptable IN (0,1)),
        last_sync_at TEXT,
        last_error TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE secret_bindings (
        secret_id TEXT PRIMARY KEY REFERENCES secrets(id) ON DELETE CASCADE,
        source_id TEXT NOT NULL REFERENCES secret_sources(id) ON DELETE RESTRICT,
        external_ref TEXT NOT NULL,
        item_type TEXT NOT NULL,
        provider_item_type TEXT,
        decryptable INTEGER NOT NULL DEFAULT 1 CHECK (decryptable IN (0,1)),
        presence_json TEXT NOT NULL DEFAULT '{}',
        uris_json TEXT NOT NULL DEFAULT '[]',
        revision TEXT,
        external_updated_at TEXT,
        external_deleted_at TEXT,
        missing_since TEXT,
        last_check_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (source_id, external_ref)
      );
      INSERT INTO source_kinds (kind) VALUES ('vaultwarden');
      INSERT INTO secret_sources
        (id, name, kind, default_plain, default_inject, default_rest, created_at, updated_at)
      VALUES ('src_1', 'vw', 'vaultwarden', 0, 1, 1, '2026-01-01', '2026-01-01');
      INSERT INTO secrets
        (id, key, type, plain, inject, rest, created_at, updated_at)
      VALUES
        ('sec_ext', 'ext_login', 'login', 0, 1, 0, '2026-01-01', '2026-01-01'),
        ('sec_ext_text', 'ext_text', 'text', 0, 1, 0, '2026-01-01', '2026-01-01'),
        ('sec_local_on', 'local_on', 'login', 0, 1, 1, '2026-01-01', '2026-01-01'),
        ('sec_local_off', 'local_off', 'login', 0, 1, 0, '2026-01-01', '2026-01-01');
      INSERT INTO secret_bindings
        (secret_id, source_id, external_ref, item_type, created_at, updated_at)
      VALUES
        ('sec_ext', 'src_1', 'item-1', 'login', '2026-01-01', '2026-01-01'),
        ('sec_ext_text', 'src_1', 'item-2', 'text', '2026-01-01', '2026-01-01');
    `);
    db.close();
  }

  test("renames both columns and backfills ONLY the external-bound login secrets", () => {
    const path = tempDbPath();
    createPreRenameDatabase(path);

    const db = openDatabase(path);
    try {
      const secretCols = columns(db, "secrets");
      expect(secretCols).toContain("browser");
      expect(secretCols).not.toContain("rest");
      const sourceCols = columns(db, "secret_sources");
      expect(sourceCols).toContain("default_browser");
      expect(sourceCols).not.toContain("default_rest");

      // The external-bound login (rest was 0) is backfilled to browser = 1 so
      // the alpha-fleet imports keep filling; the external-bound TEXT item
      // proves the backfill's type='login' filter (it stays 0); the source's
      // default_rest = 1 rides the rename to default_browser = 1.
      const rows = db.query("SELECT id, browser FROM secrets ORDER BY id").all() as Array<{
        id: string;
        browser: number;
      }>;
      expect(rows).toEqual([
        { id: "sec_ext", browser: 1 },
        { id: "sec_ext_text", browser: 0 },
        { id: "sec_local_off", browser: 0 },
        { id: "sec_local_on", browser: 1 },
      ]);
      const source = db
        .query("SELECT default_browser FROM secret_sources WHERE id = 'src_1'")
        .get() as { default_browser: number };
      expect(source.default_browser).toBe(1);
    } finally {
      db.close();
    }
  });

  test("a restart never re-flips an operator's manual browser = 0 (idempotent re-run)", () => {
    const path = tempDbPath();
    createPreRenameDatabase(path);

    // First boot: the migration runs.
    const first = openDatabase(path);
    first.query("UPDATE secrets SET browser = 0 WHERE id = 'sec_ext'").run();
    first.close();

    // Second boot: the column guard (no `rest` left) skips the backfill, so
    // the operator's manual browser = 0 on the external-bound login survives.
    const second = openDatabase(path);
    try {
      const row = second.query("SELECT browser FROM secrets WHERE id = 'sec_ext'").get() as {
        browser: number;
      };
      expect(row.browser).toBe(0);
      // And migrateSecretSourcesTable did not re-add default_rest behind the
      // rename on any boot.
      expect(columns(second, "secret_sources")).not.toContain("default_rest");
      expect(columns(second, "secrets")).not.toContain("rest");
    } finally {
      second.close();
    }

    // Third boot, same answer.
    const third = openDatabase(path);
    try {
      const row = third.query("SELECT browser FROM secrets WHERE id = 'sec_ext'").get() as {
        browser: number;
      };
      expect(row.browser).toBe(0);
    } finally {
      third.close();
    }
  });

  test("a local login whose operator set rest = 0 keeps browser = 0 through the migration", () => {
    const path = tempDbPath();
    createPreRenameDatabase(path);

    const db = openDatabase(path);
    try {
      const row = db.query("SELECT browser FROM secrets WHERE id = 'sec_local_off'").get() as {
        browser: number;
      };
      expect(row.browser).toBe(0);
    } finally {
      db.close();
    }
  });

  test("a fresh database carries browser / default_browser and no rest columns", () => {
    const path = tempDbPath();
    const db = openDatabase(path);
    try {
      const secretCols = columns(db, "secrets");
      expect(secretCols).toContain("browser");
      expect(secretCols).not.toContain("rest");
      const sourceCols = columns(db, "secret_sources");
      expect(sourceCols).toContain("default_browser");
      expect(sourceCols).not.toContain("default_rest");
      // New sources stay fail-closed opt-in: default_browser defaults to 0.
      db.exec(`
        INSERT INTO source_kinds (kind) VALUES ('vaultwarden');
        INSERT INTO secret_sources (id, name, kind, created_at, updated_at)
        VALUES ('src_new', 'new', 'vaultwarden', '2026-01-01', '2026-01-01');
      `);
      const source = db
        .query("SELECT default_browser FROM secret_sources WHERE id = 'src_new'")
        .get() as { default_browser: number };
      expect(source.default_browser).toBe(0);
    } finally {
      db.close();
    }
  });
});
