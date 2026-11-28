import { Database } from "bun:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";

/**
 * The ops rolling window. Kept separate from `SCHEMA` because a pre-current
 * database drops and recreates it (see `migrateOpsLogTable`).
 *
 * This is a window of recent ops, not an audit archive: only OPS_LOG_LIMIT (1000)
 * rows are kept, so under load history is minutes old (20 ops/10 s per exclave ⇒
 * ~8 min for one exclave, ~2.5 min for three). Only the request side is stored; the `ok`
 * result carries the secret value and is never written. `params` is stored as the text
 * the exclave sent (any JSON shape, so a `bad_request` row keeps its evidence),
 * capped to 4 KiB BYTES at insert; `method` is capped to 64 characters for the same
 * reason — both are agent-controlled. `delivered` records whether the response frame
 * was written to the socket whole; it is not an ack. `exclave_id` deliberately has no
 * foreign key: what an exclave did must outlive the exclave row (hard delete,
 * `seed --force`); the reader LEFT JOINs for the name and falls back to "deleted
 * exclave". `id` is the rowid, so newest-first reads need no index, and the window
 * prune is a rowid range delete; at this row count the filters scan by design.
 */
const OPS_LOG_SCHEMA = `
CREATE TABLE IF NOT EXISTS ops_log (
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
  delivered INTEGER NOT NULL DEFAULT 1,
  duration_ms INTEGER NOT NULL DEFAULT 0
);
`;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS secrets (
  id TEXT PRIMARY KEY,
  key TEXT NOT NULL UNIQUE,
  type TEXT NOT NULL DEFAULT 'text',
  data TEXT NOT NULL DEFAULT '{}',
  plain INTEGER NOT NULL DEFAULT 0 CHECK (plain IN (0,1)),
  inject INTEGER NOT NULL DEFAULT 1 CHECK (inject IN (0,1)),
  rest INTEGER NOT NULL DEFAULT 1 CHECK (rest IN (0,1)),
  allowed_domains TEXT NOT NULL DEFAULT '[]',
  allowed_bins TEXT NOT NULL DEFAULT '[]',
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exclaves (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  token_hash TEXT NOT NULL UNIQUE,
  token_prefix TEXT NOT NULL,
  cert_fingerprint TEXT UNIQUE,
  base_url TEXT NOT NULL,
  target TEXT NOT NULL,
  artifact_path TEXT,
  artifact_size INTEGER NOT NULL DEFAULT 0,
  downloads INTEGER NOT NULL DEFAULT 0,
  conflict_count INTEGER NOT NULL DEFAULT 0,
  last_conflict_at TEXT,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  exclave_id TEXT NOT NULL REFERENCES exclaves(id) ON DELETE CASCADE,
  connected_at TEXT NOT NULL,
  disconnected_at TEXT,
  last_heartbeat_at TEXT NOT NULL,
  remote_addr TEXT,
  user_agent TEXT,
  close_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_exclave ON sessions(exclave_id, connected_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_open ON sessions(disconnected_at) WHERE disconnected_at IS NULL;

CREATE TABLE IF NOT EXISTS admin_sessions (
  token_hash TEXT PRIMARY KEY,
  user_name TEXT NOT NULL,
  role TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expiry ON admin_sessions(expires_at);

${OPS_LOG_SCHEMA}
`;

/**
 * Brings pre-typed databases up to the current shape: adds the typed columns
 * and the non-secret `note` annotation, backfills legacy flat rows as `text`
 * blobs and drops the legacy `value` column — `data` is the single source of
 * truth. Fresh databases already have
 * this shape, so every step is a no-op for them. Downgrading the server below
 * this migration against a migrated database is not supported: the old binary
 * selects `value`, which no longer exists.
 */
function migrateSecretsTable(db: Database): void {
  const names = new Set(
    (db.query("PRAGMA table_info(secrets)").all() as { name: string }[]).map(
      (column) => column.name,
    ),
  );
  if (!names.has("type")) {
    db.exec("ALTER TABLE secrets ADD COLUMN type TEXT NOT NULL DEFAULT 'text'");
  }
  if (!names.has("data")) {
    db.exec("ALTER TABLE secrets ADD COLUMN data TEXT NOT NULL DEFAULT '{}'");
  }
  // Non-secret annotation (e.g. the host a key belongs to); empty by default.
  if (!names.has("note")) {
    db.exec("ALTER TABLE secrets ADD COLUMN note TEXT NOT NULL DEFAULT ''");
  }

  if (!names.has("value")) return;

  // Legacy flat rows (pre-typed databases and direct inserts): the flat value
  // becomes a text blob before the column goes away. Empty values are
  // backfilled too — a row left as '{}' would read as corrupt after the drop,
  // while the seed importer stores "" as a valid empty text blob.
  const legacy = db
    .query("SELECT id, value FROM secrets WHERE type = 'text' AND data = '{}'")
    .all() as { id: string; value: string }[];
  const update = db.prepare("UPDATE secrets SET data = ? WHERE id = ?");
  db.transaction(() => {
    for (const row of legacy) {
      update.run(JSON.stringify({ type: "text", value: row.value }), row.id);
    }
  })();
  db.exec("ALTER TABLE secrets DROP COLUMN value");
}

function tableNames(db: Database): Set<string> {
  return new Set(
    (
      db.query("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[]
    ).map((row) => row.name),
  );
}

function columnNames(db: Database, table: string): Set<string> {
  return new Set(
    (db.query(`PRAGMA table_info(${table})`).all() as { name: string }[]).map(
      (column) => column.name,
    ),
  );
}

/**
 * Renames the pre-exclave schema (`enclaves` table, `sessions.enclave_id`)
 * in place — SQLite rewrites the foreign-key and index references on RENAME.
 * Runs BEFORE `SCHEMA` so an old database never ends up with an empty `exclaves`
 * table next to the legacy `enclaves` one. Fresh databases skip it entirely.
 *
 * Every step is checked independently and the whole rename is one transaction:
 * SQLite DDL is transactional, so a crash mid-migration rolls back cleanly
 * instead of leaving a half-renamed database that cannot boot. A database that
 * was migrated and then opened by a pre-exclave binary gets both tables (the
 * old binary recreates an empty `enclaves`); that state is ambiguous, so it
 * fails with recovery instructions rather than guessing.
 */
function migrateExclavesTable(db: Database): void {
  const tables = tableNames(db);
  if (tables.has("enclaves") && tables.has("exclaves")) {
    throw new Error(
      "Database has both `enclaves` and `exclaves` tables. This usually means it was " +
        "migrated to the exclave naming and then opened by a pre-exclave binary. Back up " +
        "the database, merge or drop the stale `enclaves` table manually, then start again.",
    );
  }
  const hasLegacyTable = tables.has("enclaves");
  const hasLegacyColumn = columnNames(db, "sessions").has("enclave_id");
  if (!hasLegacyTable && !hasLegacyColumn) return;

  db.transaction(() => {
    if (hasLegacyTable) {
      db.exec("ALTER TABLE enclaves RENAME TO exclaves");
    }
    if (columnNames(db, "sessions").has("enclave_id")) {
      db.exec("ALTER TABLE sessions RENAME COLUMN enclave_id TO exclave_id");
    }
    // The old index name is dropped; SCHEMA recreates it as idx_sessions_exclave.
    db.exec("DROP INDEX IF EXISTS idx_sessions_enclave");
  })();
}

/** The `ops_log` column layout this build reads and writes. */
const OPS_LOG_COLUMNS = [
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
].join(",");

/**
 * The ops window is disposable by contract ("recent ops, not an archive"), so a
 * table left by an earlier build of this unreleased feature is dropped, not copied.
 * The copy path served exactly one shape, and the columns that shape did not have
 * (`params_truncated`, `delivered`) came back as defaults — invented history. Worst
 * case for someone who ran an earlier build: up to `OPS_LOG_LIMIT` rows vanish at
 * the next start. Fresh databases skip this; `SCHEMA` creates the layout above.
 */
function migrateOpsLogTable(db: Database): void {
  if (!tableNames(db).has("ops_log")) return;
  if ([...columnNames(db, "ops_log")].join(",") === OPS_LOG_COLUMNS) return;
  db.exec("DROP TABLE ops_log;");
}

export function openDatabase(path: string): Database {
  if (path !== ":memory:") {
    mkdirSync(dirname(path), { recursive: true });
  }

  const db = new Database(path, { create: true });
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec("PRAGMA busy_timeout = 5000;");
  migrateExclavesTable(db);
  migrateOpsLogTable(db);
  db.exec(SCHEMA);
  migrateSecretsTable(db);
  return db;
}

function countRows(db: Database, table: "secrets" | "exclaves" | "sessions"): number {
  const row = db.query(`SELECT COUNT(*) AS count FROM ${table}`).get() as { count: number } | null;
  return row?.count ?? 0;
}

export function isDatabaseEmpty(db: Database): boolean {
  return (
    countRows(db, "secrets") === 0 &&
    countRows(db, "exclaves") === 0 &&
    countRows(db, "sessions") === 0
  );
}
