CREATE TABLE IF NOT EXISTS ${table} (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  kind TEXT NOT NULL REFERENCES source_kinds(kind),
  base_url TEXT,
  config_json TEXT NOT NULL DEFAULT '{}',
  credential_ref TEXT,
  refresh_mode TEXT NOT NULL DEFAULT 'cache' CHECK (refresh_mode IN (${REFRESH_MODES_SQL_LIST})),
  refresh_ttl_ms INTEGER,
  max_concurrent INTEGER NOT NULL DEFAULT 4,
  -- Modes a newly imported item receives. Existing rows keep their operator-set
  -- modes; these columns are read by the import path only.
  default_plain INTEGER NOT NULL DEFAULT 0 CHECK (default_plain IN (0,1)),
  default_inject INTEGER NOT NULL DEFAULT 1 CHECK (default_inject IN (0,1)),
  default_browser INTEGER NOT NULL DEFAULT 0 CHECK (default_browser IN (0,1)),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  decryptable INTEGER NOT NULL DEFAULT 1 CHECK (decryptable IN (0,1)),
  last_sync_at TEXT,
  last_error TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);