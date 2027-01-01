
CREATE TABLE IF NOT EXISTS ops_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  exclave_id TEXT NOT NULL,
  session_id TEXT,
  op_id INTEGER,
  method TEXT,
  params TEXT,
  params_truncated INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL CHECK (status IN (${OPS_LOG_STATUS_SQL_LIST})),
  error_code TEXT,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  source_id TEXT,
  traffic_tag TEXT
);
CREATE INDEX IF NOT EXISTS idx_ops_log_ts ON ops_log(ts);
CREATE INDEX IF NOT EXISTS idx_ops_log_exclave_id ON ops_log(exclave_id, id DESC);
