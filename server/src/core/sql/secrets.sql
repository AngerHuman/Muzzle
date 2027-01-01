CREATE TABLE IF NOT EXISTS ${table} (
  id TEXT PRIMARY KEY,
  key TEXT NOT NULL UNIQUE,
  type TEXT NOT NULL DEFAULT 'text',
  plain INTEGER NOT NULL DEFAULT 0 CHECK (plain IN (0,1)),
  inject INTEGER NOT NULL DEFAULT 0 CHECK (inject IN (0,1)),
  -- 0.10.0 PR 3: the Hub-side browser-fill mode (renamed from the never-
  -- enforced `rest` placeholder by migrateSecretsRestToBrowser). The Hub
  -- resolves the value and types it into the navigator itself; allowed_domains
  -- is its domain policy (allowed_bins does not apply).
  browser INTEGER NOT NULL DEFAULT 0 CHECK (browser IN (0,1)),
  -- 0.10.0 PR 2: route plain/inject access through the unified operations
  -- approval queue instead of serving the value synchronously (PR 3 extends
  -- the gate to browser fill). 0.10.12 (SSOT-01): default 1 — a new secret
  -- is approval-gated until an admin explicitly opts out, matching the DTO
  -- default (absent requireApproval means true).
  require_approval INTEGER NOT NULL DEFAULT 1 CHECK (require_approval IN (0,1)),
  allowed_domains TEXT NOT NULL DEFAULT '[]',
  allowed_bins TEXT NOT NULL DEFAULT '[]',
  -- 0.10.8 T22: the per-exclave access scope. 'all' allows every exclave (the
  -- legacy-grandfathered value migrateSecretsExclaveScope stamps on
  -- pre-existing rows), 'granted' allows only the exclaves holding a row in
  -- secret_exclave_grants, 'none' denies every exclave. New rows default to
  -- 'none' (deny-all): fail-closed until an admin grants access.
  exclave_scope TEXT NOT NULL DEFAULT 'none' CHECK (exclave_scope IN (${SECRET_EXCLAVE_SCOPES_SQL_LIST})),
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);