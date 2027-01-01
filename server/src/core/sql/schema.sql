
-- Policy layer: Muzzle's own authority (key, type, modes, scopes, note).
-- Values never live here: a key's value lives either in `secret_values`
-- (local store) or behind `secret_bindings` (external provider).
${secretsDdl("secrets")}

-- Local value store: one payload row per locally-stored secret.
-- External secrets have no row here (never a fake '{}').
-- 0.10.9 T23: data is envelope-encrypted when a master key is configured
-- (format in core/secret-crypto.ts); presence_json/uris_json are the NON-SECRET
-- summary of the payload, projected at write time so list/count endpoints
-- answer without decrypting. presence_json: {"type": <payload type|null>,
-- "fields": {<name>: 1|0}} (1 = non-empty string); uris_json: the payload's
-- uris array or '[]'.
CREATE TABLE IF NOT EXISTS secret_values (
  secret_id TEXT PRIMARY KEY REFERENCES secrets(id) ON DELETE CASCADE,
  data TEXT NOT NULL,
  presence_json TEXT NOT NULL DEFAULT '{}',
  uris_json TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL
);

-- Provider kinds this database has seen. A row, not a CHECK: adding a provider
-- used to mean rebuilding the secret_sources table, which is why every new
-- provider carried a migration. The foreign key still rejects an unknown kind
-- written by raw SQL or an older binary.
CREATE TABLE IF NOT EXISTS source_kinds (
  kind TEXT PRIMARY KEY
);

-- Schema bookkeeping, so a future irreversible migration can be detected
-- instead of guessed by introspecting columns.
CREATE TABLE IF NOT EXISTS schema_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- External secret sources (e.g. Bitwarden CLI, Vaultwarden).
${secretSourcesDdl("secret_sources")}

-- External value bindings: links a policy row in `secrets` to an upstream item.
-- Values are never written here — only presence, URIs, and revision metadata.
CREATE TABLE IF NOT EXISTS secret_bindings (
  secret_id TEXT PRIMARY KEY REFERENCES secrets(id) ON DELETE CASCADE,
  source_id TEXT NOT NULL REFERENCES secret_sources(id) ON DELETE RESTRICT,
  external_ref TEXT NOT NULL,
  -- Policy projection: what the closed secret-type vocabulary allows.
  item_type TEXT NOT NULL,
  -- What the provider actually reported. Kept so a coercion at bind time stays
  -- reversible; policy never reads it.
  provider_item_type TEXT,
  -- The provider's own last read of this item; 0 with a healthy source means
  -- this one item could not be decrypted (e.g. a missing org key).
  decryptable INTEGER NOT NULL DEFAULT 1 CHECK (decryptable IN (0,1)),
  presence_json TEXT NOT NULL DEFAULT '{}',
  uris_json TEXT NOT NULL DEFAULT '[]',
  revision TEXT,
  external_updated_at TEXT,
  external_deleted_at TEXT,
  -- When the source stopped reporting the item (NULL = present). The row and
  -- its policy are never auto-deleted; this only marks and dates the absence.
  missing_since TEXT,
  last_check_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (source_id, external_ref)
);
CREATE INDEX IF NOT EXISTS idx_secret_bindings_source ON secret_bindings(source_id);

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
  revoked_at TEXT,
  last_seen_at TEXT,
  last_pins_hash TEXT,
  last_posture_json TEXT,
  last_posture_at TEXT,
  -- The Attest binaryVersion last attested (a product SemVer). Software
  -- telemetry only: nothing gates on it, the console shows a soft "outdated"
  -- badge when the binary is older than the Hub. NULL = never attested one.
  binary_version TEXT,
  -- Sudo gate: off by default (fail-closed); `always` policy, deny-all bins.
  -- `approve`/`lease` are admitted by the CHECK but unopened until the TODO.
  sudo_enabled INTEGER NOT NULL DEFAULT 0 CHECK (sudo_enabled IN (0,1)),
  sudo_policy TEXT NOT NULL DEFAULT 'always' CHECK (sudo_policy IN ('always','approve','lease')),
  sudo_allowed_bins TEXT NOT NULL DEFAULT '[]',
  sudo_lease_expires_at TEXT,

  -- Self-update (docs/design/self-update.md). `artifact_path`/`artifact_size`
  -- above stay the downloadable artifact; these describe it. A row whose
  -- `artifact_version` is NULL predates release metadata, so it is never
  -- offered by update.check — the Hub cannot label a binary it did not build.
  artifact_version TEXT,
  artifact_sha256 TEXT,
  -- The client certificate the offered artifact carries (its own identity).
  artifact_cert_fingerprint TEXT,
  -- Set by an operator rollback so an exclave accepts a lower version once.
  artifact_allow_downgrade INTEGER NOT NULL DEFAULT 0 CHECK (artifact_allow_downgrade IN (0,1)),
  -- One step back: the artifact offered before the last update.
  previous_artifact_path TEXT,
  previous_artifact_version TEXT,
  previous_artifact_sha256 TEXT,
  previous_artifact_size INTEGER NOT NULL DEFAULT 0,
  previous_artifact_cert_fingerprint TEXT,
  -- Dual fingerprint. `cert_fingerprint` above is the current identity and is
  -- always accepted; `next_cert_fingerprint` is accepted and promoted to
  -- current by its first successful handshake; `previous_cert_fingerprint`
  -- stays accepted until `previous_cert_expires_at`, so rolling back to the
  -- .prev binary on a host still connects.
  next_cert_fingerprint TEXT,
  previous_cert_fingerprint TEXT,
  previous_cert_expires_at TEXT
);

-- 0.10.8 T22: per-exclave grants for secrets whose exclave_scope is
-- 'granted'. Enforcement reads this table ONLY when the scope is 'granted';
-- 'all' and 'none' ignore it. Both foreign keys CASCADE: deleting a secret
-- or an exclave removes its grants, so no orphaned access can outlive either
-- row (fail-closed).
CREATE TABLE IF NOT EXISTS secret_exclave_grants (
  secret_id TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
  exclave_id TEXT NOT NULL REFERENCES exclaves(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (secret_id, exclave_id)
);
CREATE INDEX IF NOT EXISTS idx_secret_exclave_grants_exclave ON secret_exclave_grants(exclave_id);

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

-- 0.10.0 PR 1: the unified async-operations table (docs/design/operations.md).
-- The single source of truth for an operation's lifecycle and human decision;
-- capability adapters (sudo, secrets, browser — PR 2/3) project onto it
-- through the operations service, never through their own approval tables.
-- kind carries only CHECK (length(kind) > 0): the allowed enum is validated
-- at the DTO surfaces (@muzzle/protocol/operations OPERATION_KINDS), so a new
-- kind is a list extension, never a table rebuild. exclave_id deliberately
-- has no foreign key (like ops_log): the audit must outlive a hard-deleted
-- exclave, and the revoke route cancels the exclave's active rows explicitly.
-- NO secrets, grants or revealed values ever live here: details_json is
-- sanitized non-secret metadata only.
CREATE TABLE IF NOT EXISTS operations (
  id TEXT PRIMARY KEY,
  exclave_id TEXT NOT NULL,
  session_id TEXT,
  kind TEXT NOT NULL CHECK (length(kind) > 0),
  requires_approval INTEGER NOT NULL DEFAULT 0 CHECK (requires_approval IN (0,1)),
  idempotency_key TEXT,
  request_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN (${OPERATION_STATUS_SQL_LIST})),
  summary TEXT NOT NULL,
  details_json TEXT NOT NULL DEFAULT '{}',
  policy_meta_json TEXT,
  decision_actor TEXT,
  decision_note TEXT,
  decided_at TEXT,
  error_code TEXT,
  error_message TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  expires_at TEXT,
  consumed_at TEXT
);
-- The approval queue: pending human decisions, oldest first.
CREATE INDEX IF NOT EXISTS idx_operations_queue
  ON operations(status, created_at DESC) WHERE requires_approval = 1;
CREATE INDEX IF NOT EXISTS idx_operations_exclave ON operations(exclave_id, created_at DESC);
-- Newest-first listing and the retention prune both lead with created_at;
-- the id tiebreaks a shared millisecond exactly like the keyset cursor.
CREATE INDEX IF NOT EXISTS idx_operations_created ON operations(created_at DESC, id DESC);
-- The expiry sweeper and lazy expiry lead with the status filter.
CREATE INDEX IF NOT EXISTS idx_operations_expiry
  ON operations(expires_at) WHERE status IN (${ACTIVE_OPERATION_STATUS_SQL_LIST});
-- The PERMANENT idempotency guard (not partial active-only): a delayed retry
-- after consumed/denied must never create a second operation. The key is
-- freed only by the 30-day terminal retention prune.
CREATE UNIQUE INDEX IF NOT EXISTS idx_operations_idem
  ON operations(exclave_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

-- 0.10.0 PR 2: the thin sudo projection of an operation. The lifecycle and
-- the human decision live in operations; this table carries only the
-- execution context (written at request time) and the post-claim telemetry
-- (written by sudo.report). The signed grant (payload/sig) is NEVER stored:
-- it is minted at claim time and rides only the wire response. No foreign
-- key on exclaves (like ops_log): the audit outlives a hard-deleted
-- exclave; operation_id cascades with its operations row.
CREATE TABLE IF NOT EXISTS sudo_executions (
  operation_id TEXT PRIMARY KEY REFERENCES operations(id) ON DELETE CASCADE,
  host_id TEXT NOT NULL,
  caller_uid INTEGER NOT NULL CHECK (caller_uid > 0),
  profile TEXT,
  command TEXT NOT NULL,
  exec_path TEXT NOT NULL,
  binary_sha256 TEXT NOT NULL,
  args_json TEXT NOT NULL DEFAULT '[]',
  cwd TEXT NOT NULL,
  reason TEXT NOT NULL,
  timeout_ms INTEGER NOT NULL,
  jti TEXT UNIQUE,
  grant_expires_at TEXT,
  exit_code INTEGER,
  signal TEXT,
  duration_ms INTEGER,
  stdout_bytes INTEGER,
  stderr_bytes INTEGER,
  truncated INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0,1)),
  output_sha256 TEXT,
  reported_at TEXT
);

-- Phase 1 persistent browser profiles (docs/design/navigator.md). Hub-side
-- METADATA ONLY: the profile bytes (cookies, storage) live on the navigator's
-- dedicated volume, never here. exclave_id deliberately has no foreign key
-- (like ops_log): the exclave delete/revoke routes cascade explicitly so they
-- can enumerate the rows before deleting them and drive the navigator-side
-- deletion. Timestamps are epoch milliseconds.
CREATE TABLE IF NOT EXISTS browser_profiles (
  id TEXT PRIMARY KEY,
  exclave_id TEXT NOT NULL,
  name TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  UNIQUE(exclave_id, name)
);
CREATE INDEX IF NOT EXISTS idx_browser_profiles_exclave ON browser_profiles(exclave_id);
CREATE INDEX IF NOT EXISTS idx_browser_profiles_expiry ON browser_profiles(expires_at);

-- Which secret KEYS a profile has filled from (key names only, never values).
-- Populated by recordFillSecret when a profile-bound session fills a secret;
-- read by the secret/source cascades to find the profiles a credential
-- change must revoke. Cascades on the profile row delete.
CREATE TABLE IF NOT EXISTS browser_profile_secrets (
  profile_id TEXT NOT NULL REFERENCES browser_profiles(id) ON DELETE CASCADE,
  secret_key TEXT NOT NULL,
  PRIMARY KEY (profile_id, secret_key)
);
CREATE INDEX IF NOT EXISTS idx_browser_profile_secrets_key ON browser_profile_secrets(secret_key);

${OPS_LOG_SCHEMA}
