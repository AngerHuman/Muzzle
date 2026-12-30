import { Database, SQLiteError } from "bun:sqlite";
import { chmodSync, existsSync, mkdirSync, statSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import {
  ACTIVE_OPERATION_STATUSES,
  computeOperationRequestHash,
  OPERATION_EXPIRED_ERROR_CODE,
  OPERATION_LIMITS,
  OPERATION_STATUSES,
  type OperationStatus,
} from "@muzzle/protocol/operations";
import { parseArgsJson } from "./args";
import {
  decryptSecretValue,
  encryptSecretValue,
  isEncryptedSecretValue,
  projectSecretSummary,
  registerSecretKeyRing,
  type SecretKeyRing,
} from "./secret-crypto";

/**
 * Ops audit log: keeps 30 days of history per exclave (pruned by `ts` cutoff).
 * Kept separate from `SCHEMA` because an earlier build's incompatible shape is
 * dropped and recreated by `migrateOpsLogTable`.
 *
 * Only the request side is stored; the `ok` result carries the secret value and
 * is never written. `params` is stored as the text the exclave sent (any JSON
 * shape, so a `bad_request` row keeps its evidence), capped to 4 KiB bytes at
 * insert; `method` is capped to 64 characters for the same reason. `exclave_id`
 * deliberately has no foreign key so history outlives exclave deletion; the
 * reader LEFT JOINs for the name and falls back to "deleted exclave".
 * `source_id` is external secret_sources provenance only; `traffic_tag`
 * (0.9.13) marks harness/test traffic advertised via the HELLO
 * `traffic_tag:<value>` capability, so the two never overload each other.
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
  duration_ms INTEGER NOT NULL DEFAULT 0,
  source_id TEXT,
  traffic_tag TEXT
);
CREATE INDEX IF NOT EXISTS idx_ops_log_ts ON ops_log(ts);
CREATE INDEX IF NOT EXISTS idx_ops_log_exclave_id ON ops_log(exclave_id, id DESC);
`;

/**
 * `secret_sources` in its current layout: `kind` references `source_kinds`
 * rather than a CHECK that names providers, so a new provider is a row and not
 * a schema rebuild. The rebuild in `migrateSourceKindsTable` uses the same
 * builder, so the migrated table cannot drift from a fresh one.
 */
function secretSourcesDdl(table: string): string {
  return `CREATE TABLE IF NOT EXISTS ${table} (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  kind TEXT NOT NULL REFERENCES source_kinds(kind),
  base_url TEXT,
  config_json TEXT NOT NULL DEFAULT '{}',
  credential_ref TEXT,
  refresh_mode TEXT NOT NULL DEFAULT 'cache' CHECK (refresh_mode IN ('op','cache')),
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
);`;
}

/**
 * `secrets` in its current layout, built by ONE function so the fresh SCHEMA
 * and the `migrateSecretsPolicyDefaults` rebuild cannot drift apart.
 *
 * 0.10.12 (SSOT-01): the column defaults are the protocol/DTO fail-closed
 * policy — every access mode OFF and approval REQUIRED (`DEFAULT_SECRET_MODES`
 * all false, absent `requireApproval` means true). A raw INSERT that omits the
 * policy columns can no longer silently open inject/browser access or disable
 * the approval gate. Existing rows keep their stored flags; only the DEFAULT
 * clause a column-less insert would receive changed.
 */
function secretsDdl(table: string): string {
  return `CREATE TABLE IF NOT EXISTS ${table} (
  id TEXT PRIMARY KEY,
  key TEXT NOT NULL UNIQUE,
  type TEXT NOT NULL DEFAULT 'text',
  plain INTEGER NOT NULL DEFAULT 0 CHECK (plain IN (0,1)),
  inject INTEGER NOT NULL DEFAULT 0 CHECK (inject IN (0,1)),
  -- 0.10.0 PR 3: the Hub-side browser-fill mode (renamed from the never-
  -- enforced \`rest\` placeholder by migrateSecretsRestToBrowser). The Hub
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
  exclave_scope TEXT NOT NULL DEFAULT 'none' CHECK (exclave_scope IN ('all','granted','none')),
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);`;
}

/**
 * The operations status vocabularies as SQL lists, DERIVED from the protocol
 * constants (SSOT-05) so the fresh DDL cannot drift from the runtime
 * cascades: a status added to `@muzzle/protocol/operations` lands in the
 * CHECK constraint and the active-status index automatically. The
 * schema/protocol parity test re-checks the rendered DDL at runtime.
 */
const OPERATION_STATUS_SQL_LIST = OPERATION_STATUSES.map((status) => `'${status}'`).join(",");
const ACTIVE_OPERATION_STATUS_SQL_LIST = ACTIVE_OPERATION_STATUSES.map(
  (status) => `'${status}'`,
).join(",");

const SCHEMA = `
-- Policy layer: Muzzle's own authority (key, type, modes, scopes, note).
-- Values never live here: a key's value lives either in \`secret_values\`
-- (local store) or behind \`secret_bindings\` (external provider).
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

-- External value bindings: links a policy row in \`secrets\` to an upstream item.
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
  -- Sudo gate: off by default (fail-closed); \`always\` policy, deny-all bins.
  -- \`approve\`/\`lease\` are admitted by the CHECK but unopened until the TODO.
  sudo_enabled INTEGER NOT NULL DEFAULT 0 CHECK (sudo_enabled IN (0,1)),
  sudo_policy TEXT NOT NULL DEFAULT 'always' CHECK (sudo_policy IN ('always','approve','lease')),
  sudo_allowed_bins TEXT NOT NULL DEFAULT '[]',
  sudo_lease_expires_at TEXT,

  -- Self-update (docs/design/self-update.md). \`artifact_path\`/\`artifact_size\`
  -- above stay the downloadable artifact; these describe it. A row whose
  -- \`artifact_version\` is NULL predates release metadata, so it is never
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
  -- Dual fingerprint. \`cert_fingerprint\` above is the current identity and is
  -- always accepted; \`next_cert_fingerprint\` is accepted and promoted to
  -- current by its first successful handshake; \`previous_cert_fingerprint\`
  -- stays accepted until \`previous_cert_expires_at\`, so rolling back to the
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
  // Non-secret annotation (e.g. the host a key belongs to); empty by default.
  if (!names.has("note")) {
    db.exec("ALTER TABLE secrets ADD COLUMN note TEXT NOT NULL DEFAULT ''");
  }
  // 0.10.0 PR 2: route plain/inject access through the unified operations
  // approval queue instead of serving the value synchronously (PR 3 extends
  // the gate to browser fill). Default 0
  // keeps every existing secret on the sync fast-path.
  if (!names.has("require_approval")) {
    db.exec(
      "ALTER TABLE secrets ADD COLUMN require_approval INTEGER NOT NULL DEFAULT 0 CHECK (require_approval IN (0,1));",
    );
  }

  // Legacy flat rows (pre-typed databases): move `value` into `secret_values`
  // as a typed text blob and drop the column.
  if (names.has("value")) {
    const legacy = db.query("SELECT id, value, updated_at FROM secrets").all() as {
      id: string;
      value: string;
      updated_at: string;
    }[];
    const insert = db.prepare(
      "INSERT OR IGNORE INTO secret_values (secret_id, data, updated_at) VALUES (?, ?, ?)",
    );
    db.transaction(() => {
      for (const row of legacy) {
        insert.run(row.id, JSON.stringify({ type: "text", value: row.value }), row.updated_at);
      }
    })();
    db.exec("ALTER TABLE secrets DROP COLUMN value");
  }

  // Pre-v4 databases stored local payloads in `secrets.data`. Move them into
  // `secret_values` so `secrets` holds policy only, then drop `secrets.data`.
  if (names.has("data")) {
    const existing = db.query("SELECT id, data, updated_at FROM secrets").all() as {
      id: string;
      data: string;
      updated_at: string;
    }[];
    const insert = db.prepare(
      "INSERT OR IGNORE INTO secret_values (secret_id, data, updated_at) VALUES (?, ?, ?)",
    );
    db.transaction(() => {
      for (const row of existing) {
        insert.run(row.id, row.data, row.updated_at);
      }
    })();
    db.exec("ALTER TABLE secrets DROP COLUMN data");
  }
}

/**
 * 0.10.8 T22: adds `secrets.exclave_scope` and GRANDFATHERS every
 * pre-existing secret to 'all', so legacy access keeps working exactly as
 * before the per-exclave ACL existed.
 *
 * Guarded by PRAGMA table_info (NOT the schema version): a fresh database
 * already has the column (SCHEMA) and skips; a migrated database keeps it, so
 * a re-run skips too — the backfill can never re-flip an operator's manual
 * re-scope on a later restart. The ADD COLUMN and the backfill run in ONE
 * transaction (SQLite DDL is transactional): a crash mid-migration rolls
 * back cleanly instead of leaving a half-migrated table. Existing rows keep
 * their modes, require_approval and allowed_* values untouched.
 *
 * GRANDFATHERING (deliberate backward compatibility): every row that exists
 * at migration time predates per-exclave ACLs, so it keeps the access every
 * paired exclave had — scope 'all'. An explicit console warning names the
 * count and tells the admin to review and re-scope each secret; NEW secrets
 * default to 'none' (deny-all). The `secret_exclave_grants` table itself is
 * created by the fresh SCHEMA (CREATE TABLE IF NOT EXISTS) on every open.
 */
function migrateSecretsExclaveScope(db: Database): void {
  if (!tableNames(db).has("secrets")) return;
  if (columnNames(db, "secrets").has("exclave_scope")) return;
  let grandfathered = 0;
  db.transaction(() => {
    db.exec(
      "ALTER TABLE secrets ADD COLUMN exclave_scope TEXT NOT NULL DEFAULT 'none' " +
        "CHECK (exclave_scope IN ('all','granted','none'));",
    );
    // The one-time grandfathering backfill rides in the SAME transaction as
    // the ADD COLUMN, under the SAME column guard: every row present at
    // migration time is legacy and keeps its existing access ('all').
    grandfathered = db.query("UPDATE secrets SET exclave_scope = 'all'").run().changes;
  })();
  if (grandfathered > 0) {
    console.warn(
      `[muzzle-server] ${grandfathered} legacy secret(s) grandfathered with ` +
        `exclave_scope='all' (per-exclave ACL migration): every paired exclave keeps its ` +
        `existing access. Review each secret in the console and re-scope it ('granted' ` +
        `with explicit exclave grants, or 'none'); new secrets default to deny-all.`,
    );
  }
}

function tableNames(db: Database): Set<string> {
  return new Set(
    (
      db.query("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[]
    ).map((row) => row.name),
  );
}

/** The table's column names in DDL order (PRAGMA table_info orders by cid). */
function orderedColumnNames(db: Database, table: string): string[] {
  return (db.query(`PRAGMA table_info(${table})`).all() as { name: string }[]).map(
    (column) => column.name,
  );
}

function columnNames(db: Database, table: string): Set<string> {
  return new Set(orderedColumnNames(db, table));
}

/**
 * A backup table name for `table` that collides with nothing in the database:
 * `<table>_backup`, then `<table>_backup_2`, `_3`, … so a repeated migration
 * never clobbers the backup an earlier run left behind.
 */
function nextBackupTableName(db: Database, table: string): string {
  const tables = tableNames(db);
  if (!tables.has(`${table}_backup`)) return `${table}_backup`;
  for (let suffix = 2; ; suffix += 1) {
    const candidate = `${table}_backup_${suffix}`;
    if (!tables.has(candidate)) return candidate;
  }
}

// --- 0.10.0 PR 2: legacy sudo_requests -> operations + sudo_executions --------------------

/** One legacy `sudo_requests` row, exactly as the pre-PR2 schema stored it. */
interface LegacySudoRequestRow {
  id: string;
  exclave_id: string;
  session_id: string | null;
  idempotency_key: string | null;
  host_id: string;
  caller_uid: number;
  profile: string | null;
  command: string;
  exec_path: string;
  binary_sha256: string;
  args_json: string;
  cwd: string;
  reason: string;
  status: string;
  decision_actor: string | null;
  decided_at: string | null;
  expires_at: string | null;
  timeout_ms: number;
  jti: string | null;
  grant_expires_at: string | null;
  exit_code: number | null;
  signal: string | null;
  duration_ms: number | null;
  stdout_bytes: number | null;
  stderr_bytes: number | null;
  truncated: number;
  output_sha256: string | null;
  reported_at: string | null;
  created_at: string;
}

/** The explicit legacy status mapping (final review C8). */
function mapLegacySudoStatus(row: LegacySudoRequestRow): {
  status: OperationStatus;
  consumedAt: string | null;
  errorCode: string | null;
} {
  if (row.status === "approved") {
    return row.reported_at !== null
      ? { status: "consumed", consumedAt: row.reported_at, errorCode: null }
      : // An approved-but-never-reported grant is spent history, not a live
        // operation: map to expired so no immortal active row is created.
        { status: "expired", consumedAt: null, errorCode: OPERATION_EXPIRED_ERROR_CODE };
  }
  if (row.status === "pending") {
    // A nullable expires_at must not create an immortal active row that
    // permanently eats the active-operation quota.
    return { status: "expired", consumedAt: null, errorCode: OPERATION_EXPIRED_ERROR_CODE };
  }
  // denied / expired / revoked map to the matching terminal status.
  const status = row.status as OperationStatus;
  return { status, consumedAt: null, errorCode: null };
}

/**
 * 0.10.0 PR 2: migrates the legacy `sudo_requests` audit table into the
 * unified `operations` + `sudo_executions` tables and drops it. Guarded by
 * `sqlite_master` (NOT the schema version): a fresh database never has the
 * legacy table and skips; a migrated database dropped it, so a re-run skips
 * too — the migration is idempotent by construction. Runs AFTER the fresh
 * SCHEMA so `operations` and `sudo_executions` exist on every path.
 *
 * The signed grant blobs (grant_payload_b64/grant_sig_b64) are NOT carried:
 * grants are minted at claim time and never stored in SQLite. Everything
 * else — identity, idempotency key, decision, timestamps, telemetry — is
 * preserved, and the legacy id stays the operations id so existing audit
 * links keep resolving. The whole move is ONE transaction (SQLite DDL is
 * transactional): a crash mid-migration rolls back cleanly.
 */
function migrateLegacySudoRequests(db: Database): void {
  if (!tableNames(db).has("sudo_requests")) return;
  const legacy = db.query("SELECT * FROM sudo_requests").all() as LegacySudoRequestRow[];
  const insertOperation = db.prepare(
    `INSERT INTO operations (
       id, exclave_id, session_id, kind, requires_approval, idempotency_key, request_hash,
       status, summary, details_json, policy_meta_json, decision_actor, decision_note,
       decided_at, error_code, error_message, created_at, updated_at, expires_at, consumed_at
     ) VALUES (?, ?, ?, 'sudo.exec', 0, ?, ?, ?, ?, '{}', NULL, ?, NULL, ?, ?, NULL, ?, ?, ?, ?)`,
  );
  const insertExecution = db.prepare(
    `INSERT INTO sudo_executions (
       operation_id, host_id, caller_uid, profile, command, exec_path, binary_sha256,
       args_json, cwd, reason, timeout_ms, jti, grant_expires_at, exit_code, signal,
       duration_ms, stdout_bytes, stderr_bytes, truncated, output_sha256, reported_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  db.transaction(() => {
    for (const row of legacy) {
      const mapped = mapLegacySudoStatus(row);
      const args = parseArgsJson(row.args_json);
      const requestHash = computeOperationRequestHash("sudo.exec", {
        command: row.command,
        execPath: row.exec_path,
        binarySha256: row.binary_sha256,
        hostId: row.host_id,
        callerUid: row.caller_uid,
        args,
        cwd: row.cwd,
        reason: row.reason,
        timeoutMs: row.timeout_ms,
      });
      const summary = `sudo ${row.command}`.slice(0, OPERATION_LIMITS.maxSummaryLength);
      insertOperation.run(
        row.id,
        row.exclave_id,
        row.session_id,
        row.idempotency_key,
        requestHash,
        mapped.status,
        summary,
        row.decision_actor,
        row.decided_at,
        mapped.errorCode,
        row.created_at,
        row.decided_at ?? row.created_at,
        row.expires_at,
        mapped.consumedAt,
      );
      insertExecution.run(
        row.id,
        row.host_id,
        row.caller_uid,
        row.profile,
        row.command,
        row.exec_path,
        row.binary_sha256,
        row.args_json,
        row.cwd,
        row.reason,
        row.timeout_ms,
        row.jti,
        row.grant_expires_at,
        row.exit_code,
        row.signal,
        row.duration_ms,
        row.stdout_bytes,
        row.stderr_bytes,
        row.truncated,
        row.output_sha256,
        row.reported_at,
      );
    }
    db.exec("DROP TABLE sudo_requests;");
  })();
  if (legacy.length > 0) {
    console.log(
      `[muzzle-server] migrated ${legacy.length} legacy sudo_requests row(s) into operations + sudo_executions`,
    );
  }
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
    // Reuse hasLegacyColumn: renaming `enclaves` cannot change the sessions columns.
    if (hasLegacyColumn) {
      db.exec("ALTER TABLE sessions RENAME COLUMN enclave_id TO exclave_id");
    }
    // The old index name is dropped; SCHEMA recreates it as idx_sessions_exclave.
    db.exec("DROP INDEX IF EXISTS idx_sessions_enclave");
  })();
}

/** The `ops_log` column layout this build reads and writes. */
const OPS_LOG_COLUMNS_BASE = [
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
].join(",");

const OPS_LOG_COLUMNS_WITH_SOURCE = `${OPS_LOG_COLUMNS_BASE},source_id`;

const OPS_LOG_COLUMNS = `${OPS_LOG_COLUMNS_WITH_SOURCE},traffic_tag`;

/**
 * Brings `ops_log` to the current layout: adds `source_id` and/or
 * `traffic_tag` in place for the known older layouts (rows preserved), all
 * inside one transaction so a crash cannot leave a half-added layout.
 *
 * An UNRECOGNIZED layout is never dropped — the pre-0.10.5 behavior (`DROP
 * TABLE ops_log`, the v0.9.12 hazard documented in e2e/db-downgrade.e2e.ts)
 * destroyed audit history on a downgrade. Instead the table is renamed to a
 * backup table (rows and shape fully preserved), a loud diagnostic names the
 * actual columns, and SCHEMA recreates a fresh `ops_log` next to it; recovery
 * is a manual copy out of the backup. The rename runs before SCHEMA, which is
 * why the stale index names are dropped here: indexes follow the renamed
 * table and would otherwise make SCHEMA's `CREATE INDEX IF NOT EXISTS` skip
 * the fresh table's indexes.
 */
function migrateOpsLogTable(db: Database): void {
  if (!tableNames(db).has("ops_log")) return;
  const current = orderedColumnNames(db, "ops_log").join(",");
  if (current === OPS_LOG_COLUMNS) return;
  db.transaction(() => {
    if (current === OPS_LOG_COLUMNS_BASE) {
      db.exec("ALTER TABLE ops_log ADD COLUMN source_id TEXT;");
      db.exec("ALTER TABLE ops_log ADD COLUMN traffic_tag TEXT;");
      return;
    }
    if (current === OPS_LOG_COLUMNS_WITH_SOURCE) {
      db.exec("ALTER TABLE ops_log ADD COLUMN traffic_tag TEXT;");
      return;
    }
    const backup = nextBackupTableName(db, "ops_log");
    db.exec(`ALTER TABLE ops_log RENAME TO ${backup};`);
    db.exec("DROP INDEX IF EXISTS idx_ops_log_ts;");
    db.exec("DROP INDEX IF EXISTS idx_ops_log_exclave_id;");
    console.warn(
      `[muzzle-server] ops_log has an unrecognized layout (columns: ${current}); ` +
        `the table was preserved as ${backup} and recreated with the current schema. ` +
        `Copy any needed rows out of ${backup} manually.`,
    );
  })();
}

/**
 * Rewrites `secret_sources` when it was created with the CHECK that named
 * providers. SQLite cannot alter a constraint, so the table is rebuilt: foreign
 * keys off (a no-op inside a transaction, hence outside `BEGIN`), rebuild and
 * rename inside one transaction, then verify the child rows still resolve.
 *
 * The copy is DYNAMIC: whatever columns the existing table has are carried
 * over when the current layout can hold them (read back from the freshly
 * built table, so the copy cannot drift from `secretSourcesDdl`), and
 * `default_rest` is carried onto `default_browser` — the rename
 * `migrateSecretsRestToBrowser` performs, which runs only AFTER this
 * migration. A fixed column list here silently reset operator-set `default_*`
 * modes to the DDL defaults. A column the current layout cannot hold at all
 * is not silently lost either: the original table is first preserved as a
 * backup (data copy) with a loud diagnostic, then dropped as usual.
 *
 * Kinds are registered from the rows themselves before the copy, so a kind whose
 * driver this build no longer has survives as `no_driver` instead of vanishing.
 */
function migrateSourceKindsTable(db: Database): void {
  const schema = db
    .query("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'secret_sources'")
    .get() as { sql: string } | null;
  if (!schema?.sql.includes("CHECK (kind IN")) return;

  const existing = orderedColumnNames(db, "secret_sources");

  db.exec("PRAGMA foreign_keys = OFF;");
  try {
    db.exec("BEGIN;");
    db.exec("CREATE TABLE IF NOT EXISTS source_kinds (kind TEXT PRIMARY KEY);");
    db.exec("INSERT OR IGNORE INTO source_kinds (kind) SELECT DISTINCT kind FROM secret_sources;");
    // A half-finished earlier attempt can leave this name behind; recreating
    // over it would fail on a column mismatch and brick every start.
    db.exec("DROP TABLE IF EXISTS secret_sources_new;");
    db.exec(secretSourcesDdl("secret_sources_new"));

    // [target column, source column] pairs; same name wins, default_rest is
    // carried onto default_browser unless the table already has one.
    const target = orderedColumnNames(db, "secret_sources_new");
    const copies: Array<[string, string]> = [];
    const unmappable: string[] = [];
    for (const column of existing) {
      if (target.includes(column)) {
        copies.push([column, column]);
      } else if (
        column === "default_rest" &&
        target.includes("default_browser") &&
        !existing.includes("default_browser")
      ) {
        copies.push(["default_browser", "default_rest"]);
      } else {
        unmappable.push(column);
      }
    }
    if (unmappable.length > 0) {
      const backup = nextBackupTableName(db, "secret_sources");
      db.exec(`CREATE TABLE ${backup} AS SELECT * FROM secret_sources;`);
      console.warn(
        `[muzzle-server] secret_sources has column(s) the current layout cannot hold ` +
          `(${unmappable.join(", ")}); the original rows were preserved as ${backup} ` +
          `before the rebuild. Copy any needed values out of ${backup} manually.`,
      );
    }
    db.exec(
      `INSERT INTO secret_sources_new (${copies.map(([to]) => to).join(",")})
       SELECT ${copies.map(([, from]) => from).join(",")} FROM secret_sources;`,
    );
    db.exec("DROP TABLE secret_sources;");
    db.exec("ALTER TABLE secret_sources_new RENAME TO secret_sources;");
    db.exec("COMMIT;");
  } catch (error) {
    try {
      db.exec("ROLLBACK;");
    } catch {
      // The transaction may not have started; the original error is the useful one.
    }
    throw error;
  } finally {
    db.exec("PRAGMA foreign_keys = ON;");
  }

  const violations = db.query("PRAGMA foreign_key_check(secret_sources)").all();
  if (violations.length > 0) {
    throw new Error("secret_sources migration left unresolved foreign keys");
  }
}

/**
 * Adds the per-source default access modes to databases created before they
 * existed. Defaults match the fresh-table DDL (inject only), so a migrated
 * source imports exactly like a new one. `migrateSourceKindsTable`'s rebuild
 * copies whatever columns the old table has (including any `default_*` values
 * already set), so this migration only covers a post-`source_kinds` database
 * that never had the columns. The `default_browser` arm also covers databases
 * whose `default_rest` column was renamed by `migrateSecretsRestToBrowser`
 * (it runs first).
 */
function migrateSecretSourcesTable(db: Database): void {
  if (!tableNames(db).has("secret_sources")) return;
  const cols = columnNames(db, "secret_sources");
  db.transaction(() => {
    if (!cols.has("default_plain")) {
      db.exec(
        "ALTER TABLE secret_sources ADD COLUMN default_plain INTEGER NOT NULL DEFAULT 0 CHECK (default_plain IN (0,1));",
      );
    }
    if (!cols.has("default_inject")) {
      db.exec(
        "ALTER TABLE secret_sources ADD COLUMN default_inject INTEGER NOT NULL DEFAULT 1 CHECK (default_inject IN (0,1));",
      );
    }
    if (!cols.has("default_browser")) {
      db.exec(
        "ALTER TABLE secret_sources ADD COLUMN default_browser INTEGER NOT NULL DEFAULT 0 CHECK (default_browser IN (0,1));",
      );
    }
  })();
}

/**
 * 0.10.0 PR 3: renames the never-enforced `rest` mode column to `browser`
 * (`secrets.rest` -> `secrets.browser`, `secret_sources.default_rest` ->
 * `secret_sources.default_browser`) and backfills `browser = 1` exactly once
 * for the external-bound login secrets that `browser_fill_secret` already
 * served despite `rest = 0`.
 *
 * Guarded by PRAGMA table_info (NOT the schema version): a fresh database
 * already has `browser` and skips; a migrated database keeps it, so a re-run
 * skips too — the backfill can never re-flip an operator's manual
 * `browser = 0` on a later restart. Both renames and the backfill run in ONE
 * transaction (SQLite DDL is transactional): a crash mid-migration rolls back
 * cleanly instead of leaving a half-renamed database.
 *
 * The backfill is deliberately narrow (final review C1): only `type = 'login'`
 * rows WITH a `secret_bindings` entry (external-bound) are flipped; a local
 * login secret whose operator explicitly set `rest = 0` keeps `browser = 0`.
 * Runs AFTER the fresh SCHEMA (so `secret_bindings` exists) and after
 * `migrateSecretsTable` (so the pre-typed `type` column the backfill filters
 * on exists on every path), and BEFORE `migrateSecretSourcesTable` so that
 * helper never re-adds a `default_rest` column behind the rename.
 */
function migrateSecretsRestToBrowser(db: Database): void {
  const tables = tableNames(db);
  const secretCols = tables.has("secrets") ? columnNames(db, "secrets") : new Set<string>();
  const sourceCols = tables.has("secret_sources")
    ? columnNames(db, "secret_sources")
    : new Set<string>();
  const renameSecrets = secretCols.has("rest") && !secretCols.has("browser");
  const renameSources = sourceCols.has("default_rest") && !sourceCols.has("default_browser");
  if (!renameSecrets && !renameSources) return;
  db.transaction(() => {
    if (renameSecrets) {
      db.exec("ALTER TABLE secrets RENAME COLUMN rest TO browser;");
      // The one-time backfill rides in the SAME transaction as the rename,
      // under the SAME guard: external-bound login secrets keep working, an
      // explicit browser = 0 on a local login secret is never rewritten, and
      // the column guard makes a restart unable to re-flip it.
      db.exec(
        "UPDATE secrets SET browser = 1 WHERE type = 'login' " +
          "AND id IN (SELECT secret_id FROM secret_bindings);",
      );
    }
    if (renameSources) {
      db.exec("ALTER TABLE secret_sources RENAME COLUMN default_rest TO default_browser;");
    }
  })();
}

/**
 * 0.10.12 (SSOT-01): rebuilds `secrets` so its COLUMN DEFAULTS match the
 * protocol/DTO fail-closed policy (every mode off, require_approval on) on
 * databases created by older builds, whose DDL defaulted inject/browser to 1
 * and require_approval to 0. SQLite cannot alter a column default in place,
 * so the table is rebuilt through the same `secretsDdl` builder the fresh
 * SCHEMA uses.
 *
 * Existing rows are preserved exactly: every column the old table has is
 * copied by name, so an operator's stored modes, require_approval and scope
 * values survive untouched — only the DEFAULT a column-less INSERT would
 * receive changes. A column the current layout cannot hold is not silently
 * lost: the original table is first preserved as a backup with a loud
 * diagnostic, then dropped as usual (the same policy as
 * `migrateSourceKindsTable`).
 *
 * Guarded by PRAGMA table_info's dflt_value (NOT the schema version): a fresh
 * database already has the fail-closed defaults and skips; a migrated database
 * keeps them, so a re-run skips too. Runs AFTER migrateSecretsTable,
 * migrateSecretsExclaveScope and migrateSecretsRestToBrowser, so the table is
 * in its current column shape on every path before the rebuild. The rebuild
 * runs in ONE transaction with foreign_keys off (SQLite DDL is transactional):
 * a crash mid-migration rolls back cleanly, and `foreign_key_check` verifies
 * the child references (secret_values, secret_bindings, secret_exclave_grants)
 * still resolve afterwards.
 */
function migrateSecretsPolicyDefaults(db: Database): void {
  if (!tableNames(db).has("secrets")) return;
  const info = db.query("PRAGMA table_info(secrets)").all() as Array<{
    name: string;
    dflt_value: string | null;
  }>;
  const dflt = (name: string): string | null =>
    info.find((column) => column.name === name)?.dflt_value?.trim() ?? null;
  if (dflt("inject") === "0" && dflt("browser") === "0" && dflt("require_approval") === "1") {
    return;
  }

  const existing = orderedColumnNames(db, "secrets");
  db.exec("PRAGMA foreign_keys = OFF;");
  try {
    db.exec("BEGIN;");
    // A half-finished earlier attempt can leave this name behind; recreating
    // over it would fail on a column mismatch and brick every start.
    db.exec("DROP TABLE IF EXISTS secrets_new;");
    db.exec(secretsDdl("secrets_new"));

    const target = orderedColumnNames(db, "secrets_new");
    const copies: Array<[string, string]> = [];
    const unmappable: string[] = [];
    for (const column of existing) {
      if (target.includes(column)) {
        copies.push([column, column]);
      } else {
        unmappable.push(column);
      }
    }
    if (unmappable.length > 0) {
      const backup = nextBackupTableName(db, "secrets");
      db.exec(`CREATE TABLE ${backup} AS SELECT * FROM secrets;`);
      console.warn(
        `[muzzle-server] secrets has column(s) the current layout cannot hold ` +
          `(${unmappable.join(", ")}); the original rows were preserved as ${backup} ` +
          `before the rebuild. Copy any needed values out of ${backup} manually.`,
      );
    }
    db.exec(
      `INSERT INTO secrets_new (${copies.map(([to]) => to).join(",")})
       SELECT ${copies.map(([, from]) => from).join(",")} FROM secrets;`,
    );
    db.exec("DROP TABLE secrets;");
    db.exec("ALTER TABLE secrets_new RENAME TO secrets;");
    db.exec("COMMIT;");
  } catch (error) {
    try {
      db.exec("ROLLBACK;");
    } catch {
      // The transaction may not have started; the original error is the useful one.
    }
    throw error;
  } finally {
    db.exec("PRAGMA foreign_keys = ON;");
  }

  // `secrets` itself carries no outgoing foreign keys, so checking it would be
  // vacuous: the rebuild's referential risk is the INCOMING references from
  // the child tables. Verify those explicitly (each exists on every path —
  // SCHEMA ran before this migration — but guard anyway for defense in depth).
  const childTables = ["secret_values", "secret_bindings", "secret_exclave_grants"];
  const existingTables = tableNames(db);
  for (const child of childTables) {
    if (!existingTables.has(child)) continue;
    const violations = db.query(`PRAGMA foreign_key_check(${child})`).all();
    if (violations.length > 0) {
      throw new Error(`secrets policy-defaults migration left unresolved foreign keys in ${child}`);
    }
  }
}

/** Brings `secret_bindings` up to the current column set, one column at a time. */
function migrateSecretBindingsTable(db: Database): void {
  if (!tableNames(db).has("secret_bindings")) return;
  const cols = columnNames(db, "secret_bindings");
  db.transaction(() => {
    if (!cols.has("provider_item_type")) {
      db.exec("ALTER TABLE secret_bindings ADD COLUMN provider_item_type TEXT;");
    }
    if (!cols.has("decryptable")) {
      db.exec(
        "ALTER TABLE secret_bindings ADD COLUMN decryptable INTEGER NOT NULL DEFAULT 1 CHECK (decryptable IN (0,1));",
      );
    }
    if (!cols.has("missing_since")) {
      db.exec("ALTER TABLE secret_bindings ADD COLUMN missing_since TEXT;");
    }
  })();
}

// --- 0.10.9 T23: envelope encryption of secrets at rest ---------------------------

/**
 * Adds the non-secret summary columns `secret_values.presence_json` /
 * `secret_values.uris_json` to databases created before 0.10.9 T23. Fresh
 * databases get them from SCHEMA. PRAGMA-guarded, one transaction, matching
 * the other column migrations: a re-run skips, a crash rolls back cleanly.
 */
function migrateSecretValueSummaryColumns(db: Database): void {
  if (!tableNames(db).has("secret_values")) return;
  const cols = columnNames(db, "secret_values");
  if (cols.has("presence_json") && cols.has("uris_json")) return;
  db.transaction(() => {
    if (!cols.has("presence_json")) {
      db.exec("ALTER TABLE secret_values ADD COLUMN presence_json TEXT NOT NULL DEFAULT '{}';");
    }
    if (!cols.has("uris_json")) {
      db.exec("ALTER TABLE secret_values ADD COLUMN uris_json TEXT NOT NULL DEFAULT '[]';");
    }
  })();
}

/** The outcome of `migrateSecretEncryptionAtRest`, for the startup log/warning. */
export interface SecretEncryptionMigrationResult {
  /** Rows that carry the encrypted format after this open. */
  encryptedValues: number;
  encryptedSources: number;
  /** Rows still plaintext after this open (only possible without a KEK). */
  plaintextValues: number;
  plaintextSources: number;
  /** Rows rewritten during this open (encrypted, re-encrypted or re-projected). */
  rewritten: number;
  /** Rows whose payload was (re-)encrypted under the current KEK during this open. */
  encryptedNow: number;
}

/**
 * 0.10.9 T23: brings `secret_values.data` and `secret_sources.config_json` to
 * the encrypted-at-rest format when a KEK ring is configured, and backfills
 * the non-secret summary columns either way.
 *
 * Behavior by state:
 *
 * - ring configured, plaintext rows: each row is projected (summary columns)
 *   and re-encrypted under the current KEK — the plaintext→encrypted
 *   migration. Runs in ONE transaction: a crash mid-migration rolls back
 *   instead of leaving half-encrypted rows.
 * - ring configured, encrypted rows: every row is decrypted to VERIFY the key
 *   (fail-closed: a row that authenticates under neither the current nor the
 *   previous KEK aborts the open with a clear error — a wrong key can never
 *   corrupt data, because the transaction rolls back). Rows that only the
 *   PREVIOUS key opens are re-encrypted under the current one (rotation);
 *   rows already under the current key are left byte-identical, which makes
 *   a re-run idempotent. Summary columns are re-projected from the decrypted
 *   plaintext and rewritten only when they drifted (self-healing).
 * - no ring, encrypted rows present: the open is REFUSED with a clear error
 *   (fail-closed — the Hub never serves ciphertext as plaintext and never
 *   silently skips rows).
 * - no ring, only plaintext rows: backward compatibility — the rows keep
 *   working, the summary columns are backfilled from the plaintext, and the
 *   caller (openDatabase) warns loudly that secrets are stored unencrypted.
 *
 * The format itself (magic/version prefix, envelope layout) is defined only
 * in core/secret-crypto.ts; this migration is the single writer that converts
 * between the two states.
 */
function migrateSecretEncryptionAtRest(
  db: Database,
  ring: SecretKeyRing | null,
): SecretEncryptionMigrationResult {
  const valueRows = db
    .query("SELECT secret_id, data, presence_json, uris_json FROM secret_values")
    .all() as Array<{ secret_id: string; data: string; presence_json: string; uris_json: string }>;
  const sourceRows = db.query("SELECT id, config_json FROM secret_sources").all() as Array<{
    id: string;
    config_json: string;
  }>;

  const encryptedValues = valueRows.filter((row) => isEncryptedSecretValue(row.data)).length;
  const encryptedSources = sourceRows.filter((row) =>
    isEncryptedSecretValue(row.config_json),
  ).length;
  const result: SecretEncryptionMigrationResult = {
    encryptedValues,
    encryptedSources,
    plaintextValues: valueRows.length - encryptedValues,
    plaintextSources: sourceRows.length - encryptedSources,
    rewritten: 0,
    encryptedNow: 0,
  };

  if (ring === null) {
    if (encryptedValues + encryptedSources > 0) {
      throw new Error(
        `[muzzle-server] refusing to open database: ${encryptedValues + encryptedSources} ` +
          `secret row(s) are encrypted at rest but no master key is configured. Set ` +
          `MUZZLE_MASTER_KEY (32 bytes as 64 hex chars or base64/base64url) or ` +
          `MUZZLE_MASTER_KEY_FILE (path to a 0600 keyfile) and restart. Without the key ` +
          `these rows cannot be read; the Hub will not serve them as plaintext and will ` +
          `not skip them.`,
      );
    }
    // Backward compatibility: plaintext rows keep working; backfill the summary
    // columns from the plaintext so listing works without reading `data`.
    db.transaction(() => {
      const update = db.prepare(
        "UPDATE secret_values SET presence_json = ?, uris_json = ? WHERE secret_id = ?",
      );
      for (const row of valueRows) {
        const projection = projectSecretSummary(row.data);
        if (
          projection.presenceJson !== row.presence_json ||
          projection.urisJson !== row.uris_json
        ) {
          update.run(projection.presenceJson, projection.urisJson, row.secret_id);
          result.rewritten += 1;
        }
      }
    })();
    return result;
  }

  db.transaction(() => {
    const updateValue = db.prepare(
      "UPDATE secret_values SET data = ?, presence_json = ?, uris_json = ? WHERE secret_id = ?",
    );
    for (const row of valueRows) {
      if (isEncryptedSecretValue(row.data)) {
        let plaintext: string;
        let under: "current" | "previous";
        try {
          const decrypted = decryptSecretValue(row.data, ring);
          plaintext = decrypted.plaintext;
          under = decrypted.under;
        } catch (error) {
          throw new Error(
            `[muzzle-server] refusing to open database: cannot decrypt secret_values row ` +
              `${row.secret_id}: ${error instanceof Error ? error.message : String(error)} ` +
              `Check MUZZLE_MASTER_KEY (and MUZZLE_MASTER_KEY_PREVIOUS during a rotation).`,
          );
        }
        const projection = projectSecretSummary(plaintext);
        const drifted =
          projection.presenceJson !== row.presence_json || projection.urisJson !== row.uris_json;
        if (under === "previous" || drifted) {
          // Rotation: re-encrypt under the current KEK. Otherwise keep the
          // existing ciphertext byte-identical (idempotent re-run).
          const data =
            under === "previous" ? encryptSecretValue(plaintext, ring.current) : row.data;
          updateValue.run(data, projection.presenceJson, projection.urisJson, row.secret_id);
          result.rewritten += 1;
          if (under === "previous") result.encryptedNow += 1;
        }
      } else {
        // Plaintext legacy row: project the summary and encrypt under the
        // current KEK (the plaintext→encrypted migration).
        const projection = projectSecretSummary(row.data);
        updateValue.run(
          encryptSecretValue(row.data, ring.current),
          projection.presenceJson,
          projection.urisJson,
          row.secret_id,
        );
        result.rewritten += 1;
        result.encryptedNow += 1;
      }
    }
    const updateSource = db.prepare("UPDATE secret_sources SET config_json = ? WHERE id = ?");
    for (const row of sourceRows) {
      if (isEncryptedSecretValue(row.config_json)) {
        let plaintext: string;
        let under: "current" | "previous";
        try {
          const decrypted = decryptSecretValue(row.config_json, ring);
          plaintext = decrypted.plaintext;
          under = decrypted.under;
        } catch (error) {
          throw new Error(
            `[muzzle-server] refusing to open database: cannot decrypt secret_sources row ` +
              `${row.id}: ${error instanceof Error ? error.message : String(error)} ` +
              `Check MUZZLE_MASTER_KEY (and MUZZLE_MASTER_KEY_PREVIOUS during a rotation).`,
          );
        }
        if (under === "previous") {
          updateSource.run(encryptSecretValue(plaintext, ring.current), row.id);
          result.rewritten += 1;
          result.encryptedNow += 1;
        }
      } else {
        updateSource.run(encryptSecretValue(row.config_json, ring.current), row.id);
        result.rewritten += 1;
        result.encryptedNow += 1;
      }
    }
  })();

  result.encryptedValues = valueRows.length;
  result.encryptedSources = sourceRows.length;
  result.plaintextValues = 0;
  result.plaintextSources = 0;
  return result;
}

/**
 * Adds the rotation-gate columns `exclaves.last_seen_at` (set on every
 * successful mTLS handshake) and `exclaves.last_pins_hash` (set when the
 * client attests its embedded server-pin set in `Attest.pins`) to databases
 * created before the columns existed. Fresh databases get them from SCHEMA.
 */
function migrateExclavesRotationColumns(db: Database): void {
  if (!tableNames(db).has("exclaves")) return;
  const cols = columnNames(db, "exclaves");
  if (cols.has("last_seen_at") && cols.has("last_pins_hash")) return;
  db.transaction(() => {
    if (!cols.has("last_seen_at")) {
      db.exec("ALTER TABLE exclaves ADD COLUMN last_seen_at TEXT;");
    }
    if (!cols.has("last_pins_hash")) {
      db.exec("ALTER TABLE exclaves ADD COLUMN last_pins_hash TEXT;");
    }
  })();
}

/**
 * Adds the posture-attestation columns `exclaves.last_posture_json` (the last
 * non-empty `Attest.posture` this build accepted, serialized) and
 * `exclaves.last_posture_at` (its ISO timestamp) to databases created before
 * they existed. Fresh databases get them from SCHEMA. The sudo-domain columns
 * are owned by `migrateExclavesSudoColumns`.
 */
function migrateExclavesPostureColumns(db: Database): void {
  if (!tableNames(db).has("exclaves")) return;
  const cols = columnNames(db, "exclaves");
  if (cols.has("last_posture_json") && cols.has("last_posture_at")) return;
  db.transaction(() => {
    if (!cols.has("last_posture_json")) {
      db.exec("ALTER TABLE exclaves ADD COLUMN last_posture_json TEXT;");
    }
    if (!cols.has("last_posture_at")) {
      db.exec("ALTER TABLE exclaves ADD COLUMN last_posture_at TEXT;");
    }
  })();
}

/**
 * Adds the sudo-gate columns to databases created before they existed:
 * `sudo_enabled` (fail-closed 0), `sudo_policy` (`always`), `sudo_allowed_bins`
 * (deny-all `[]`) and `sudo_lease_expires_at` (null unless a lease policy).
 * Defaults match the fresh-table DDL, so a migrated exclave gates exactly like
 * a new one until an operator opens it. The sudo audit projection
 * (`sudo_executions`, 0.10.0 PR 2) is created by the fresh SCHEMA; the legacy
 * `sudo_requests` table is moved into `operations` + `sudo_executions` and
 * dropped by `migrateLegacySudoRequests` (sqlite_master-guarded).
 */
function migrateExclavesSudoColumns(db: Database): void {
  if (!tableNames(db).has("exclaves")) return;
  const cols = columnNames(db, "exclaves");
  if (
    cols.has("sudo_enabled") &&
    cols.has("sudo_policy") &&
    cols.has("sudo_allowed_bins") &&
    cols.has("sudo_lease_expires_at")
  ) {
    return;
  }
  db.transaction(() => {
    if (!cols.has("sudo_enabled")) {
      db.exec(
        "ALTER TABLE exclaves ADD COLUMN sudo_enabled INTEGER NOT NULL DEFAULT 0 CHECK (sudo_enabled IN (0,1));",
      );
    }
    if (!cols.has("sudo_policy")) {
      db.exec(
        "ALTER TABLE exclaves ADD COLUMN sudo_policy TEXT NOT NULL DEFAULT 'always' CHECK (sudo_policy IN ('always','approve','lease'));",
      );
    }
    if (!cols.has("sudo_allowed_bins")) {
      db.exec("ALTER TABLE exclaves ADD COLUMN sudo_allowed_bins TEXT NOT NULL DEFAULT '[]';");
    }
    if (!cols.has("sudo_lease_expires_at")) {
      db.exec("ALTER TABLE exclaves ADD COLUMN sudo_lease_expires_at TEXT;");
    }
  })();
}

/**
 * Adds `exclaves.binary_version` (the last `Attest.binaryVersion` this build
 * accepted) to databases created before the column existed. Fresh databases
 * get it from SCHEMA. NULL — the state of every pre-existing row — means "no
 * valid version attested yet", which the console renders as `unknown`.
 */
function migrateExclavesBinaryVersionColumn(db: Database): void {
  if (!tableNames(db).has("exclaves")) return;
  if (!columnNames(db, "exclaves").has("binary_version")) {
    db.exec("ALTER TABLE exclaves ADD COLUMN binary_version TEXT;");
  }
}

/**
 * Self-update columns (`docs/design/self-update.md`) for databases created
 * before they existed. Every column is nullable or has a default that reads as
 * "no release metadata", so a pre-existing row keeps working unchanged: it is
 * simply never offered by `update.check` until its next build records a
 * version, and its single `cert_fingerprint` keeps being the only identity.
 *
 * One ALTER per column, inside one transaction: an interrupted migration
 * either lands whole or not at all, and a half-upgraded `exclaves` table would
 * make every handshake answer 4401.
 */
function migrateExclavesUpdateColumns(db: Database): void {
  if (!tableNames(db).has("exclaves")) return;
  const cols = columnNames(db, "exclaves");
  const additions: Array<[string, string]> = [
    ["artifact_version", "ALTER TABLE exclaves ADD COLUMN artifact_version TEXT;"],
    ["artifact_sha256", "ALTER TABLE exclaves ADD COLUMN artifact_sha256 TEXT;"],
    [
      "artifact_cert_fingerprint",
      "ALTER TABLE exclaves ADD COLUMN artifact_cert_fingerprint TEXT;",
    ],
    [
      "artifact_allow_downgrade",
      "ALTER TABLE exclaves ADD COLUMN artifact_allow_downgrade INTEGER NOT NULL DEFAULT 0 " +
        "CHECK (artifact_allow_downgrade IN (0,1));",
    ],
    ["previous_artifact_path", "ALTER TABLE exclaves ADD COLUMN previous_artifact_path TEXT;"],
    [
      "previous_artifact_version",
      "ALTER TABLE exclaves ADD COLUMN previous_artifact_version TEXT;",
    ],
    ["previous_artifact_sha256", "ALTER TABLE exclaves ADD COLUMN previous_artifact_sha256 TEXT;"],
    [
      "previous_artifact_size",
      "ALTER TABLE exclaves ADD COLUMN previous_artifact_size INTEGER NOT NULL DEFAULT 0;",
    ],
    [
      "previous_artifact_cert_fingerprint",
      "ALTER TABLE exclaves ADD COLUMN previous_artifact_cert_fingerprint TEXT;",
    ],
    ["next_cert_fingerprint", "ALTER TABLE exclaves ADD COLUMN next_cert_fingerprint TEXT;"],
    [
      "previous_cert_fingerprint",
      "ALTER TABLE exclaves ADD COLUMN previous_cert_fingerprint TEXT;",
    ],
    ["previous_cert_expires_at", "ALTER TABLE exclaves ADD COLUMN previous_cert_expires_at TEXT;"],
  ];
  const missing = additions.filter(([name]) => !cols.has(name));
  if (missing.length === 0) return;
  db.transaction(() => {
    for (const [, statement] of missing) db.exec(statement);
  })();
}

/**
 * One-time purge of the legacy per-chunk `update.fetch` audit rows: before
 * attempt-based audit logging, every chunk of every download wrote its own
 * `ops_log` row (~2229 rows for one ~109 MiB artifact). The purge is guarded
 * twice so it can never delete new rows on a later startup:
 *
 * - a `schema_meta` marker: it runs at most once per database;
 * - the row shape: legacy rows carry a wire `op_id`, while the new synthetic
 *   attempt rows have `op_id NULL` (ordinary error rows written before an
 *   attempt's first chunk keep their `op_id`, but the marker already prevents
 *   a re-run by the time any exist).
 */
const LEGACY_UPDATE_FETCH_PURGE_KEY = "purge_legacy_update_fetch_ops_log";

function purgeLegacyUpdateFetchOpsLog(db: Database): void {
  const marker = db
    .query("SELECT value FROM schema_meta WHERE key = ?")
    .get(LEGACY_UPDATE_FETCH_PURGE_KEY);
  if (marker) return;
  // The delete and the marker are one transaction: a crash between them must
  // not leave a purged database that purges again (or a marked database that
  // still holds the legacy rows).
  let deleted = 0;
  db.transaction(() => {
    deleted = db
      .query("DELETE FROM ops_log WHERE method = 'update.fetch' AND op_id IS NOT NULL")
      .run().changes;
    db.query("INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?, ?)").run(
      LEGACY_UPDATE_FETCH_PURGE_KEY,
      new Date().toISOString(),
    );
  })();
  if (deleted > 0) {
    console.log(
      `[muzzle-server] ops_log: purged ${deleted} legacy per-chunk update.fetch rows (one-time migration)`,
    );
  }
}

/**
 * SQLite extended result codes for constraint violations, as surfaced by
 * bun:sqlite's `SQLiteError.code`. Verified against the runtime:
 *
 * - `SQLITE_CONSTRAINT_UNIQUE` (errno 2067) — a UNIQUE column constraint
 * - `SQLITE_CONSTRAINT_PRIMARYKEY` (errno 1555) — a PRIMARY KEY constraint
 * - `SQLITE_CONSTRAINT_FOREIGNKEY` (errno 787) — a FOREIGN KEY violation on
 *   INSERT/UPDATE (a child row references a missing parent)
 * - `SQLITE_CONSTRAINT_TRIGGER` (errno 1811) — a FOREIGN KEY violation on
 *   DELETE with `ON DELETE RESTRICT` (SQLite implements RESTRICT via an
 *   internal trigger, so the extended code is TRIGGER, not FOREIGNKEY)
 * - `SQLITE_CONSTRAINT_CHECK` (errno 275) — a CHECK constraint
 *
 * Callers classify by `code` (the stable string), never by message text: a
 * plain `Error` that happens to carry a constraint-flavoured message is not a
 * SQLite constraint violation.
 */
const SQLITE_CONSTRAINT_CODES = {
  UNIQUE: ["SQLITE_CONSTRAINT_UNIQUE", "SQLITE_CONSTRAINT_PRIMARYKEY"],
  "FOREIGN KEY": ["SQLITE_CONSTRAINT_FOREIGNKEY", "SQLITE_CONSTRAINT_TRIGGER"],
  CHECK: ["SQLITE_CONSTRAINT_CHECK"],
} as const;

/**
 * True when a thrown value is a SQLite constraint violation of the given kind,
 * classified by bun:sqlite's typed `SQLiteError.code` metadata — never by
 * message text. A plain `Error` whose message merely mentions a constraint
 * (e.g. "UNIQUE constraint failed" from a non-SQLite source) does not match.
 */
export function isSqliteConstraintError(
  error: unknown,
  kind: "UNIQUE" | "FOREIGN KEY" | "CHECK",
): boolean {
  if (!(error instanceof SQLiteError)) return false;
  const code = (error as { code?: unknown }).code;
  if (typeof code !== "string") return false;
  return (SQLITE_CONSTRAINT_CODES[kind] as readonly string[]).includes(code);
}

/**
 * The schema version this build understands, stamped into `PRAGMA
 * user_version` of every database it opens. A database stamped with a HIGHER
 * version was last written by a newer binary: opening it here would run this
 * build's older migrations over a newer layout (the v0.9.12 `DROP TABLE
 * ops_log` hazard, documented in e2e/db-downgrade.e2e.ts), so the open is
 * refused before anything writes.
 *
 * Version history: 1 = the pre-operations schema (every release up to
 * v0.9.22); 2 = 0.10.0 PR 1, the unified `operations` table. 0.10.0 PR 2/3
 * ship INSIDE version 2: their migrations (sudo_executions, the legacy
 * sudo_requests move, secrets.require_approval, the PR 3 rest -> browser
 * column rename) are guarded by sqlite_master / PRAGMA table_info, never by
 * `currentVersion`. 3 = the 0.10.5 security batch: non-destructive,
 * transactional migrations (an unrecognized `ops_log` layout is backed up
 * instead of dropped, the `secret_sources` rebuild copies whatever columns
 * exist) and initial-build artifact metadata. The 0.10.5 migrations
 * themselves are likewise guarded by sqlite_master / PRAGMA table_info, and
 * so are the 0.10.8 batch migrations (e.g. the T22 per-exclave secret ACL:
 * secrets.exclave_scope + secret_exclave_grants, guarded by PRAGMA
 * table_info).
 * Releases up
 * to v0.9.13 never read or wrote `user_version`; v0.9.21+ enforces this
 * guard, which is why e2e/db-downgrade.e2e.ts pins OLD_TAG to v0.9.21 — the
 * old binary refuses a version-3 database with the stable message below,
 * leaving the file byte-identical.
 */
export const DB_SCHEMA_VERSION = 3;

// --- 0.10.5 security batch (T11): file permission hardening --------------------------------

/** Mode for every directory the Hub creates for its own data (DB dir, artifactDir). */
const PRIVATE_DIR_MODE = 0o700;
/** Mode for every file the Hub writes that carries secret material. */
const PRIVATE_FILE_MODE = 0o600;

/**
 * The unified safe-write path (0.10.5 security batch): parent directories are
 * created 0700 and the file is written and then chmod'ed to `mode`. The
 * `writeFileSync` mode option is masked by the process umask, so the trailing
 * chmod is what makes the resulting mode exact. Pre-existing directories are
 * never chmod'ed here — the Hub must not silently change the mode of a
 * directory it did not create (that could be a shared system directory); the
 * startup check in `openDatabase` refuses those instead.
 */
export function safeWriteFile(
  path: string,
  data: string | Uint8Array,
  mode: number = PRIVATE_FILE_MODE,
): void {
  mkdirSync(dirname(path), { recursive: true, mode: PRIVATE_DIR_MODE });
  writeFileSync(path, data, { mode });
  chmodSync(path, mode);
}

/** Creates `dir` (and any missing parents) with mode 0700; a no-op when it exists. */
export function ensurePrivateDir(dir: string): void {
  mkdirSync(dir, { recursive: true, mode: PRIVATE_DIR_MODE });
}

/**
 * Startup check (0.10.5 security batch): the database holds every secret
 * value, so its directory must be 0700 and the DB, -wal and -shm files 0600.
 * The check fails closed on a group/world-accessible database directory —
 * files inside it are reachable by other users whatever their own mode — and
 * names the remediation instead of silently chmod'ing a directory the Hub does
 * not own. A group/world-readable FILE inside a 0700 directory (the mkdtemp
 * dirs tests create under the default umask) is unreachable by other users, so
 * it is tightened to 0600 on open rather than refused. `:memory:` databases
 * touch no files and skip the check entirely.
 */
function assertPrivateDbLocation(path: string): void {
  const dir = dirname(path);
  if (!existsSync(dir)) return;
  const mode = statSync(dir).mode & 0o777;
  if ((mode & 0o077) === 0) return;
  throw new Error(
    `[muzzle-server] refusing to open database ${path}: its directory ${dir} is ` +
      `group/world-accessible (mode 0${mode.toString(8)}). The database holds secret ` +
      `values, so the directory must be 0700 and the database files 0600. ` +
      `Run: chmod 700 ${dir} && chmod 600 ${path} ${path}-wal ${path}-shm — then restart.`,
  );
}

/**
 * Startup check (0.10.9 T25): the artifact directory carries the same exposure
 * class as the database directory — every built exclave binary embeds that
 * exclave's client PRIVATE key (and the mock manifest writes it verbatim), and
 * the execd download cache lives under it — so a group/world-accessible
 * artifact directory lets any local user copy out client keys. Same
 * fail-closed policy as `assertPrivateDbLocation`: refuse with the remediation
 * named, never silently chmod a directory the Hub does not own. A directory
 * that does not exist yet is skipped — the first build creates it 0700 via
 * `ensurePrivateDir`.
 */
export function assertPrivateArtifactDir(dir: string): void {
  if (!existsSync(dir)) return;
  const mode = statSync(dir).mode & 0o777;
  if ((mode & 0o077) === 0) return;
  throw new Error(
    `[muzzle-server] refusing to start: the artifact directory ${dir} is ` +
      `group/world-accessible (mode 0${mode.toString(8)}). Built artifacts embed the ` +
      `exclave's client private key, so the directory must be 0700. ` +
      `Run: chmod 700 ${dir} — then restart.`,
  );
}

/** Forces the DB file and its WAL sidecars to 0600 (they hold database pages). */
function tightenDbFileModes(path: string): void {
  chmodSync(path, PRIVATE_FILE_MODE);
  for (const suffix of ["-wal", "-shm"] as const) {
    const sidecar = `${path}${suffix}`;
    if (existsSync(sidecar)) chmodSync(sidecar, PRIVATE_FILE_MODE);
  }
}

/** Options for `openDatabase` (0.10.9 T23). */
export interface OpenDatabaseOptions {
  /**
   * The KEK ring for envelope encryption of `secret_values.data` and
   * `secret_sources.config_json` at rest (core/secret-crypto.ts). When
   * omitted or null the database opens WITHOUT a master key: plaintext rows
   * keep working (with a loud startup warning for file-backed databases) and
   * a database that already contains encrypted rows refuses to open. The ring
   * is registered on the returned handle, so every repository read/write of
   * this database encrypts/decrypts through it.
   */
  secretKeyRing?: SecretKeyRing | null;
}

export function openDatabase(path: string, options: OpenDatabaseOptions = {}): Database {
  if (path !== ":memory:") {
    // New directories are created 0700; a pre-existing group/world-accessible
    // directory is refused by the startup check before anything is opened.
    ensurePrivateDir(dirname(path));
    assertPrivateDbLocation(path);
  }

  const db = new Database(path, { create: true });
  // Read the stamp before any pragma or migration that could write: a
  // newer-stamped database is refused with the file left untouched.
  const currentVersion = (db.query("PRAGMA user_version").get() as { user_version: number })
    .user_version;
  if (currentVersion > DB_SCHEMA_VERSION) {
    db.close();
    throw new Error(
      `Refusing to open database: schema version ${currentVersion} is newer than supported version ${DB_SCHEMA_VERSION} (downgrade not supported)`,
    );
  }
  // bun:sqlite creates the file with the process umask (0644 under the default
  // 022); the database holds secret values, so force 0600 before any write.
  // Runs after the version refusal above so a refused database stays untouched.
  if (path !== ":memory:") tightenDbFileModes(path);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec("PRAGMA busy_timeout = 5000;");
  migrateExclavesTable(db);
  migrateExclavesRotationColumns(db);
  migrateExclavesPostureColumns(db);
  migrateExclavesSudoColumns(db);
  migrateExclavesBinaryVersionColumn(db);
  migrateExclavesUpdateColumns(db);
  migrateOpsLogTable(db);
  migrateSourceKindsTable(db);
  db.exec(SCHEMA);
  // 0.10.0 PR 2: after SCHEMA so `operations`/`sudo_executions` exist on both
  // old and fresh databases; guarded by sqlite_master, so fresh databases and
  // re-runs skip it entirely.
  migrateLegacySudoRequests(db);
  // After SCHEMA so `schema_meta` and `ops_log` exist on both old and fresh
  // databases; the marker makes it a no-op on every later startup.
  purgeLegacyUpdateFetchOpsLog(db);
  migrateSecretsTable(db);
  // 0.10.8 T22: after migrateSecretsTable (the secrets table is in its current
  // shape on every path); PRAGMA-guarded, so fresh databases and re-runs skip
  // it entirely. Grandfathers legacy rows to exclave_scope='all' with an
  // explicit console warning.
  migrateSecretsExclaveScope(db);
  // 0.10.0 PR 3: after SCHEMA (so `secret_bindings` exists for the backfill)
  // and after migrateSecretsTable (so the pre-typed `type` column the
  // backfill filters on exists on every path), but before
  // migrateSecretSourcesTable so that helper never re-adds a `default_rest`
  // column behind the rename. PRAGMA-guarded, so fresh databases and re-runs
  // skip it entirely.
  migrateSecretsRestToBrowser(db);
  // 0.10.12 (SSOT-01): after every migration above has brought `secrets` to
  // its current column shape; rebuilds the table so its column DEFAULTS match
  // the fail-closed protocol/DTO policy on databases created by older builds.
  // Existing rows keep their stored policy flags untouched.
  migrateSecretsPolicyDefaults(db);
  migrateSecretSourcesTable(db);
  migrateSecretBindingsTable(db);
  // 0.10.9 T23: after EVERY schema migration above (the legacy payload moves
  // in migrateSecretsTable land in `secret_values` as plaintext and are
  // picked up here) and before the version stamp. Fail-closed: a missing or
  // wrong KEK aborts the open with the file closed and untouched (the
  // migration is one transaction, so a failure rolls back cleanly).
  const secretKeyRing = options.secretKeyRing ?? null;
  let encryption: SecretEncryptionMigrationResult;
  try {
    migrateSecretValueSummaryColumns(db);
    encryption = migrateSecretEncryptionAtRest(db, secretKeyRing);
  } catch (error) {
    db.close();
    throw error;
  }
  registerSecretKeyRing(db, secretKeyRing);
  if (encryption.encryptedNow > 0) {
    console.log(
      `[muzzle-server] encrypted ${encryption.encryptedNow} secret row(s) at rest ` +
        `(envelope encryption; KEK from MUZZLE_MASTER_KEY/MUZZLE_MASTER_KEY_FILE)`,
    );
  }
  if (
    secretKeyRing === null &&
    encryption.plaintextValues + encryption.plaintextSources > 0 &&
    path !== ":memory:"
  ) {
    // Backward compatibility for pre-0.10.9 installs: plaintext rows keep
    // working, but the operator must hear about it loudly. (:memory: databases
    // are ephemeral — the warning would be noise for every test.)
    console.warn(
      `[muzzle-server] WARNING: ${encryption.plaintextValues} secret value(s) and ` +
        `${encryption.plaintextSources} source config(s) in ${path} are stored UNENCRYPTED ` +
        `(no master key configured). Anyone who obtains the database file or an old backup ` +
        `can read them. Set MUZZLE_MASTER_KEY (32 bytes as 64 hex chars or base64/base64url) ` +
        `or MUZZLE_MASTER_KEY_FILE (path to a 0600 keyfile) and restart: existing rows are ` +
        `re-encrypted at startup. See docs/design/secret-encryption-at-rest.md.`,
    );
  }
  // OR REPLACE (not OR IGNORE): a v1 -> v2 upgrade must UPDATE the stamped
  // version, not keep the stale '1' next to a version-2 user_version.
  db.exec(
    `INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('version', '${DB_SCHEMA_VERSION}');`,
  );
  // Stamp databases this build migrated up (or created fresh) so a future
  // binary can refuse a downgrade instead of guessing from column shape.
  if (currentVersion < DB_SCHEMA_VERSION) {
    db.exec(`PRAGMA user_version = ${DB_SCHEMA_VERSION}`);
  }
  // The WAL sidecars only exist once the journal mode and the migrations above
  // have written; tighten them now that they are on disk.
  if (path !== ":memory:") tightenDbFileModes(path);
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
