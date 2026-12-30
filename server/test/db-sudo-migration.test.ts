import { Database } from "bun:sqlite";
import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDatabase } from "../src/core/db";

/**
 * 0.10.0 PR 2: the legacy `sudo_requests` → `operations` + `sudo_executions`
 * migration (server/src/core/db.ts migrateLegacySudoRequests). Guarded by
 * sqlite_master, explicit status mapping (final review C8), grant blobs never
 * carried, idempotent re-runs, fresh databases unaffected.
 */

const dirs: string[] = [];

function tempDbPath(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-sudo-migration-"));
  dirs.push(dir);
  return join(dir, "muzzle.db");
}

afterEach(() => {
  for (const dir of dirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** The pre-PR2 `sudo_requests` DDL, verbatim from the 0.9.x schema. */
const LEGACY_SUDO_REQUESTS_DDL = `
CREATE TABLE sudo_requests (
  id TEXT PRIMARY KEY,
  exclave_id TEXT NOT NULL,
  session_id TEXT,
  idempotency_key TEXT,
  host_id TEXT NOT NULL,
  caller_uid INTEGER NOT NULL CHECK (caller_uid > 0),
  profile TEXT,
  command TEXT NOT NULL,
  exec_path TEXT NOT NULL,
  binary_sha256 TEXT NOT NULL,
  args_json TEXT NOT NULL DEFAULT '[]',
  cwd TEXT NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired','revoked')),
  decision_actor TEXT,
  decided_at TEXT,
  expires_at TEXT,
  timeout_ms INTEGER NOT NULL,
  jti TEXT UNIQUE,
  grant_payload_b64 TEXT,
  grant_sig_b64 TEXT,
  grant_expires_at TEXT,
  exit_code INTEGER,
  signal TEXT,
  duration_ms INTEGER,
  stdout_bytes INTEGER,
  stderr_bytes INTEGER,
  truncated INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0,1)),
  output_sha256 TEXT,
  reported_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sudo_requests_exclave ON sudo_requests(exclave_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sudo_requests_idempotency
  ON sudo_requests(exclave_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
`;

interface LegacyRow {
  id: string;
  status: string;
  reported_at: string | null;
  idempotency_key: string | null;
  jti: string | null;
  decision_actor: string | null;
  decided_at: string | null;
  exit_code: number | null;
}

/** Builds a legacy (pre-PR2) database file with sudo_requests rows of every status. */
function createLegacyDatabase(path: string, rows: LegacyRow[]): void {
  const db = new Database(path, { create: true });
  db.exec(LEGACY_SUDO_REQUESTS_DDL);
  // A minimal secrets table in the pre-require_approval shape.
  db.exec(`
    CREATE TABLE secrets (
      id TEXT PRIMARY KEY,
      key TEXT NOT NULL UNIQUE,
      type TEXT NOT NULL DEFAULT 'text',
      plain INTEGER NOT NULL DEFAULT 0 CHECK (plain IN (0,1)),
      inject INTEGER NOT NULL DEFAULT 1 CHECK (inject IN (0,1)),
      rest INTEGER NOT NULL DEFAULT 1 CHECK (rest IN (0,1)),
      allowed_domains TEXT NOT NULL DEFAULT '[]',
      allowed_bins TEXT NOT NULL DEFAULT '[]',
      note TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `);
  const insert = db.prepare(
    `INSERT INTO sudo_requests (
       id, exclave_id, session_id, idempotency_key, host_id, caller_uid, profile,
       command, exec_path, binary_sha256, args_json, cwd, reason, status,
       decision_actor, decided_at, expires_at, timeout_ms, jti,
       grant_payload_b64, grant_sig_b64, grant_expires_at,
       exit_code, signal, duration_ms, stdout_bytes, stderr_bytes, truncated,
       output_sha256, reported_at, created_at
     ) VALUES (
       ?, 'ex_1', 's_1', ?, 'host-1', 1000, NULL,
       'ls', '/bin/ls', 'deadbeef', '["-la"]', '/', 'test',
       ?, ?, ?, NULL, 5000, ?,
       'GRANT_PAYLOAD_B64', 'GRANT_SIG_B64', '2026-01-01T01:00:00.000Z',
       ?, NULL, 12, 100, 20, 0,
       NULL, ?, '2026-01-01T00:00:00.000Z'
     )`,
  );
  for (const row of rows) {
    insert.run(
      row.id,
      row.idempotency_key,
      row.status,
      row.decision_actor,
      row.decided_at,
      row.jti,
      row.exit_code,
      row.reported_at,
    );
  }
  db.exec("PRAGMA user_version = 1");
  db.close();
}

function tableNames(db: Database): string[] {
  return (
    db.query("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[]
  ).map((row) => row.name);
}

function columns(db: Database, table: string): string[] {
  return (db.query(`PRAGMA table_info(${table})`).all() as { name: string }[]).map(
    (column) => column.name,
  );
}

const ALL_STATUS_ROWS: LegacyRow[] = [
  {
    id: "sr_pending",
    status: "pending",
    reported_at: null,
    idempotency_key: "key-pending",
    jti: null,
    decision_actor: null,
    decided_at: null,
    exit_code: null,
  },
  {
    id: "sr_approved_reported",
    status: "approved",
    reported_at: "2026-01-01T00:30:00.000Z",
    idempotency_key: "key-reported",
    jti: "jti-reported",
    decision_actor: "auto",
    decided_at: "2026-01-01T00:05:00.000Z",
    exit_code: 0,
  },
  {
    id: "sr_approved_unreported",
    status: "approved",
    reported_at: null,
    idempotency_key: "key-unreported",
    jti: "jti-unreported",
    decision_actor: "auto",
    decided_at: "2026-01-01T00:05:00.000Z",
    exit_code: null,
  },
  {
    id: "sr_denied",
    status: "denied",
    reported_at: null,
    idempotency_key: null,
    jti: null,
    decision_actor: "admin",
    decided_at: "2026-01-01T00:10:00.000Z",
    exit_code: null,
  },
  {
    id: "sr_expired",
    status: "expired",
    reported_at: null,
    idempotency_key: null,
    jti: null,
    decision_actor: null,
    decided_at: null,
    exit_code: null,
  },
  {
    id: "sr_revoked",
    status: "revoked",
    reported_at: null,
    idempotency_key: null,
    jti: null,
    decision_actor: "system",
    decided_at: "2026-01-01T00:15:00.000Z",
    exit_code: null,
  },
];

describe("legacy sudo_requests migration (0.10.0 PR 2)", () => {
  test("migrates every legacy status with the explicit mapping and drops the table", () => {
    const path = tempDbPath();
    createLegacyDatabase(path, ALL_STATUS_ROWS);

    const db = openDatabase(path);
    expect(tableNames(db)).not.toContain("sudo_requests");
    expect(tableNames(db)).toContain("sudo_executions");

    const ops = db
      .query(
        "SELECT id, status, kind, requires_approval, consumed_at, decision_actor, idempotency_key FROM operations ORDER BY id",
      )
      .all() as Array<{
      id: string;
      status: string;
      kind: string;
      requires_approval: number;
      consumed_at: string | null;
      decision_actor: string | null;
      idempotency_key: string | null;
    }>;
    const byId = new Map(ops.map((row) => [row.id, row]));

    // approved + reported_at → consumed (consumed_at = reported_at).
    expect(byId.get("sr_approved_reported")).toMatchObject({
      status: "consumed",
      kind: "sudo.exec",
      requires_approval: 0,
      consumed_at: "2026-01-01T00:30:00.000Z",
      decision_actor: "auto",
      idempotency_key: "key-reported",
    });
    // approved without reported_at → expired (never an immortal active row).
    expect(byId.get("sr_approved_unreported")?.status).toBe("expired");
    // pending → expired (a nullable expires_at must not create an active row).
    expect(byId.get("sr_pending")?.status).toBe("expired");
    // denied / expired / revoked map to themselves.
    expect(byId.get("sr_denied")?.status).toBe("denied");
    expect(byId.get("sr_expired")?.status).toBe("expired");
    expect(byId.get("sr_revoked")?.status).toBe("revoked");
    // No active rows are created by the migration.
    const active = db
      .query(
        "SELECT COUNT(*) AS count FROM operations WHERE status IN ('pending','waiting_human','ready')",
      )
      .get() as { count: number };
    expect(active.count).toBe(0);

    // The sudo_executions projection carries context + telemetry, never grants.
    const execColumns = columns(db, "sudo_executions");
    expect(execColumns).not.toContain("grant_payload_b64");
    expect(execColumns).not.toContain("grant_sig_b64");
    const execs = db
      .query(
        "SELECT operation_id, jti, exit_code, reported_at, command, args_json FROM sudo_executions ORDER BY operation_id",
      )
      .all() as Array<{
      operation_id: string;
      jti: string | null;
      exit_code: number | null;
      reported_at: string | null;
      command: string;
      args_json: string;
    }>;
    expect(execs).toHaveLength(6);
    const reported = execs.find((row) => row.operation_id === "sr_approved_reported");
    expect(reported).toMatchObject({
      jti: "jti-reported",
      exit_code: 0,
      reported_at: "2026-01-01T00:30:00.000Z",
      command: "ls",
      args_json: '["-la"]',
    });
    db.close();
  });

  test("is idempotent: re-running openDatabase changes nothing", () => {
    const path = tempDbPath();
    createLegacyDatabase(path, ALL_STATUS_ROWS);

    const first = openDatabase(path);
    const countBefore = (
      first.query("SELECT COUNT(*) AS count FROM operations").get() as { count: number }
    ).count;
    first.close();

    const second = openDatabase(path);
    expect(tableNames(second)).not.toContain("sudo_requests");
    const countAfter = (
      second.query("SELECT COUNT(*) AS count FROM operations").get() as { count: number }
    ).count;
    expect(countAfter).toBe(countBefore);
    expect(countAfter).toBe(6);
    second.close();
  });

  test("adds secrets.require_approval to a legacy database", () => {
    const path = tempDbPath();
    createLegacyDatabase(path, []);

    const db = openDatabase(path);
    expect(columns(db, "secrets")).toContain("require_approval");
    const info = db.query("PRAGMA table_info(secrets)").all() as Array<{
      name: string;
      dflt_value: string | null;
      notnull: number;
    }>;
    const column = info.find((entry) => entry.name === "require_approval");
    expect(column?.notnull).toBe(1);
    // 0.10.12 (SSOT-01): the column default is the fail-closed policy value.
    // migrateSecretsTable adds the column with the historical DEFAULT 0, then
    // migrateSecretsPolicyDefaults rebuilds the table so the default matches
    // the protocol/DTO policy (absent requireApproval means true). Existing
    // rows keep their stored values; only the column-less-insert default moves.
    expect(column?.dflt_value).toBe("1");
    db.close();
  });

  test("a fresh database has sudo_executions and require_approval but no sudo_requests", () => {
    const path = tempDbPath();
    const db = openDatabase(path);
    expect(tableNames(db)).not.toContain("sudo_requests");
    expect(tableNames(db)).toContain("sudo_executions");
    expect(tableNames(db)).toContain("operations");
    expect(columns(db, "secrets")).toContain("require_approval");
    db.close();

    // Re-opening the fresh database is a no-op.
    const again = openDatabase(path);
    expect(tableNames(again)).not.toContain("sudo_requests");
    again.close();
  });

  test("a legacy database without sudo_requests boots unchanged", () => {
    const path = tempDbPath();
    const db = new Database(path, { create: true });
    db.exec("CREATE TABLE secrets (id TEXT PRIMARY KEY, key TEXT NOT NULL UNIQUE)");
    db.exec("PRAGMA user_version = 1");
    db.close();

    const opened = openDatabase(path);
    expect(tableNames(opened)).not.toContain("sudo_requests");
    expect(tableNames(opened)).toContain("operations");
    opened.close();
  });
});
