import { Database } from "bun:sqlite";
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DB_SCHEMA_VERSION, openDatabase } from "../server/src/core/db";
import { drainStream, OutputTail } from "./helpers/io";

/**
 * Downgrade with an ACTUAL old binary — not another schema simulation.
 *
 * Run explicitly: `bun test ./e2e/db-downgrade.e2e.ts`. The `.e2e.ts` suffix
 * keeps this file out of the default `bun test` unit suite (same convention as
 * e2e/binary.e2e.ts); CI invokes it by path because it needs its own worktree
 * and install.
 *
 * Pinned old release and expected result, fixed up front per the ticket:
 *
 * - OLD_TAG / OLD_COMMIT pin the previous release, v0.9.13. Verified with
 *   `git show v0.9.13:server/src/core/db.ts` and
 *   `git diff v0.9.13 -- server/src/core/db.ts` (empty diff at the time of
 *   pinning): the previous release's schema code was byte-identical to this
 *   tree's, so the old binary CANNOT emit an explicit refusal against a
 *   current-schema database — there is no schema divergence for it to refuse
 *   on, and it never reads or writes `PRAGMA user_version`. It opens the
 *   database through the supported compatibility path instead. The explicit
 *   refusal the ticket prefers is therefore unattainable with this tag; the
 *   supported guard now lives in THIS build (`DB_SCHEMA_VERSION` in
 *   server/src/core/db.ts) and is proven by the future-stamp refusal test
 *   below, while these v0.9.13 tests remain the actual old-binary
 *   compatibility proof.
 * - EXPECTED_OLD_VERSION / the assertions below pin the expected result: the
 *   old server starts against a copy of a current-schema database, serves
 *   /api/health and the authenticated secrets read path, exits 0 on SIGTERM,
 *   and leaves the database unchanged — the health-only run leaves the file
 *   byte-identical (sha256), and the read-path run leaves the schema and every
 *   fixture table's rows identical. An authenticated login legitimately
 *   inserts an admin_sessions row (normal server operation, not a migration),
 *   so that one table is excluded from the row comparison; the schema
 *   comparison still covers it.
 * - If the launcher ever exits before printing its readiness line, startServer
 *   fails with the exact exit code and stderr — that is where an explicit
 *   refusal from a future, schema-diverged old binary would surface.
 *
 * Known hazard, documented rather than asserted: one release further back,
 * v0.9.12's migrateOpsLogTable does not recognize the 0.9.13 ops_log layout
 * (the extra `traffic_tag` column) and falls through to `DROP TABLE ops_log` —
 * a silent, destructive downgrade. Pinning that destruction as expected
 * behavior would enshrine data loss in a green test, so it is reported for a
 * supported guard instead of being asserted here.
 */

const OLD_TAG = "v0.9.13";
const OLD_COMMIT = "6854b76ed66cb9961bd849f3f048dfaa20305e7f";
/** Must equal the pinned tag's root version.txt; verified in beforeAll. */
const EXPECTED_OLD_VERSION = "0.9.13";
/**
 * A schema stamp far above DB_SCHEMA_VERSION, the state a newer binary would
 * leave behind. The refusal test below pins the exact stable message against
 * this value.
 */
const FUTURE_SCHEMA_VERSION = 999;

const STARTUP_TIMEOUT_MS = 60_000;
const HOOK_TIMEOUT_MS = 300_000;
const TEST_TIMEOUT_MS = 120_000;

const REPO_ROOT = join(import.meta.dir, "..");
const CURRENT_LAUNCHER = join(import.meta.dir, "helpers", "launch-server.ts");
/** Build cache for the old binary; intentionally kept between runs. */
const OLD_WORKTREE = join(tmpdir(), `muzzle-db-downgrade-${OLD_TAG}`);
const OLD_INSTALL_MARKER = `${OLD_WORKTREE}.install-ok`;
const OLD_LAUNCHER = join(OLD_WORKTREE, "e2e", "helpers", "launch-server.ts");

/** Tables a legitimate authenticated login writes to; excluded from row comparisons. */
const LOGIN_WRITTEN_TABLES = ["admin_sessions"];

function git(cwd: string, args: string[]): string {
  const proc = Bun.spawnSync(["git", ...args], { cwd, stdout: "pipe", stderr: "pipe" });
  if (proc.exitCode !== 0) {
    throw new Error(
      `git ${args.join(" ")} failed (exit ${proc.exitCode}): ${proc.stderr.toString()}`,
    );
  }
  return proc.stdout.toString().trim();
}

/**
 * Checks out the pinned old tag into a temporary worktree under tmpdir and
 * installs its dependencies there, so the old server runs from the OLD tree's
 * own sources (workspace links resolve inside the old worktree, never against
 * this tree). The result is cached: repeated runs skip straight to the tests.
 */
function ensureOldWorktree(): void {
  let head = "";
  if (existsSync(OLD_WORKTREE)) {
    try {
      head = git(OLD_WORKTREE, ["rev-parse", "HEAD"]);
    } catch {
      head = "";
    }
  }
  const markerOk =
    existsSync(OLD_INSTALL_MARKER) &&
    readFileSync(OLD_INSTALL_MARKER, "utf8").trim() === OLD_COMMIT;
  if (head === OLD_COMMIT && markerOk && existsSync(OLD_LAUNCHER)) return;

  // Stale or missing cache: drop any stale registration, then re-create.
  try {
    git(REPO_ROOT, ["worktree", "remove", "--force", OLD_WORKTREE]);
  } catch {
    // Not registered (or already gone) — the rm below handles the directory.
  }
  rmSync(OLD_WORKTREE, { recursive: true, force: true });
  rmSync(OLD_INSTALL_MARKER, { force: true });
  git(REPO_ROOT, ["worktree", "prune"]);
  git(REPO_ROOT, ["worktree", "add", "--detach", OLD_WORKTREE, OLD_TAG]);
  const actual = git(OLD_WORKTREE, ["rev-parse", "HEAD"]);
  if (actual !== OLD_COMMIT) {
    throw new Error(`old worktree HEAD is ${actual}, expected the pinned ${OLD_COMMIT}`);
  }
  const install = Bun.spawnSync(["bun", "install"], {
    cwd: OLD_WORKTREE,
    stdout: "pipe",
    stderr: "pipe",
  });
  if (install.exitCode !== 0) {
    throw new Error(
      `bun install in the old worktree failed (exit ${install.exitCode}): ${install.stderr.toString()}`,
    );
  }
  if (!existsSync(OLD_LAUNCHER)) {
    throw new Error(`the pinned tag ${OLD_TAG} has no e2e/helpers/launch-server.ts`);
  }
  writeFileSync(OLD_INSTALL_MARKER, `${OLD_COMMIT}\n`);
}

function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

interface DbSnapshot {
  schema: unknown[];
  rows: Record<string, unknown[]>;
}

/**
 * Full schema (sqlite_master) plus every row of every table, in a deterministic
 * order. Read-only: taking a snapshot never writes to the database file.
 */
function snapshotDb(path: string, excludeTables: readonly string[] = []): DbSnapshot {
  const db = new Database(path, { readonly: true });
  try {
    const schema = db
      .query("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name")
      .all();
    const tables = (schema as { type: string; name: string }[])
      .filter(
        (object) =>
          object.type === "table" &&
          !object.name.startsWith("sqlite_") &&
          !excludeTables.includes(object.name),
      )
      .map((object) => object.name);
    const rows: Record<string, unknown[]> = {};
    for (const table of tables) {
      rows[table] = db.query(`SELECT * FROM "${table}" ORDER BY 1`).all();
    }
    return { schema, rows };
  } finally {
    db.close();
  }
}

/**
 * Creates a CURRENT-schema database with the real openDatabase plus
 * representative rows: an exclave, a closed session (open sessions would be
 * reconciled at startup by design), a typed secret with its value row, an
 * ops_log row carrying the 0.9.13 `traffic_tag` column, and a denied
 * sudo_requests audit row. The WAL is checkpointed before close so the file
 * copy below is complete on its own.
 */
function createCurrentSchemaFixture(path: string): void {
  const now = new Date().toISOString();
  const db = openDatabase(path);
  try {
    db.query(
      "INSERT INTO exclaves (id, name, token_hash, token_prefix, base_url, target, created_at) " +
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
    ).run(
      "ex_fixture",
      "fixture-laptop",
      "hash-fixture",
      "ag_fixture",
      "http://host:8081",
      "bun-linux-x64",
      now,
    );
    db.query(
      "INSERT INTO sessions (id, exclave_id, connected_at, disconnected_at, last_heartbeat_at, close_reason) " +
        "VALUES (?, ?, ?, ?, ?, ?)",
    ).run("s_fixture", "ex_fixture", now, now, now, "fixture");
    db.query(
      "INSERT INTO secrets (id, key, type, plain, inject, rest, allowed_domains, allowed_bins, note, created_at, updated_at) " +
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    ).run("sec_fixture", "fixture_key", "text", 1, 0, 0, "[]", "[]", "fixture note", now, now);
    db.query("INSERT INTO secret_values (secret_id, data, updated_at) VALUES (?, ?, ?)").run(
      "sec_fixture",
      JSON.stringify({ type: "text", value: "fixture-value" }),
      now,
    );
    db.query(
      "INSERT INTO ops_log (ts, exclave_id, session_id, method, params, status, duration_ms, source_id, traffic_tag) " +
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    ).run(
      now,
      "ex_fixture",
      "s_fixture",
      "secrets.get",
      '{"key":"fixture_key"}',
      "ok",
      3,
      null,
      "harness",
    );
    db.query(
      "INSERT INTO sudo_requests (id, exclave_id, host_id, caller_uid, command, exec_path, binary_sha256, cwd, reason, status, timeout_ms, created_at) " +
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    ).run(
      "sr_fixture",
      "ex_fixture",
      "host-1",
      1000,
      "cat /etc/shadow",
      "/usr/bin/cat",
      "sha256-fixture",
      "/root",
      "fixture reason",
      "denied",
      30_000,
      now,
    );
    db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  } finally {
    db.close();
  }
}

type ServerProcess = Bun.Subprocess<"ignore", "pipe", "pipe">;

const children = new Set<ServerProcess>();

process.on("exit", () => {
  for (const child of children) child.kill("SIGKILL");
});

interface RunningServer {
  readonly baseUrl: string;
  stop(): Promise<number>;
}

/** The launcher environment, shared by the readiness wait and the refusal test. */
function launcherEnv(dbPath: string, password: string, home: string): Record<string, string> {
  return {
    PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
    HOME: home,
    E2E_DB_PATH: dbPath,
    E2E_ARTIFACT_DIR: join(home, "artifacts"),
    E2E_STATIC_DIR: join(home, "static"),
    E2E_PASSWORD: password,
    E2E_PORT: "0",
    E2E_EXCLAVE_TCP_PORT: "0",
  };
}

/**
 * Spawns a server tree's own e2e launcher against the given database and waits
 * for its explicit readiness line. A launcher that refuses the database exits
 * non-zero before that line; the thrown error carries the exact exit code and
 * stderr, which is where an explicit refusal message would surface.
 */
async function startServer(
  launcher: string,
  dbPath: string,
  password: string,
  home: string,
): Promise<RunningServer> {
  const proc = Bun.spawn([process.execPath, launcher], {
    env: launcherEnv(dbPath, password, home),
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  });
  children.add(proc);
  const stdout = new OutputTail();
  const stderr = new OutputTail();
  void drainStream(proc.stdout, (text) => stdout.push(text));
  void drainStream(proc.stderr, (text) => stderr.push(text));

  const deadline = Date.now() + STARTUP_TIMEOUT_MS;
  let port = 0;
  while (Date.now() < deadline) {
    const match = /MUZZLE_E2E_PORT=(\d+)/.exec(stdout.text());
    if (match) {
      port = Number(match[1]);
      break;
    }
    if (proc.exitCode !== null) {
      children.delete(proc);
      throw new Error(
        `launcher exited with code ${proc.exitCode} before readiness. stderr: ${stderr.text()}`,
      );
    }
    await Bun.sleep(25);
  }
  if (port === 0) {
    proc.kill("SIGKILL");
    children.delete(proc);
    throw new Error(
      `no MUZZLE_E2E_PORT line within ${STARTUP_TIMEOUT_MS}ms. stderr: ${stderr.text()}`,
    );
  }

  return {
    baseUrl: `http://127.0.0.1:${port}`,
    async stop(): Promise<number> {
      proc.kill("SIGTERM");
      await proc.exited;
      children.delete(proc);
      return proc.exitCode ?? -1;
    },
  };
}

async function login(baseUrl: string, password: string): Promise<string> {
  const response = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ password }),
  });
  expect(response.status).toBe(200);
  const body = (await response.json()) as { token?: string };
  if (!body.token) throw new Error("login returned no token");
  return body.token;
}

async function healthVersion(baseUrl: string): Promise<string> {
  const response = await fetch(`${baseUrl}/api/health`);
  expect(response.status).toBe(200);
  const body = (await response.json()) as { ok?: boolean; version?: string };
  expect(body.ok).toBe(true);
  if (!body.version) throw new Error("health response carries no version");
  return body.version;
}

async function listSecretKeys(baseUrl: string, token: string): Promise<string[]> {
  const response = await fetch(`${baseUrl}/api/secrets`, {
    headers: { authorization: `Bearer ${token}` },
  });
  expect(response.status).toBe(200);
  const secrets = (await response.json()) as { key?: string }[];
  return secrets.map((secret) => secret.key ?? "");
}

let dir: string;
let fixturePath: string;
let copyPath: string;
let password: string;
let fixtureShaBefore: string;
let copyShaBefore: string;
let snapshotBefore: DbSnapshot;

beforeAll(
  () => {
    ensureOldWorktree();
    const oldVersion = readFileSync(join(OLD_WORKTREE, "version.txt"), "utf8").trim();
    if (oldVersion !== EXPECTED_OLD_VERSION) {
      throw new Error(
        `pinned tag ${OLD_TAG} reports version ${oldVersion}, expected ${EXPECTED_OLD_VERSION}`,
      );
    }

    dir = mkdtempSync(join(tmpdir(), "muzzle-db-downgrade-run-"));
    fixturePath = join(dir, "fixture.db");
    copyPath = join(dir, "copy.db");
    password = `downgrade-${crypto.randomUUID()}`;

    createCurrentSchemaFixture(fixturePath);
    copyFileSync(fixturePath, copyPath);
    fixtureShaBefore = sha256File(fixturePath);
    copyShaBefore = sha256File(copyPath);
    snapshotBefore = snapshotDb(copyPath);
  },
  { timeout: HOOK_TIMEOUT_MS },
);

afterAll(() => {
  for (const child of children) child.kill("SIGKILL");
  children.clear();
  if (dir) rmSync(dir, { recursive: true, force: true });
  // The old-binary worktree under tmpdir is intentionally kept as the build
  // cache for repeated runs; `git worktree prune` clears the registration if
  // tmpdir is ever wiped.
});

describe("downgrade with the actual previous-release binary", () => {
  test(
    "old binary opens a current-schema DB copy, serves health, and leaves the file byte-identical",
    async () => {
      // Re-record at test start so the test is self-contained.
      expect(sha256File(copyPath)).toBe(copyShaBefore);
      const before = snapshotDb(copyPath);

      const old = await startServer(OLD_LAUNCHER, copyPath, password, dir);
      // The version comes from the serving tree's own version.txt, so this
      // proves the OLD tree (not this one) answered.
      expect(await healthVersion(old.baseUrl)).toBe(EXPECTED_OLD_VERSION);
      expect(await old.stop()).toBe(0);

      // No destructive migration: the file is byte-identical and the full
      // schema + every row is unchanged. The read-only snapshot itself must
      // not have written anything either.
      expect(sha256File(copyPath)).toBe(copyShaBefore);
      expect(snapshotDb(copyPath)).toEqual(before);
      expect(sha256File(copyPath)).toBe(copyShaBefore);
      expect(snapshotDb(copyPath)).toEqual(snapshotBefore);
      expect(sha256File(fixturePath)).toBe(fixtureShaBefore);
    },
    TEST_TIMEOUT_MS,
  );

  test(
    "old binary serves the fixture rows through the authenticated read path without altering schema or fixture data",
    async () => {
      const before = snapshotDb(copyPath, LOGIN_WRITTEN_TABLES);

      const old = await startServer(OLD_LAUNCHER, copyPath, password, dir);
      expect(await healthVersion(old.baseUrl)).toBe(EXPECTED_OLD_VERSION);
      const token = await login(old.baseUrl, password);
      expect(await listSecretKeys(old.baseUrl, token)).toContain("fixture_key");
      expect(await old.stop()).toBe(0);

      // admin_sessions legitimately gains one row per login (normal server
      // operation, not a migration) and is excluded; the schema comparison
      // inside the snapshot still covers that table's definition.
      expect(snapshotDb(copyPath, LOGIN_WRITTEN_TABLES)).toEqual(before);
    },
    TEST_TIMEOUT_MS,
  );

  test(
    "current binary opens the same DB after the old binary ran (health + read path)",
    async () => {
      const currentVersion = readFileSync(join(REPO_ROOT, "version.txt"), "utf8").trim();

      const current = await startServer(CURRENT_LAUNCHER, copyPath, password, dir);
      expect(await healthVersion(current.baseUrl)).toBe(currentVersion);
      const token = await login(current.baseUrl, password);
      expect(await listSecretKeys(current.baseUrl, token)).toContain("fixture_key");
      expect(await current.stop()).toBe(0);
    },
    TEST_TIMEOUT_MS,
  );

  test(
    "current binary refuses a future-stamped DB with the stable message, non-zero exit, and a byte-identical file",
    async () => {
      // A copy of the current-schema fixture, stamped the way a NEWER binary
      // would leave it. The stamp is checkpointed into the main file so the
      // sha256 below covers it on its own.
      const futurePath = join(dir, "future.db");
      copyFileSync(fixturePath, futurePath);
      const stamp = new Database(futurePath);
      try {
        stamp.exec(`PRAGMA user_version = ${FUTURE_SCHEMA_VERSION}`);
        stamp.exec("PRAGMA wal_checkpoint(TRUNCATE)");
      } finally {
        stamp.close();
      }
      const shaBefore = sha256File(futurePath);
      const snapshotBeforeRefusal = snapshotDb(futurePath);

      const proc = Bun.spawn([process.execPath, CURRENT_LAUNCHER], {
        env: launcherEnv(futurePath, password, dir),
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
      });
      children.add(proc);
      const stderr = new OutputTail();
      void drainStream(proc.stderr, (text) => stderr.push(text));
      // Drain stdout as well so a chatty launcher can never block on a full pipe.
      void drainStream(proc.stdout, () => {});

      const outcome = await Promise.race([
        proc.exited.then((code) => ({ kind: "exited" as const, code })),
        Bun.sleep(STARTUP_TIMEOUT_MS).then(() => ({ kind: "timeout" as const })),
      ]);
      if (outcome.kind === "timeout") {
        proc.kill("SIGKILL");
        children.delete(proc);
        throw new Error(
          `launcher did not exit within ${STARTUP_TIMEOUT_MS}ms against a future-stamped DB`,
        );
      }
      children.delete(proc);

      // The refusal fires before readiness: non-zero exit, and the exact
      // stable message on stderr (the launcher prints the thrown error).
      expect(outcome.code).not.toBe(0);
      expect(stderr.text()).toContain(
        `Refusing to open database: schema version ${FUTURE_SCHEMA_VERSION} is newer than supported version ${DB_SCHEMA_VERSION} (downgrade not supported)`,
      );

      // The guard reads the stamp before anything that writes: the file and
      // its full schema + rows are exactly what the "newer binary" left.
      expect(sha256File(futurePath)).toBe(shaBefore);
      expect(snapshotDb(futurePath)).toEqual(snapshotBeforeRefusal);
    },
    TEST_TIMEOUT_MS,
  );
});
