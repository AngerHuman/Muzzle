import { Database, SQLiteError } from "bun:sqlite";
import { chmodSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

/**
 * The one-shot guarantee of the sudo gate, persisted: every `exec` spends its
 * grant's `jti` here *before* the process starts, so a replayed envelope is
 * denied even across an executor restart. The table is write-only by design —
 * nothing ever reads a row back — so WAL plus `synchronous = FULL` buys one
 * thing: a replay must not survive a crash between the INSERT and the spawn.
 *
 * Rows are kept 300 s past their `exp` before pruning (the grant outlives its
 * own expiry by the clock-skew window, and pruning early would re-admit a
 * jti whose grace period has not elapsed).
 */

/** Retention margin: `exp` plus 300 s before a jti row becomes prunable. */
const PRUNE_MARGIN_SEC = 300;

/** Exactly the plan's §4.1 schema: one row per spent jti, indexed by exp. */
const SCHEMA = `
  CREATE TABLE IF NOT EXISTS used_jti (
    jti TEXT PRIMARY KEY,
    exp INTEGER NOT NULL,
    used_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_used_jti_exp ON used_jti(exp);
`;

/** The result of spending a jti: first use, or a replay of a spent one. */
export type JtiClaim = { ok: true } | { ok: false; reason: "replayed" };

/**
 * The bun:sqlite primary-key violation: `used_jti.jti` is the PK, so a
 * replayed grant surfaces as `SQLITE_CONSTRAINT_PRIMARYKEY` (errno 1555) at
 * the INSERT, never as a pre-checked read. Same shape as the sudo service.
 */
function isPrimaryKeyViolation(error: unknown): boolean {
  return (
    error instanceof SQLiteError &&
    (error.code === "SQLITE_CONSTRAINT_PRIMARYKEY" || error.errno === 1555)
  );
}

/** The `used_jti` store for one `jtiDbPath`; the server owns its lifecycle. */
export class JtiStore {
  private constructor(private readonly db: Database) {}

  /**
   * Opens (creating when needed) the store: `mkdir -p` the parent at `0700`
   * (the umask only masks bits inside it, and outside systemd's `ProtectHome`
   * a mode-less mkdir would land 0755), apply the schema, pin the file and
   * its WAL sidecars to `0600` (the write modes are umask-masked, so the
   * chmod is what makes it exact) and prune on open — a restart must not
   * carry stale jtis into the new session.
   */
  static open(path: string): JtiStore {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    const db = new Database(path, { create: true });
    db.exec("PRAGMA journal_mode = WAL;");
    db.exec("PRAGMA synchronous = FULL;");
    db.exec(SCHEMA);
    chmodSync(path, 0o600);
    // `-wal`/`-shm` are created by SQLite with umask-masked modes; pin them
    // like the database itself. A checkpointed store may lack either one —
    // ENOENT there is fine (F18).
    for (const suffix of ["-wal", "-shm"]) {
      try {
        chmodSync(`${path}${suffix}`, 0o600);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
    }
    const store = new JtiStore(db);
    store.prune(Date.now());
    return store;
  }

  /**
   * Spends one jti atomically before the spawn. `expSec` is the grant's
   * expiry (for pruning); `nowMs` is the caller's clock for `used_at` — the
   * store never reads its own clock except in `open`'s prune.
   */
  claim(jti: string, expSec: number, nowMs: number): JtiClaim {
    try {
      this.db
        .query("INSERT INTO used_jti (jti, exp, used_at) VALUES (?, ?, ?)")
        .run(jti, expSec, nowMs);
      return { ok: true };
    } catch (error) {
      if (isPrimaryKeyViolation(error)) return { ok: false, reason: "replayed" };
      throw error;
    }
  }

  /**
   * Deletes jtis whose expiry plus the retention margin is past; returns the
   * number of rows removed. The server calls this once every 5 minutes (and
   * once on open); the predicate is strict `<` so a row exactly at the cutoff
   * survives one more cycle.
   */
  prune(nowMs: number): number {
    const cutoffSec = Math.floor(nowMs / 1000) - PRUNE_MARGIN_SEC;
    return this.db.query("DELETE FROM used_jti WHERE exp < ?").run(cutoffSec).changes;
  }

  close(): void {
    this.db.close();
  }
}
