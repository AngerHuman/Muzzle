import { Database } from "bun:sqlite";
import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  DEFAULT_SECRET_EXCLAVE_SCOPE,
  DEFAULT_SECRET_MODES,
  secretModesFromFlags,
} from "@muzzle/protocol";
import demoData from "../fixtures/demo.json";
import { openDatabase } from "../src/core/db";
import { validateSecretCreate } from "../src/features/secrets/validation";
import { seedDemo } from "../src/seed";

/**
 * SSOT-01 (0.10.12): the fresh DDL column defaults, the demo seed and the
 * create-DTO defaults are ONE fail-closed policy — every access mode off,
 * approval required, exclave scope deny-all. These tests pin the parity so
 * the three owners cannot drift apart again, and pin the migration that
 * brings older databases' column defaults up to the same policy while
 * preserving every existing row.
 */

const dirs: string[] = [];

function tempDbPath(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-secret-policy-"));
  dirs.push(dir);
  return join(dir, "muzzle.db");
}

afterEach(() => {
  for (const dir of dirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** The policy columns of one secrets row, as stored. */
interface PolicyRow {
  plain: number;
  inject: number;
  browser: number;
  require_approval: number;
  exclave_scope: string;
}

function insertColumnlessSecret(db: Database, id: string): PolicyRow {
  // Omits every policy column: the row reads back exactly the DDL defaults.
  db.query(
    "INSERT INTO secrets (id, key, created_at, updated_at) VALUES (?, ?, '2026-01-01', '2026-01-01')",
  ).run(id, `key_${id}`);
  return db
    .query(
      "SELECT plain, inject, browser, require_approval, exclave_scope FROM secrets WHERE id = ?",
    )
    .get(id) as PolicyRow;
}

describe("fresh DDL defaults parity with the DTO policy (SSOT-01)", () => {
  test("a column-less insert reads back the fail-closed policy", () => {
    const db = openDatabase(":memory:");
    try {
      const row = insertColumnlessSecret(db, "sec_fresh");
      expect(row.plain).toBe(0);
      expect(row.inject).toBe(0);
      expect(row.browser).toBe(0);
      expect(row.require_approval).toBe(1);
      expect(row.exclave_scope).toBe(DEFAULT_SECRET_EXCLAVE_SCOPE);
    } finally {
      db.close();
    }
  });

  test("the SQLite defaults equal the create-DTO defaults and the protocol constants", () => {
    const db = openDatabase(":memory:");
    try {
      const row = insertColumnlessSecret(db, "sec_parity");
      const dto = validateSecretCreate({ key: "parity_key", value: "v" });

      // Modes: the DTO default is the protocol constant, and the stored flags
      // project to exactly the same object.
      expect(dto.modes).toEqual(DEFAULT_SECRET_MODES);
      expect(secretModesFromFlags(row.plain, row.inject, row.browser)).toEqual(dto.modes);
      // Approval: absent means true in the DTO; the column default is 1.
      expect(dto.requireApproval).toBe(true);
      expect(row.require_approval === 1).toBe(dto.requireApproval);
      // Exclave scope: deny-all in both owners.
      expect(row.exclave_scope).toBe(DEFAULT_SECRET_EXCLAVE_SCOPE);
    } finally {
      db.close();
    }
  });
});

describe("migrateSecretsPolicyDefaults (SSOT-01)", () => {
  /**
   * A database created by an older build: the secrets table carries the
   * pre-0.10.12 column defaults (inject/browser ON, approval OFF) in its
   * current column shape, one row with explicit operator-set policy values,
   * and a child secret_values row proving the foreign key survives.
   */
  function createLegacyDefaultsDatabase(path: string): void {
    const db = new Database(path, { create: true });
    db.exec(`
      CREATE TABLE secrets (
        id TEXT PRIMARY KEY,
        key TEXT NOT NULL UNIQUE,
        type TEXT NOT NULL DEFAULT 'text',
        plain INTEGER NOT NULL DEFAULT 0 CHECK (plain IN (0,1)),
        inject INTEGER NOT NULL DEFAULT 1 CHECK (inject IN (0,1)),
        browser INTEGER NOT NULL DEFAULT 1 CHECK (browser IN (0,1)),
        require_approval INTEGER NOT NULL DEFAULT 0 CHECK (require_approval IN (0,1)),
        allowed_domains TEXT NOT NULL DEFAULT '[]',
        allowed_bins TEXT NOT NULL DEFAULT '[]',
        exclave_scope TEXT NOT NULL DEFAULT 'none' CHECK (exclave_scope IN ('all','granted','none')),
        note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE secret_values (
        secret_id TEXT PRIMARY KEY REFERENCES secrets(id) ON DELETE CASCADE,
        data TEXT NOT NULL,
        presence_json TEXT NOT NULL DEFAULT '{}',
        uris_json TEXT NOT NULL DEFAULT '[]',
        updated_at TEXT NOT NULL
      );
      INSERT INTO secrets
        (id, key, type, plain, inject, browser, require_approval, exclave_scope, note, created_at, updated_at)
      VALUES
        ('sec_legacy', 'legacy_key', 'login', 1, 1, 1, 0, 'all', 'keep me', '2026-01-01', '2026-01-01');
      INSERT INTO secret_values (secret_id, data, updated_at)
      VALUES ('sec_legacy', '{"type":"login","password":"pw"}', '2026-01-01');
    `);
    db.close();
  }

  test("preserves every row value and raises the column defaults to fail-closed", () => {
    const path = tempDbPath();
    createLegacyDefaultsDatabase(path);

    const db = openDatabase(path);
    try {
      // The existing row keeps its stored policy flags EXACTLY — the migration
      // changes defaults, never data.
      const legacy = db
        .query(
          "SELECT plain, inject, browser, require_approval, exclave_scope, note FROM secrets WHERE id = 'sec_legacy'",
        )
        .get() as PolicyRow & { note: string };
      expect(legacy).toEqual({
        plain: 1,
        inject: 1,
        browser: 1,
        require_approval: 0,
        exclave_scope: "all",
        note: "keep me",
      });

      // The child row still resolves through the rebuilt parent table.
      const child = db
        .query("SELECT data FROM secret_values WHERE secret_id = 'sec_legacy'")
        .get() as { data: string };
      expect(child.data).toBe('{"type":"login","password":"pw"}');
      // Referential integrity after the rebuild: the INCOMING references from
      // every child table of `secrets` must be clean (secrets itself carries
      // no outgoing FKs, so checking it would be vacuous).
      for (const childTable of ["secret_values", "secret_bindings", "secret_exclave_grants"]) {
        expect(db.query(`PRAGMA foreign_key_check(${childTable})`).all(), childTable).toEqual([]);
      }

      // New column-less inserts now receive the fail-closed defaults.
      const fresh = insertColumnlessSecret(db, "sec_after");
      expect(fresh.plain).toBe(0);
      expect(fresh.inject).toBe(0);
      expect(fresh.browser).toBe(0);
      expect(fresh.require_approval).toBe(1);
    } finally {
      db.close();
    }
  });

  test("child references still cascade through the rebuilt secrets table", () => {
    // The strongest referential-integrity proof after a table rebuild: the
    // ON DELETE CASCADE from each child table must still fire against the
    // rebuilt parent — a broken incoming reference would leave orphans.
    const path = tempDbPath();
    createLegacyDefaultsDatabase(path);

    const db = openDatabase(path);
    try {
      db.query(
        "INSERT INTO exclaves (id, name, token_hash, token_prefix, base_url, target, created_at) " +
          "VALUES ('ex_cascade', 'laptop', 'hash-1', 'ag_live_x', 'http://host:8081', '/app', '2026-01-01')",
      ).run();
      db.query(
        "INSERT INTO secret_exclave_grants (secret_id, exclave_id, created_at) " +
          "VALUES ('sec_legacy', 'ex_cascade', '2026-01-01')",
      ).run();
      expect(
        db
          .query("SELECT COUNT(*) AS n FROM secret_exclave_grants WHERE secret_id = 'sec_legacy'")
          .get(),
      ).toEqual({ n: 1 });

      db.query("DELETE FROM secrets WHERE id = 'sec_legacy'").run();

      expect(
        db.query("SELECT COUNT(*) AS n FROM secret_values WHERE secret_id = 'sec_legacy'").get(),
      ).toEqual({ n: 0 });
      expect(
        db
          .query("SELECT COUNT(*) AS n FROM secret_exclave_grants WHERE secret_id = 'sec_legacy'")
          .get(),
      ).toEqual({ n: 0 });
      for (const childTable of ["secret_values", "secret_bindings", "secret_exclave_grants"]) {
        expect(db.query(`PRAGMA foreign_key_check(${childTable})`).all(), childTable).toEqual([]);
      }
    } finally {
      db.close();
    }
  });

  test("is idempotent: a restart changes nothing and never re-flips row values", () => {
    const path = tempDbPath();
    createLegacyDefaultsDatabase(path);

    const first = openDatabase(path);
    // An operator decision made after the migration must survive reopens.
    first.query("UPDATE secrets SET require_approval = 1 WHERE id = 'sec_legacy'").run();
    first.close();

    const second = openDatabase(path);
    try {
      const legacy = second
        .query("SELECT require_approval FROM secrets WHERE id = 'sec_legacy'")
        .get() as { require_approval: number };
      expect(legacy.require_approval).toBe(1);
      const fresh = insertColumnlessSecret(second, "sec_again");
      expect(fresh.inject).toBe(0);
      expect(fresh.browser).toBe(0);
      expect(fresh.require_approval).toBe(1);
      expect(second.query("PRAGMA foreign_key_check").all()).toEqual([]);
    } finally {
      second.close();
    }
  });

  test("a fresh database skips the rebuild entirely", () => {
    const path = tempDbPath();
    const db = openDatabase(path);
    try {
      const fresh = insertColumnlessSecret(db, "sec_skip");
      expect(fresh.inject).toBe(0);
      expect(fresh.browser).toBe(0);
      expect(fresh.require_approval).toBe(1);
      // No backup table was left behind by a needless rebuild.
      const backups = db
        .query(
          "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'secrets_backup%'",
        )
        .all();
      expect(backups).toEqual([]);
    } finally {
      db.close();
    }
  });
});

describe("demo seed policy (SSOT-01)", () => {
  test("every seeded row states its policy explicitly: approval on, fixture modes", async () => {
    const db = openDatabase(":memory:");
    try {
      await seedDemo(db);
      const rows = db
        .query("SELECT key, plain, inject, browser, require_approval FROM secrets ORDER BY key")
        .all() as Array<{
        key: string;
        plain: number;
        inject: number;
        browser: number;
        require_approval: number;
      }>;
      const fixture = [...demoData.secrets].sort((a, b) => a.key.localeCompare(b.key));
      expect(rows).toHaveLength(fixture.length);
      for (const [index, row] of rows.entries()) {
        const expected = fixture[index];
        if (!expected) throw new Error(`fixture row ${index} missing`);
        expect(row.key).toBe(expected.key);
        // The fixture's mode flags are explicit demo choices...
        expect([row.plain, row.inject, row.browser]).toEqual(expected.modes);
        // ...but approval is never left to a SQLite default: it is written
        // explicitly, fail-closed, for every seeded row.
        expect(row.require_approval).toBe(1);
      }
    } finally {
      db.close();
    }
  });
});
