import type { Database } from "bun:sqlite";

/**
 * Browser feature repository: every SQL statement that touches the Phase 1
 * persistent-profile tables (browser_profiles / browser_profile_secrets)
 * lives HERE (architecture rule: SQL lives only in a feature's
 * repository.ts file). The service layer (service.ts) calls these
 * functions; no other browser file may carry SQL.
 *
 * The tables hold METADATA ONLY — profile bytes (cookies, storage) live on
 * the navigator's dedicated volume, and secret VALUES never appear here:
 * browser_profile_secrets stores secret KEY names only.
 */

/** A browser_profiles row as read by the service layer. */
export interface BrowserProfileRow {
  id: string;
  exclave_id: string;
  name: string;
  created_at: number;
  last_used_at: number;
  expires_at: number;
}

/** Finds one exclave's profile by name (the UNIQUE(exclave_id, name) row). */
export function findProfileByName(
  db: Database,
  exclaveId: string,
  name: string,
): BrowserProfileRow | null {
  const row = db
    .query("SELECT * FROM browser_profiles WHERE exclave_id = ? AND name = ?")
    .get(exclaveId, name) as BrowserProfileRow | null;
  return row ?? null;
}

/** Counts an exclave's saved profiles (the per-exclave quota check). */
export function countProfilesByExclave(db: Database, exclaveId: string): number {
  const row = db
    .query("SELECT COUNT(*) AS c FROM browser_profiles WHERE exclave_id = ?")
    .get(exclaveId) as { c: number };
  return row.c;
}

/** Inserts a new profile row (first use of a name). */
export function insertProfile(db: Database, row: BrowserProfileRow): void {
  db.query(
    "INSERT INTO browser_profiles (id, exclave_id, name, created_at, last_used_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
  ).run(row.id, row.exclave_id, row.name, row.created_at, row.last_used_at, row.expires_at);
}

/** Refreshes a profile row's idle TTL (open reuse / successful save). */
export function touchProfile(db: Database, profileId: string, now: number, ttlMs: number): void {
  db.query("UPDATE browser_profiles SET last_used_at = ?, expires_at = ? WHERE id = ?").run(
    now,
    now + ttlMs,
    profileId,
  );
}

/**
 * Deletes a profile row. The browser_profile_secrets links cascade on the
 * row delete (ON DELETE CASCADE in the schema).
 */
export function deleteProfileRow(db: Database, profileId: string): void {
  db.query("DELETE FROM browser_profiles WHERE id = ?").run(profileId);
}

/** All live profile ids (the startup gc-profiles keep-list). */
export function listProfileIds(db: Database): string[] {
  const rows = db.query("SELECT id FROM browser_profiles").all() as Array<{ id: string }>;
  return rows.map((row) => row.id);
}

/** Profile ids past their idle expiry (the TTL sweep candidates). */
export function listExpiredProfileIds(db: Database, now: number): string[] {
  const rows = db.query("SELECT id FROM browser_profiles WHERE expires_at <= ?").all(now) as Array<{
    id: string;
  }>;
  return rows.map((row) => row.id);
}

/** One exclave's profiles for browser.profiles.list (name-ordered). */
export function listProfilesByExclave(db: Database, exclaveId: string): BrowserProfileRow[] {
  return db
    .query("SELECT * FROM browser_profiles WHERE exclave_id = ? ORDER BY name")
    .all(exclaveId) as BrowserProfileRow[];
}

/** Profile ids that have filled from one secret key (the secret cascade). */
export function profileIdsForSecretKey(db: Database, secretKey: string): string[] {
  const rows = db
    .query("SELECT profile_id FROM browser_profile_secrets WHERE secret_key = ?")
    .all(secretKey) as Array<{ profile_id: string }>;
  return rows.map((row) => row.profile_id);
}

/** All profile ids (the revokeAllProfiles cascade). */
export function allProfileIds(db: Database): string[] {
  return listProfileIds(db);
}

/** Profile ids belonging to one exclave (the exclave revoke/delete cascade). */
export function profileIdsByExclave(db: Database, exclaveId: string): string[] {
  const rows = db
    .query("SELECT id FROM browser_profiles WHERE exclave_id = ?")
    .all(exclaveId) as Array<{ id: string }>;
  return rows.map((row) => row.id);
}

/**
 * Records that a profile filled from a secret key (key name only, never the
 * value). INSERT OR IGNORE: the (profile_id, secret_key) pair is the
 * primary key, so repeat fills are no-ops.
 */
export function linkProfileSecret(db: Database, profileId: string, secretKey: string): void {
  db.query(
    "INSERT OR IGNORE INTO browser_profile_secrets (profile_id, secret_key) VALUES (?, ?)",
  ).run(profileId, secretKey);
}
