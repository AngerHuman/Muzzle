import type { Database } from "bun:sqlite";

export interface AdminSessionRow {
  token_hash: string;
  user_name: string;
  role: string;
  created_at: string;
  expires_at: string;
}

export function insertAdminSession(db: Database, row: AdminSessionRow): void {
  db.query(
    `INSERT INTO admin_sessions (token_hash, user_name, role, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?)`,
  ).run(row.token_hash, row.user_name, row.role, row.created_at, row.expires_at);
}

export function findAdminSession(db: Database, tokenHash: string): AdminSessionRow | undefined {
  return (
    (db
      .query(
        `SELECT token_hash, user_name, role, created_at, expires_at
         FROM admin_sessions WHERE token_hash = ?`,
      )
      .get(tokenHash) as AdminSessionRow | null) ?? undefined
  );
}

export function deleteAdminSession(db: Database, tokenHash: string): void {
  db.query("DELETE FROM admin_sessions WHERE token_hash = ?").run(tokenHash);
}

export function deleteExpiredAdminSessions(db: Database, now: string): void {
  db.query("DELETE FROM admin_sessions WHERE expires_at <= ?").run(now);
}
