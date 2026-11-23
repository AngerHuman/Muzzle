import type { Database } from "bun:sqlite";
import type { NewSession, SessionFilter, SessionRow } from "./types";

const SESSION_SELECT = `
  SELECT s.id, s.enclave_id, s.connected_at, s.disconnected_at, s.last_heartbeat_at,
         s.remote_addr, s.user_agent, s.close_reason, c.name AS enclave_name
  FROM sessions s
  JOIN enclaves c ON c.id = s.enclave_id
`;

export function insertSessionRow(db: Database, id: string, session: NewSession): SessionRow {
  const now = new Date().toISOString();

  db.query(
    `INSERT INTO sessions
      (id, enclave_id, connected_at, disconnected_at, last_heartbeat_at, remote_addr,
       user_agent, close_reason)
     VALUES (?, ?, ?, NULL, ?, ?, ?, NULL)`,
  ).run(id, session.enclaveId, now, now, session.remoteAddr, session.userAgent);

  const row = getSessionRow(db, id);
  if (!row) throw new Error("Session row disappeared after insert");
  return row;
}

export function getSessionRow(db: Database, id: string): SessionRow | undefined {
  return (db.query(`${SESSION_SELECT} WHERE s.id = ?`).get(id) as SessionRow | null) ?? undefined;
}

export function listSessionRows(db: Database, filter: SessionFilter = {}): SessionRow[] {
  const where: string[] = [];
  const values: Array<string | number> = [];

  if (filter.enclaveId !== undefined) {
    where.push("s.enclave_id = ?");
    values.push(filter.enclaveId);
  }
  if (filter.active !== undefined) {
    where.push(filter.active ? "s.disconnected_at IS NULL" : "s.disconnected_at IS NOT NULL");
  }

  const requested = filter.limit ?? 100;
  const limit = Math.min(Math.max(Number.isFinite(requested) ? requested : 100, 1), 1_000);
  const sql = `${SESSION_SELECT} ${where.length > 0 ? `WHERE ${where.join(" AND ")}` : ""}
    ORDER BY s.connected_at DESC LIMIT ?`;
  values.push(limit);

  return db.query(sql).all(...values) as SessionRow[];
}

export function touchSessionRow(db: Database, id: string, now = new Date().toISOString()): void {
  db.query(
    "UPDATE sessions SET last_heartbeat_at = ? WHERE id = ? AND disconnected_at IS NULL",
  ).run(now, id);
}

export function closeSessionRow(
  db: Database,
  id: string,
  reason: string,
  now = new Date().toISOString(),
): boolean {
  const result = db
    .query(
      `UPDATE sessions
       SET disconnected_at = ?, close_reason = ?
       WHERE id = ? AND disconnected_at IS NULL`,
    )
    .run(now, reason, id);
  return result.changes > 0;
}

export function closeAllOpenSessionRows(
  db: Database,
  reason: string,
  now = new Date().toISOString(),
): number {
  const result = db
    .query(
      `UPDATE sessions SET disconnected_at = ?, close_reason = ?
       WHERE disconnected_at IS NULL`,
    )
    .run(now, reason);
  return result.changes;
}

/**
 * Closes open session rows of one enclave that have no live socket behind
 * them (a startup-reconcile leftover); the reconnect proceeds afterwards.
 */
export function closeOpenSessionRowsForEnclave(
  db: Database,
  enclaveId: string,
  reason: string,
  now = new Date().toISOString(),
): number {
  const result = db
    .query(
      `UPDATE sessions SET disconnected_at = ?, close_reason = ?
       WHERE enclave_id = ? AND disconnected_at IS NULL`,
    )
    .run(now, reason, enclaveId);
  return result.changes;
}

export function countSessionRows(db: Database, activeOnly = false): number {
  const sql = activeOnly
    ? "SELECT COUNT(*) AS count FROM sessions WHERE disconnected_at IS NULL"
    : "SELECT COUNT(*) AS count FROM sessions";
  const row = db.query(sql).get() as { count: number } | null;
  return row?.count ?? 0;
}
