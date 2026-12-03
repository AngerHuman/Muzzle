import type { Database } from "bun:sqlite";
import type { NewSession, SessionFilter, SessionRow } from "./types";

const SESSION_SELECT = `
  SELECT s.id, s.exclave_id, s.connected_at, s.disconnected_at, s.last_heartbeat_at,
         s.remote_addr, s.user_agent, s.close_reason, c.name AS exclave_name
  FROM sessions s
  JOIN exclaves c ON c.id = s.exclave_id
`;

export function insertSessionRow(
  db: Database,
  id: string,
  session: NewSession,
  now: string,
): SessionRow {
  db.query(
    `INSERT INTO sessions
      (id, exclave_id, connected_at, disconnected_at, last_heartbeat_at, remote_addr,
       user_agent, close_reason)
     VALUES (?, ?, ?, NULL, ?, ?, ?, NULL)`,
  ).run(id, session.exclaveId, now, now, session.remoteAddr, session.userAgent);

  const row = findSessionRow(db, id);
  if (!row) throw new Error("Session row disappeared after insert");
  return row;
}

export function findSessionRow(db: Database, id: string): SessionRow | undefined {
  return (db.query(`${SESSION_SELECT} WHERE s.id = ?`).get(id) as SessionRow | null) ?? undefined;
}

export function listSessionRows(db: Database, filter: SessionFilter): SessionRow[] {
  const where: string[] = [];
  const values: Array<string | number> = [];

  if (filter.exclaveId !== undefined) {
    where.push("s.exclave_id = ?");
    values.push(filter.exclaveId);
  }
  if (filter.active !== undefined) {
    where.push(filter.active ? "s.disconnected_at IS NULL" : "s.disconnected_at IS NOT NULL");
  }

  const limit = filter.limit ?? 100;
  const sql = `${SESSION_SELECT} ${where.length > 0 ? `WHERE ${where.join(" AND ")}` : ""}
    ORDER BY s.connected_at DESC LIMIT ?`;
  values.push(limit);

  return db.query(sql).all(...values) as SessionRow[];
}

export function touchSessionRow(db: Database, id: string, now: string): void {
  db.query(
    "UPDATE sessions SET last_heartbeat_at = ? WHERE id = ? AND disconnected_at IS NULL",
  ).run(now, id);
}

export function closeSessionRow(db: Database, id: string, reason: string, now: string): number {
  const result = db
    .query(
      `UPDATE sessions
       SET disconnected_at = ?, close_reason = ?
       WHERE id = ? AND disconnected_at IS NULL`,
    )
    .run(now, reason, id);
  return result.changes;
}

export function closeAllOpenSessionRows(db: Database, reason: string, now: string): number {
  const result = db
    .query(
      `UPDATE sessions SET disconnected_at = ?, close_reason = ?
       WHERE disconnected_at IS NULL`,
    )
    .run(now, reason);
  return result.changes;
}

/**
 * Closes open session rows of one exclave that have no live socket behind
 * them (a startup-reconcile leftover); the reconnect proceeds afterwards.
 */
export function closeOpenExclaveSessionRows(
  db: Database,
  exclaveId: string,
  reason: string,
  now: string,
): number {
  const result = db
    .query(
      `UPDATE sessions SET disconnected_at = ?, close_reason = ?
       WHERE exclave_id = ? AND disconnected_at IS NULL`,
    )
    .run(now, reason, exclaveId);
  return result.changes;
}

export function countSessionRows(db: Database, activeOnly: boolean): number {
  const sql = activeOnly
    ? "SELECT COUNT(*) AS count FROM sessions WHERE disconnected_at IS NULL"
    : "SELECT COUNT(*) AS count FROM sessions";
  const row = db.query(sql).get() as { count: number } | null;
  return row?.count ?? 0;
}

/** Active and total session counts in one scan instead of two COUNT queries. */
export function countSessionRowsSummary(db: Database): { active: number; total: number } {
  const row = db
    .query(
      "SELECT COUNT(*) AS total, COALESCE(SUM(disconnected_at IS NULL), 0) AS active FROM sessions",
    )
    .get() as { total: number; active: number } | null;
  return { active: row?.active ?? 0, total: row?.total ?? 0 };
}
