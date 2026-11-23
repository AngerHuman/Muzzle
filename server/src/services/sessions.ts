import type { Database } from "bun:sqlite";
import type { SessionRecord } from "../types";

export interface SessionRow {
  id: string;
  client_id: string;
  connected_at: string;
  disconnected_at: string | null;
  last_heartbeat_at: string;
  remote_addr: string | null;
  user_agent: string | null;
  close_reason: string | null;
  client_name: string;
}

export interface NewSession {
  clientId: string;
  remoteAddr: string | null;
  userAgent: string | null;
}

export interface SessionFilter {
  clientId?: string;
  active?: boolean;
  limit?: number;
}

const SESSION_SELECT = `
  SELECT s.id, s.client_id, s.connected_at, s.disconnected_at, s.last_heartbeat_at,
         s.remote_addr, s.user_agent, s.close_reason, c.name AS client_name
  FROM sessions s
  JOIN clients c ON c.id = s.client_id
`;

export function toSessionRecord(row: SessionRow): SessionRecord {
  const connectedMs = Date.parse(row.connected_at);
  const disconnectedMs = row.disconnected_at ? Date.parse(row.disconnected_at) : Number.NaN;
  const durationSeconds =
    Number.isNaN(connectedMs) || Number.isNaN(disconnectedMs)
      ? null
      : Math.max(0, Math.round((disconnectedMs - connectedMs) / 1000));

  return {
    id: row.id,
    clientId: row.client_id,
    clientName: row.client_name,
    connectedAt: row.connected_at,
    disconnectedAt: row.disconnected_at,
    lastHeartbeatAt: row.last_heartbeat_at,
    remoteAddr: row.remote_addr,
    userAgent: row.user_agent,
    closeReason: row.close_reason,
    durationSeconds,
  };
}

export function createSession(db: Database, session: NewSession): SessionRow {
  const now = new Date().toISOString();
  const id = crypto.randomUUID();

  db.query(
    `INSERT INTO sessions
      (id, client_id, connected_at, disconnected_at, last_heartbeat_at, remote_addr,
       user_agent, close_reason)
     VALUES (?, ?, ?, NULL, ?, ?, ?, NULL)`,
  ).run(id, session.clientId, now, now, session.remoteAddr, session.userAgent);

  const row = getSessionRow(db, id);
  if (!row) throw new Error("Session row disappeared after insert");
  return row;
}

export function getSessionRow(db: Database, id: string): SessionRow | undefined {
  return (db.query(`${SESSION_SELECT} WHERE s.id = ?`).get(id) as SessionRow | null) ?? undefined;
}

export function listSessions(db: Database, filter: SessionFilter = {}): SessionRecord[] {
  const where: string[] = [];
  const values: Array<string | number> = [];

  if (filter.clientId !== undefined) {
    where.push("s.client_id = ?");
    values.push(filter.clientId);
  }
  if (filter.active !== undefined) {
    where.push(filter.active ? "s.disconnected_at IS NULL" : "s.disconnected_at IS NOT NULL");
  }

  const requested = filter.limit ?? 100;
  const limit = Math.min(Math.max(Number.isFinite(requested) ? requested : 100, 1), 1_000);
  const sql = `${SESSION_SELECT} ${where.length > 0 ? `WHERE ${where.join(" AND ")}` : ""}
    ORDER BY s.connected_at DESC LIMIT ?`;
  values.push(limit);

  return (db.query(sql).all(...values) as SessionRow[]).map(toSessionRecord);
}

export function touchSession(db: Database, id: string, now = new Date().toISOString()): void {
  db.query(
    "UPDATE sessions SET last_heartbeat_at = ? WHERE id = ? AND disconnected_at IS NULL",
  ).run(now, id);
}

export function closeSession(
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

export function closeAllOpenSessions(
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

export function countSessions(db: Database, activeOnly = false): number {
  const sql = activeOnly
    ? "SELECT COUNT(*) AS count FROM sessions WHERE disconnected_at IS NULL"
    : "SELECT COUNT(*) AS count FROM sessions";
  const row = db.query(sql).get() as { count: number } | null;
  return row?.count ?? 0;
}
