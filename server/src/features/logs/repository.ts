import type { Database } from "bun:sqlite";
import type { NewOpLog, OpLogFilter, OpLogRecord, OpLogRow } from "./types";

/** The log is a ring buffer: only the newest entries are kept. */
export const OPS_LOG_LIMIT = 1000;

const OPS_LOG_SELECT = `
  SELECT l.id, l.ts, l.exclave_id, l.session_id, l.method, l.params, l.status,
         l.error_code, l.duration_ms, c.name AS exclave_name
  FROM ops_log l
  LEFT JOIN exclaves c ON c.id = l.exclave_id
`;

export function insertOpLog(db: Database, entry: NewOpLog): OpLogRecord {
  db.query(
    `INSERT INTO ops_log
      (ts, exclave_id, session_id, method, params, status, error_code, duration_ms)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    entry.ts,
    entry.exclaveId,
    entry.sessionId ?? null,
    entry.method ?? null,
    entry.params ?? null,
    entry.status,
    entry.errorCode ?? null,
    entry.durationMs ?? 0,
  );

  // Ring-buffer prune: drop everything outside the newest OPS_LOG_LIMIT rows.
  db.query(
    `DELETE FROM ops_log
     WHERE id NOT IN (SELECT id FROM ops_log ORDER BY id DESC LIMIT ?)`,
  ).run(OPS_LOG_LIMIT);

  const row = db
    .query(`${OPS_LOG_SELECT} WHERE l.id = last_insert_rowid()`)
    .get() as OpLogRow | null;
  if (!row) throw new Error("ops_log row disappeared after insert");
  return toOpLogRecord(row);
}

export function listOpLogs(db: Database, filter: OpLogFilter = {}): OpLogRecord[] {
  const where: string[] = [];
  const values: Array<string | number> = [];

  if (filter.exclaveId !== undefined) {
    where.push("l.exclave_id = ?");
    values.push(filter.exclaveId);
  }
  if (filter.method !== undefined) {
    where.push("l.method = ?");
    values.push(filter.method);
  }
  if (filter.status !== undefined) {
    where.push("l.status = ?");
    values.push(filter.status);
  }

  const limit = filter.limit ?? 200;
  const sql = `${OPS_LOG_SELECT} ${where.length > 0 ? `WHERE ${where.join(" AND ")}` : ""}
    ORDER BY l.id DESC LIMIT ?`;
  values.push(limit);

  return (db.query(sql).all(...values) as OpLogRow[]).map(toOpLogRecord);
}

export function toOpLogRecord(row: OpLogRow): OpLogRecord {
  return {
    id: row.id,
    ts: row.ts,
    exclaveId: row.exclave_id,
    exclaveName: row.exclave_name,
    sessionId: row.session_id,
    method: row.method,
    params: parseParams(row.params),
    status: row.status,
    errorCode: row.error_code,
    durationMs: row.duration_ms,
  };
}

function parseParams(raw: string | null): Record<string, unknown> | null {
  if (raw === null) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}
