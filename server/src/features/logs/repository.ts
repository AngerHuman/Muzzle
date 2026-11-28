import type { Database } from "bun:sqlite";
import type { NewOpLog, OpLogFilter, OpLogRecord, OpLogRow } from "./types";

/**
 * Rolling window: only the newest entries are kept. This is a "recent ops" view,
 * not an archive — at the default `MUZZLE_OPS_LIMIT` (20 ops / 10 s per exclave)
 * 1000 rows is about 8 minutes for a single exclave, less with several connected.
 */
export const OPS_LOG_LIMIT = 1000;

/** Stored cap for one `params` blob, in bytes: longer payloads keep their head. */
export const OPS_PARAMS_BYTES = 4_096;

/** `method` arrives as agent text; a 100 KB one would ride every admin poll. */
export const OPS_METHOD_CHARS = 64;

const OPS_LOG_SELECT = `
  SELECT l.id, l.ts, l.exclave_id, l.session_id, l.op_id, l.method, l.params,
         l.params_truncated, l.status, l.error_code, l.delivered, l.duration_ms,
         c.name AS exclave_name
  FROM ops_log l
  LEFT JOIN exclaves c ON c.id = l.exclave_id
`;

/**
 * Inserts one op record and prunes the window. Deliberately returns nothing and
 * never reads back: this runs on every dispatched op frame, on the hot path.
 */
export function insertOpLog(db: Database, entry: NewOpLog): void {
  const params = capParams(entry.params);
  const method = entry.method ?? null;

  db.query(
    `INSERT INTO ops_log
      (ts, exclave_id, session_id, op_id, method, params, params_truncated,
       status, error_code, delivered, duration_ms)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    entry.ts,
    entry.exclaveId,
    entry.sessionId ?? null,
    entry.opId ?? null,
    method === null ? null : method.slice(0, OPS_METHOD_CHARS),
    params?.text ?? null,
    params?.truncated ? 1 : 0,
    entry.status,
    entry.errorCode ?? null,
    entry.delivered === false ? 0 : 1,
    entry.durationMs ?? 0,
  );

  // Rolling-window prune by rowid range: `id` is the rowid and ids only ever move
  // forward, so the cutoff is arithmetic — no OFFSET scan on the hot path. No-op
  // while the window is not full.
  db.query(`DELETE FROM ops_log WHERE id <= (SELECT MAX(id) FROM ops_log) - ?`).run(OPS_LOG_LIMIT);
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
    opId: row.op_id,
    method: row.method,
    params: row.params,
    paramsTruncated: row.params_truncated === 1,
    status: row.status,
    errorCode: row.error_code,
    delivered: row.delivered === 1,
    durationMs: row.duration_ms,
  };
}

/**
 * Serializes `params` for storage as text, capped to `OPS_PARAMS_BYTES` BYTES.
 *
 * Text, not a parsed object: a frame rejected as `bad_request` often carries the
 * evidence in a non-object `params`, so anything JSON-serializable is stored, and no
 * per-field walk means no field order roulette and no re-parsing on the read path.
 */
export function capParams(params: unknown): { text: string; truncated: boolean } | null {
  if (params === null || params === undefined) return null;
  const full = JSON.stringify(params);
  if (full === undefined) return null;
  if (Buffer.byteLength(full, "utf8") <= OPS_PARAMS_BYTES) return { text: full, truncated: false };
  // Byte slice, then drop a trailing partial code point so the text stays valid.
  const clipped = Buffer.from(full, "utf8").subarray(0, OPS_PARAMS_BYTES).toString("utf8");
  return { text: clipped.endsWith("\uFFFD") ? clipped.slice(0, -1) : clipped, truncated: true };
}
