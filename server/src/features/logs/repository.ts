import type { Database } from "bun:sqlite";
import type { NewOpLog, OpLogFilter, OpLogRecord, OpLogRow } from "./types";

/**
 * Rolling window: only the newest entries are kept. This is a "recent ops" view,
 * not an archive — at the default `MUZZLE_OPS_LIMIT` (20 ops / 10 s per exclave)
 * 1000 rows is about 8 minutes for a single exclave, less with several connected.
 */
export const OPS_LOG_LIMIT = 1000;

/** Stored cap for one `params` blob; longer payloads keep their head + a marker. */
export const OPS_PARAMS_BYTES = 4_096;

/** Marker key added to `params` when the payload did not fit into `OPS_PARAMS_BYTES`. */
export const PARAMS_TRUNCATION_KEY = "__truncated__";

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
  const params = entry.params ? capParams(entry.params) : null;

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
    entry.method ?? null,
    params?.text ?? null,
    params?.truncated ? 1 : 0,
    entry.status,
    entry.errorCode ?? null,
    entry.delivered === false ? 0 : 1,
    entry.durationMs ?? 0,
  );

  // Rolling-window prune: keep the newest OPS_LOG_LIMIT rows. The cutoff id comes
  // from a rowid scan with an offset, so the delete is a range delete; no-op while
  // the window is not full.
  db.query(
    `DELETE FROM ops_log
     WHERE id <= (SELECT id FROM ops_log ORDER BY id DESC LIMIT 1 OFFSET ?)`,
  ).run(OPS_LOG_LIMIT);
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
    params: parseParams(row.params),
    paramsTruncated: row.params_truncated === 1,
    status: row.status,
    errorCode: row.error_code,
    delivered: row.delivered === 1,
    durationMs: row.duration_ms,
  };
}

/**
 * Serializes `params` for storage, keeping at most `OPS_PARAMS_BYTES` bytes.
 * Entries that fit are kept whole; the first one that does not is stored as a
 * clipped preview of itself, and `PARAMS_TRUNCATION_KEY` marks the blob.
 */
export function capParams(params: Record<string, unknown>): {
  text: string;
  truncated: boolean;
} {
  const full = JSON.stringify(params);
  if (full.length <= OPS_PARAMS_BYTES) return { text: full, truncated: false };

  const budget = OPS_PARAMS_BYTES - (PARAMS_TRUNCATION_KEY.length + 20);
  const kept: Record<string, unknown> = {};
  let used = 2;
  let truncated = false;

  for (const [key, value] of Object.entries(params)) {
    const entry = JSON.stringify({ [key]: value });
    if (used + entry.length + 1 <= budget) {
      kept[key] = value;
      used += entry.length + 1;
      continue;
    }
    truncated = true;
    // Keep a preview of the value that did not fit rather than dropping it whole.
    const remaining = budget - used - (key.length + 6);
    if (remaining > 32) {
      const preview = JSON.stringify(value);
      if (preview) kept[key] = `${preview.slice(0, remaining)}…`;
    }
    break;
  }

  kept[PARAMS_TRUNCATION_KEY] = true;
  return { text: JSON.stringify(kept), truncated };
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
