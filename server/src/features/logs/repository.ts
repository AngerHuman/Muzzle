import type { Database } from "bun:sqlite";
import type { OpLogEntry, OpLogStatus } from "@muzzle/protocol";
import {
  OPS_LOG_MAX_ROWS_PER_EXCLAVE,
  OPS_LOG_RETENTION_DAYS,
  OPS_PARAMS_BYTES,
} from "@muzzle/protocol/admin";

export type { OpLogStatus };

// The ops-log storage contract is owned by @muzzle/protocol/admin (the web
// console derives its Logs-page numbers from the same constants) — re-exported
// here so the feature's existing import path keeps working.
export { OPS_LOG_MAX_ROWS_PER_EXCLAVE, OPS_LOG_RETENTION_DAYS, OPS_PARAMS_BYTES };

interface OpLogRow {
  id: number;
  ts: string;
  exclave_id: string;
  session_id: string | null;
  op_id: number | null;
  method: string | null;
  params: string | null;
  params_truncated: number;
  status: OpLogStatus;
  error_code: string | null;
  duration_ms: number;
  source_id: string | null;
  traffic_tag: string | null;
  exclave_name: string | null;
}

/** API record shape (camelCase; `params` is the stored text, not a parsed object). */
export type OpLogRecord = OpLogEntry;

export interface OpLogFilter {
  exclaveId?: string;
  method?: string;
  status?: OpLogStatus;
  /** Exclusive cursor: rows with a greater id are excluded (older pages). */
  before?: number;
  limit?: number;
}

export interface NewOpLog {
  ts: string;
  exclaveId: string;
  sessionId?: string | null;
  opId?: number | null;
  method?: string | null;
  params?: unknown;
  status: OpLogStatus;
  errorCode?: string | null;
  durationMs?: number;
  sourceId?: string | null;
  /** Harness/test tag from the peer's HELLO; null for a real agent. */
  trafficTag?: string | null;
}

const OPS_LOG_RETENTION_MS = OPS_LOG_RETENTION_DAYS * 24 * 60 * 60 * 1000;

/** `method` arrives as agent text; a 100 KB one would ride every admin poll. */
export const OPS_METHOD_CHARS = 64;

const OPS_LOG_SELECT = `
  SELECT l.id, l.ts, l.exclave_id, l.session_id, l.op_id, l.method, l.params,
         l.params_truncated, l.status, l.error_code, l.duration_ms, l.source_id,
         l.traffic_tag,
         c.name AS exclave_name
  FROM ops_log l
  LEFT JOIN exclaves c ON c.id = l.exclave_id
`;

/**
 * Deletes `ops_log` rows older than `OPS_LOG_RETENTION_DAYS` days, then trims
 * any exclave whose row count exceeds `maxRowsPerExclave`.
 */
export function pruneOpLogs(
  db: Database,
  nowMs = Date.now(),
  maxRowsPerExclave = OPS_LOG_MAX_ROWS_PER_EXCLAVE,
): number {
  const cutoff = new Date(nowMs - OPS_LOG_RETENTION_MS).toISOString();
  let deleted = db.query(`DELETE FROM ops_log WHERE ts < ?`).run(cutoff).changes;

  const overCap = db
    .query(
      `SELECT exclave_id
       FROM ops_log
       GROUP BY exclave_id
       HAVING COUNT(*) > ?`,
    )
    .all(maxRowsPerExclave) as Array<{ exclave_id: string }>;

  for (const { exclave_id: exclaveId } of overCap) {
    // 0.10.4 T12: keep the newest `maxRowsPerExclave` rows by id ORDER, not
    // by `MAX(id) - cap` arithmetic — ids are global across exclaves, so a
    // per-exclave id sequence has gaps and the subtraction deleted the wrong
    // rows (too many, or too few). The subquery names the (cap+1)-th newest
    // id; everything at or below it goes. At or under the cap the subquery
    // returns NULL and nothing is deleted.
    deleted += db
      .query(
        `DELETE FROM ops_log
         WHERE exclave_id = ?1
           AND id <= (
             SELECT id FROM ops_log
             WHERE exclave_id = ?1
             ORDER BY id DESC
             LIMIT 1 OFFSET ?2
           )`,
      )
      .run(exclaveId, maxRowsPerExclave).changes;
  }

  return deleted;
}

/**
 * Inserts one op record and returns the stored shape (join included), so the
 * hub can broadcast the exact record it persisted. Pure insert on the hot
 * path; pruning runs on startup and periodically via `pruneOpLogs`.
 */
export function insertOpLog(db: Database, entry: NewOpLog): OpLogRecord {
  const params = capParams(entry.params);
  const method = entry.method ?? null;

  const result = db
    .query(
      `INSERT INTO ops_log
      (ts, exclave_id, session_id, op_id, method, params, params_truncated,
       status, error_code, duration_ms, source_id, traffic_tag)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      entry.ts,
      entry.exclaveId,
      entry.sessionId ?? null,
      entry.opId ?? null,
      method === null ? null : method.slice(0, OPS_METHOD_CHARS),
      params?.text ?? null,
      params?.truncated ? 1 : 0,
      entry.status,
      entry.errorCode ?? null,
      entry.durationMs ?? 0,
      entry.sourceId ?? null,
      entry.trafficTag ?? null,
    );

  const id = Number(result.lastInsertRowid);
  // A concurrent prune landing between the insert and this read is vanishingly
  // rare (30-day window, ops rate-limited); fall back to the known shape so
  // the caller always gets a record.
  return (
    getOpLog(db, id) ?? {
      id,
      ts: entry.ts,
      exclaveId: entry.exclaveId,
      exclaveName: null,
      sessionId: entry.sessionId ?? null,
      opId: entry.opId ?? null,
      method: method === null ? null : method.slice(0, OPS_METHOD_CHARS),
      params: params?.text ?? null,
      paramsTruncated: params?.truncated ?? false,
      status: entry.status,
      errorCode: entry.errorCode ?? null,
      durationMs: entry.durationMs ?? 0,
      sourceId: entry.sourceId ?? null,
      trafficTag: entry.trafficTag ?? null,
    }
  );
}

export function listOpLogs(db: Database, filter: OpLogFilter = {}): OpLogRecord[] {
  const { clauses, values } = filterClauses(filter);
  const limit = filter.limit ?? 200;
  const sql = `${OPS_LOG_SELECT} ${clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : ""}
    ORDER BY l.id DESC LIMIT ?`;
  values.push(limit);

  return (db.query(sql).all(...values) as OpLogRow[]).map(toOpLogRecord);
}

/**
 * The one filter predicate shared by the REST page and the live tail: an
 * entry that would survive a REST read with the same filter must pass this
 * check, and vice versa.
 */
export function matchesLogFilter(filter: OpLogFilter, entry: OpLogRecord): boolean {
  if (filter.exclaveId !== undefined && entry.exclaveId !== filter.exclaveId) return false;
  if (filter.method !== undefined && entry.method !== filter.method) return false;
  if (filter.status !== undefined && entry.status !== filter.status) return false;
  return true;
}

/** Reads one stored record (join included); undefined when the row is gone. */
export function getOpLog(db: Database, id: number): OpLogRecord | undefined {
  const row = db.query(`${OPS_LOG_SELECT} WHERE l.id = ?`).get(id) as OpLogRow | undefined;
  return row ? toOpLogRecord(row) : undefined;
}

function filterClauses(filter: OpLogFilter): {
  clauses: string[];
  values: Array<string | number>;
} {
  const clauses: string[] = [];
  const values: Array<string | number> = [];

  if (filter.exclaveId !== undefined) {
    clauses.push("l.exclave_id = ?");
    values.push(filter.exclaveId);
  }
  if (filter.method !== undefined) {
    clauses.push("l.method = ?");
    values.push(filter.method);
  }
  if (filter.status !== undefined) {
    clauses.push("l.status = ?");
    values.push(filter.status);
  }
  if (filter.before !== undefined) {
    clauses.push("l.id < ?");
    values.push(filter.before);
  }

  return { clauses, values };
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
    durationMs: row.duration_ms,
    sourceId: row.source_id,
    trafficTag: row.traffic_tag,
  };
}

/**
 * Serializes `params` for storage as text, capped to `OPS_PARAMS_BYTES` BYTES.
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
