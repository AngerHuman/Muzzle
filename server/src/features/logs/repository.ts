import type { Database } from "bun:sqlite";
import type { OpOutcome } from "../../core/ops";

export type OpLogStatus = OpOutcome["status"];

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
  exclave_name: string | null;
}

/** API record shape (camelCase; `params` is the stored text, not a parsed object). */
export interface OpLogRecord {
  id: number;
  ts: string;
  exclaveId: string;
  exclaveName: string | null;
  sessionId: string | null;
  opId: number | null;
  method: string | null;
  params: string | null;
  paramsTruncated: boolean;
  status: OpLogStatus;
  errorCode: string | null;
  durationMs: number;
}

export interface OpLogFilter {
  exclaveId?: string;
  method?: string;
  status?: OpLogStatus;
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
}

/** Retention window: rows older than 30 days are pruned. */
export const OPS_LOG_RETENTION_DAYS = 30;
const OPS_LOG_RETENTION_MS = OPS_LOG_RETENTION_DAYS * 24 * 60 * 60 * 1000;

/**
 * Per-exclave row cap (~1 GiB at max 4 KiB params + metadata ≈ 4.3 KiB/row).
 * Enforced via index-only count + rowid range delete (no blob scans).
 */
export const OPS_LOG_MAX_ROWS_PER_EXCLAVE = 250_000;

/** Stored cap for one `params` blob, in bytes: longer payloads keep their head. */
export const OPS_PARAMS_BYTES = 4_096;

/** `method` arrives as agent text; a 100 KB one would ride every admin poll. */
export const OPS_METHOD_CHARS = 64;

const OPS_LOG_SELECT = `
  SELECT l.id, l.ts, l.exclave_id, l.session_id, l.op_id, l.method, l.params,
         l.params_truncated, l.status, l.error_code, l.duration_ms,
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
    deleted += db
      .query(
        `DELETE FROM ops_log
         WHERE exclave_id = ?1
           AND id <= (SELECT MAX(id) FROM ops_log WHERE exclave_id = ?1) - ?2`,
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
       status, error_code, duration_ms)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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

export interface OpLogPage {
  entries: OpLogRecord[];
  /** Older rows exist beyond this page (the cursor `oldestId` can go back). */
  hasMore: boolean;
}

/**
 * Newest-first page for the admin log tail: optionally bounded by
 * `before` (id strictly greater rows are excluded — the cursor is exclusive,
 * so pages never duplicate their boundary row). `hasMore` comes from fetching
 * `limit + 1`, not from an extra count query.
 */
export function listOpLogsPage(
  db: Database,
  filter: OpLogFilter,
  opts: { before?: number; limit: number },
): OpLogPage {
  const { clauses, values } = filterClauses(filter);
  if (opts.before !== undefined) {
    clauses.push("l.id < ?");
    values.push(opts.before);
  }
  const sql = `${OPS_LOG_SELECT} ${clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : ""}
    ORDER BY l.id DESC LIMIT ?`;
  values.push(opts.limit + 1);

  const rows = (db.query(sql).all(...values) as OpLogRow[]).map(toOpLogRecord);
  const hasMore = rows.length > opts.limit;
  return { entries: hasMore ? rows.slice(0, opts.limit) : rows, hasMore };
}

/**
 * The one filter predicate shared by the page query and the live tail: an
 * entry that would survive `listOpLogsPage` with the same filter must pass
 * this check, and vice versa.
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
