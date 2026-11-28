export type OpLogStatus = "ok" | "err";

/** Raw `ops_log` row (snake_case columns + the joined exclave name). */
export interface OpLogRow {
  id: number;
  ts: string;
  exclave_id: string;
  session_id: string | null;
  method: string | null;
  params: string | null;
  status: OpLogStatus;
  error_code: string | null;
  duration_ms: number;
  exclave_name: string | null;
}

/** API record shape (camelCase, `params` parsed back to JSON). */
export interface OpLogRecord {
  id: number;
  ts: string;
  exclaveId: string;
  exclaveName: string | null;
  sessionId: string | null;
  method: string | null;
  params: Record<string, unknown> | null;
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
  method?: string | null;
  params?: string | null;
  status: OpLogStatus;
  errorCode?: string | null;
  durationMs?: number;
}
