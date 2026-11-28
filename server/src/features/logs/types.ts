export type OpLogStatus = "ok" | "err";

/** Raw `ops_log` row (snake_case columns + the joined exclave name). */
export interface OpLogRow {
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
  delivered: number;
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
  /** The `opId` exactly as the exclave sent it (`null` when absent/unsafely large). */
  opId: number | null;
  method: string | null;
  params: Record<string, unknown> | null;
  /** `true` when `params` exceeded the stored cap and only its head is kept. */
  paramsTruncated: boolean;
  status: OpLogStatus;
  errorCode: string | null;
  /** `false` when the response frame could not be written to the channel. */
  delivered: boolean;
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
  /** Stored through `capParams`; the serialization decision lives in the repository. */
  params?: Record<string, unknown> | null;
  status: OpLogStatus;
  errorCode?: string | null;
  delivered?: boolean;
  durationMs?: number;
}
