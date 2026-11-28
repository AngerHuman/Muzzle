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

/** API record shape (camelCase; `params` is the stored text, not a parsed object). */
export interface OpLogRecord {
  id: number;
  ts: string;
  exclaveId: string;
  exclaveName: string | null;
  sessionId: string | null;
  /** The `opId` exactly as the exclave sent it (`null` when absent/unsafely large). */
  opId: number | null;
  method: string | null;
  /** Serialized `params`, capped to `OPS_PARAMS_BYTES` bytes; any JSON type. */
  params: string | null;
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
  /** Serialized through `capParams` as text; the size decision lives in the repository. */
  params?: unknown;
  status: OpLogStatus;
  errorCode?: string | null;
  delivered?: boolean;
  durationMs?: number;
}
