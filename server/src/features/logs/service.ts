import type { Database } from "bun:sqlite";
import { listOpLogs } from "./repository";
import type { OpLogRecord, OpLogStatus } from "./types";

const MAX_LIMIT = 1000;
const DEFAULT_LIMIT = 200;

/** Parses the `GET /api/logs` query string and returns the matching entries. */
export function listOpLogsFromQuery(db: Database, url: URL): OpLogRecord[] {
  const exclaveId = url.searchParams.get("exclaveId") || undefined;
  const method = url.searchParams.get("method") || undefined;
  const statusRaw = url.searchParams.get("status");
  const limitRaw = Number(url.searchParams.get("limit") ?? String(DEFAULT_LIMIT));
  const limit =
    Number.isInteger(limitRaw) && limitRaw > 0 ? Math.min(limitRaw, MAX_LIMIT) : DEFAULT_LIMIT;

  return listOpLogs(db, {
    exclaveId,
    method,
    status: statusRaw === "ok" || statusRaw === "err" ? (statusRaw as OpLogStatus) : undefined,
    limit,
  });
}
