import type { Database } from "bun:sqlite";
import { HttpError } from "../../core/errors";
import { listOpLogs, OPS_LOG_LIMIT } from "./repository";
import type { OpLogRecord, OpLogStatus } from "./types";

const MAX_LIMIT = OPS_LOG_LIMIT;
const DEFAULT_LIMIT = 200;

/**
 * Parses the `GET /api/logs` query string and returns the matching entries.
 *
 * Filters are validated rather than guessed: an unrecognized `status` or a
 * non-decimal `limit` answers `400` instead of silently returning an
 * (apparently) filtered list.
 */
export function listOpLogsFromQuery(db: Database, url: URL): OpLogRecord[] {
  return listOpLogs(db, {
    exclaveId: url.searchParams.get("exclaveId") || undefined,
    method: url.searchParams.get("method") || undefined,
    status: parseStatus(url.searchParams.get("status")),
    limit: parseLimit(url.searchParams.get("limit")),
  });
}

function parseStatus(raw: string | null): OpLogStatus | undefined {
  if (raw === null || raw === "") return undefined;
  if (raw === "ok" || raw === "err") return raw;
  throw new HttpError(400, `Unknown status "${raw}"; expected "ok" or "err".`);
}

function parseLimit(raw: string | null): number {
  if (raw === null || raw === "") return DEFAULT_LIMIT;
  if (!/^\d{1,7}$/.test(raw)) {
    throw new HttpError(400, `Invalid limit "${raw}"; expected a positive integer.`);
  }
  const parsed = Number(raw);
  if (parsed < 1) throw new HttpError(400, `Invalid limit "${raw}"; expected a positive integer.`);
  return Math.min(parsed, MAX_LIMIT);
}
