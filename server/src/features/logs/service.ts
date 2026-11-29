import type { Database } from "bun:sqlite";
import { HttpError } from "../../core/errors";
import { listOpLogs, type OpLogRecord, type OpLogStatus } from "./repository";

const DEFAULT_LIMIT = 200;
const MAX_LIMIT = 1000;

/**
 * Parses the `GET /api/logs` query string and returns the matching entries.
 *
 * Filters are validated rather than guessed: an unrecognized `status`, a
 * non-decimal `limit` or a bad `before` cursor answers `400` instead of
 * silently returning a wrong (apparently filtered/paged) list.
 *
 * `before` is the exclusive pagination cursor: the response contains only
 * rows with a smaller id. Callers that want to know whether older rows exist
 * request `limit + 1` and check the length — no COUNT query, no extra
 * protocol field.
 */
export function listOpLogsFromQuery(db: Database, url: URL): OpLogRecord[] {
  return listOpLogs(db, {
    exclaveId: url.searchParams.get("exclaveId") || undefined,
    method: url.searchParams.get("method") || undefined,
    status: parseStatus(url.searchParams.get("status")),
    before: parseBefore(url.searchParams.get("before")),
    limit: parseLimit(url.searchParams.get("limit")),
  });
}

function parseStatus(raw: string | null): OpLogStatus | undefined {
  if (raw === null || raw === "") return undefined;
  if (raw === "ok" || raw === "err") return raw;
  throw new HttpError(400, `Unknown status "${raw}"; expected "ok" or "err".`);
}

function parseBefore(raw: string | null): number | undefined {
  if (raw === null || raw === "") return undefined;
  if (!/^\d{1,15}$/.test(raw)) {
    throw new HttpError(
      400,
      `Invalid before "${raw}"; expected a positive integer cursor (an ops_log id).`,
    );
  }
  const parsed = Number(raw);
  if (parsed < 1) {
    throw new HttpError(
      400,
      `Invalid before "${raw}"; expected a positive integer cursor (an ops_log id).`,
    );
  }
  return parsed;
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
