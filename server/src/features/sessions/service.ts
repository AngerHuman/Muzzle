import type { Database } from "bun:sqlite";
import {
  closeAllOpenSessionRows,
  closeOpenExclaveSessionRows,
  closeSessionRow,
  countSessionRows,
  countSessionRowsSummary,
  findSessionRow,
  insertSessionRow,
  listSessionRows,
  touchSessionRow,
} from "./repository";
import type { NewSession, SessionFilter, SessionRecord, SessionRow } from "./types";

export function toSessionRecord(row: SessionRow): SessionRecord {
  const connectedMs = Date.parse(row.connected_at);
  const disconnectedMs = row.disconnected_at ? Date.parse(row.disconnected_at) : Number.NaN;
  const durationSeconds =
    Number.isNaN(connectedMs) || Number.isNaN(disconnectedMs)
      ? null
      : Math.max(0, Math.round((disconnectedMs - connectedMs) / 1000));

  return {
    id: row.id,
    exclaveId: row.exclave_id,
    exclaveName: row.exclave_name,
    connectedAt: row.connected_at,
    disconnectedAt: row.disconnected_at,
    lastHeartbeatAt: row.last_heartbeat_at,
    remoteAddr: row.remote_addr,
    userAgent: row.user_agent,
    closeReason: row.close_reason,
    durationSeconds,
  };
}

export function createSession(db: Database, session: NewSession): SessionRow {
  // The v2 transport reuses the id its WELCOME already carried; nobody else
  // pre-mints one.
  const id = session.id ?? crypto.randomUUID();
  const now = new Date().toISOString();

  return insertSessionRow(db, id, session, now);
}

export function getSessionRow(db: Database, id: string): SessionRow | undefined {
  return findSessionRow(db, id);
}

export function listSessions(db: Database, filter: SessionFilter = {}): SessionRecord[] {
  const requested = filter.limit ?? 100;
  const limit = Math.min(Math.max(Number.isFinite(requested) ? requested : 100, 1), 1_000);

  return listSessionRows(db, { ...filter, limit }).map(toSessionRecord);
}

export function touchSession(db: Database, id: string, now = new Date().toISOString()): void {
  touchSessionRow(db, id, now);
}

export function closeSession(
  db: Database,
  id: string,
  reason: string,
  now = new Date().toISOString(),
): boolean {
  return closeSessionRow(db, id, reason, now) > 0;
}

export function closeAllOpenSessions(
  db: Database,
  reason: string,
  now = new Date().toISOString(),
): number {
  return closeAllOpenSessionRows(db, reason, now);
}

/**
 * Closes open session rows of one exclave that have no live socket behind
 * them (a startup-reconcile leftover); the reconnect proceeds afterwards.
 */
export function closeOpenExclaveSessions(
  db: Database,
  exclaveId: string,
  reason: string,
  now = new Date().toISOString(),
): number {
  return closeOpenExclaveSessionRows(db, exclaveId, reason, now);
}

export function countSessions(db: Database, activeOnly = false): number {
  return countSessionRows(db, activeOnly);
}

export function countSessionsSummary(db: Database): { active: number; total: number } {
  return countSessionRowsSummary(db);
}
