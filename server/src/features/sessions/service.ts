import type { Database } from "bun:sqlite";
import {
  closeAllOpenSessionRows,
  closeOpenSessionRowsForEnclave,
  closeSessionRow,
  countSessionRows,
  getSessionRow,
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
    enclaveId: row.enclave_id,
    enclaveName: row.enclave_name,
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
  return insertSessionRow(db, crypto.randomUUID(), session);
}

export function listSessions(db: Database, filter: SessionFilter = {}): SessionRecord[] {
  return listSessionRows(db, filter).map(toSessionRecord);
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
  return closeSessionRow(db, id, reason, now);
}

export function closeAllOpenSessions(
  db: Database,
  reason: string,
  now = new Date().toISOString(),
): number {
  return closeAllOpenSessionRows(db, reason, now);
}

export function closeOpenEnclaveSessions(
  db: Database,
  enclaveId: string,
  reason: string,
  now = new Date().toISOString(),
): number {
  return closeOpenSessionRowsForEnclave(db, enclaveId, reason, now);
}

export function countSessions(db: Database, activeOnly = false): number {
  return countSessionRows(db, activeOnly);
}

export { getSessionRow };
