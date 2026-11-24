import type { Database } from "bun:sqlite";
import { randomHex, sha256Hex } from "../../core/crypto";
import {
  getEnclaveRow,
  latestHeartbeatFor,
  latestHeartbeatMap,
  listEnclaveRows,
} from "./repository";
import {
  type BuildTarget,
  type EnclaveCredentials,
  type EnclavePresence,
  type EnclaveRecord,
  type EnclaveRow,
  type EnclaveStatus,
  type PresenceSource,
} from "./types";

const EMPTY_PRESENCE: EnclavePresence = {
  connected: false,
  activeSessions: 0,
  lastSeenAt: null,
};

export function artifactFileName(name: string, tokenPrefix: string, target: BuildTarget): string {
  return `muzzle-${name}-${tokenPrefix}${target === "bun-windows-x64" ? ".exe" : ""}`;
}

export async function createEnclaveCredentials(
  name: string,
  target: BuildTarget,
): Promise<EnclaveCredentials> {
  const token = `ag_live_${randomHex(24)}`;
  const tokenPrefix = token.slice(-8);

  return {
    id: `cl_${randomHex(4)}`,
    token,
    tokenHash: await sha256Hex(token),
    tokenPrefix,
    fileName: artifactFileName(name, tokenPrefix, target),
  };
}

export function toEnclaveRecord(
  row: EnclaveRow,
  presence: EnclavePresence = EMPTY_PRESENCE,
  fallbackLastSeen: string | null = null,
): EnclaveRecord {
  const status: EnclaveStatus = row.revoked_at ? "revoked" : "active";

  return {
    id: row.id,
    name: row.name,
    token: `••••••••${row.token_prefix}`,
    baseUrl: row.base_url,
    target: row.target as BuildTarget,
    createdAt: row.created_at,
    status,
    sizeBytes: row.artifact_size,
    downloads: row.downloads,
    ...(row.revoked_at ? { revokedAt: row.revoked_at } : {}),
    connected: presence.connected,
    activeSessions: presence.activeSessions,
    lastSeenAt: presence.lastSeenAt ?? fallbackLastSeen,
    conflictCount: row.conflict_count,
    lastConflictAt: row.last_conflict_at,
  };
}

export function listEnclaves(db: Database, presence?: PresenceSource): EnclaveRecord[] {
  const lastSeen = latestHeartbeatMap(db);
  return listEnclaveRows(db).map((row) =>
    toEnclaveRecord(
      row,
      presence?.getPresence(row.id) ?? EMPTY_PRESENCE,
      lastSeen.get(row.id) ?? null,
    ),
  );
}

export function getEnclaveRecord(
  db: Database,
  id: string,
  presence?: PresenceSource,
): EnclaveRecord | undefined {
  const row = getEnclaveRow(db, id);
  if (!row) return undefined;

  return toEnclaveRecord(
    row,
    presence?.getPresence(id) ?? EMPTY_PRESENCE,
    latestHeartbeatFor(db, id),
  );
}

export {
  countEnclaves,
  getEnclaveRow,
  getEnclaveRowByName,
  getEnclaveRowByTokenHash,
  incrementDownloads,
  insertEnclave,
  recordConflict,
  revokeEnclave,
} from "./repository";
