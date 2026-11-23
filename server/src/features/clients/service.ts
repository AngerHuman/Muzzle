import type { Database } from "bun:sqlite";
import { randomHex, sha256Hex } from "../../core/crypto";
import { getClientRow, latestHeartbeatFor, latestHeartbeatMap, listClientRows } from "./repository";
import {
  type BuildTarget,
  type ClientCredentials,
  type ClientPresence,
  type ClientRecord,
  type ClientRow,
  type ClientStatus,
  EMPTY_PRESENCE,
  type PresenceSource,
} from "./types";

export function artifactFileName(name: string, tokenPrefix: string, target: BuildTarget): string {
  return `muzzle-${name}-${tokenPrefix}${target === "bun-windows-x64" ? ".exe" : ""}`;
}

export async function createClientCredentials(
  name: string,
  target: BuildTarget,
): Promise<ClientCredentials> {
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

export function toClientRecord(
  row: ClientRow,
  presence: ClientPresence = EMPTY_PRESENCE,
  fallbackLastSeen: string | null = null,
): ClientRecord {
  const status: ClientStatus = row.revoked_at ? "revoked" : "active";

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
  };
}

export function listClients(db: Database, presence?: PresenceSource): ClientRecord[] {
  const lastSeen = latestHeartbeatMap(db);
  return listClientRows(db).map((row) =>
    toClientRecord(
      row,
      presence?.getPresence(row.id) ?? EMPTY_PRESENCE,
      lastSeen.get(row.id) ?? null,
    ),
  );
}

export function getClientRecord(
  db: Database,
  id: string,
  presence?: PresenceSource,
): ClientRecord | undefined {
  const row = getClientRow(db, id);
  if (!row) return undefined;

  return toClientRecord(
    row,
    presence?.getPresence(id) ?? EMPTY_PRESENCE,
    latestHeartbeatFor(db, id),
  );
}

export {
  countClients,
  getClientRow,
  getClientRowByName,
  getClientRowByTokenHash,
  incrementDownloads,
  insertClient,
  revokeClient,
} from "./repository";
