import type { Database } from "bun:sqlite";
import { randomHex, sha256Hex } from "../crypto";
import type { BuildTarget, ClientPresence, ClientRecord, ClientStatus } from "../types";
import { EMPTY_PRESENCE } from "../types";

export interface ClientRow {
  id: string;
  name: string;
  token_hash: string;
  token_prefix: string;
  base_url: string;
  target: string;
  artifact_path: string | null;
  artifact_size: number;
  downloads: number;
  created_at: string;
  revoked_at: string | null;
}

export interface PresenceSource {
  getPresence(clientId: string): ClientPresence;
}

export interface NewClientRow {
  id: string;
  name: string;
  tokenHash: string;
  tokenPrefix: string;
  baseUrl: string;
  target: BuildTarget;
  artifactPath: string;
  artifactSize: number;
  createdAt: string;
}

export interface ClientCredentials {
  id: string;
  token: string;
  tokenHash: string;
  tokenPrefix: string;
  fileName: string;
}

const CLIENT_SELECT = `
  SELECT id, name, token_hash, token_prefix, base_url, target, artifact_path,
         artifact_size, downloads, created_at, revoked_at
  FROM clients
`;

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

export function listClientRows(db: Database): ClientRow[] {
  return db.query(`${CLIENT_SELECT} ORDER BY created_at DESC`).all() as ClientRow[];
}

export function getClientRow(db: Database, id: string): ClientRow | undefined {
  return (db.query(`${CLIENT_SELECT} WHERE id = ?`).get(id) as ClientRow | null) ?? undefined;
}

export function getClientRowByName(db: Database, name: string): ClientRow | undefined {
  return (
    (db.query(`${CLIENT_SELECT} WHERE name = ? COLLATE NOCASE`).get(name) as ClientRow | null) ??
    undefined
  );
}

export function getClientRowByTokenHash(db: Database, tokenHash: string): ClientRow | undefined {
  return (
    (db.query(`${CLIENT_SELECT} WHERE token_hash = ?`).get(tokenHash) as ClientRow | null) ??
    undefined
  );
}

export function latestHeartbeatMap(db: Database): Map<string, string> {
  const rows = db
    .query("SELECT client_id, MAX(last_heartbeat_at) AS last_seen FROM sessions GROUP BY client_id")
    .all() as Array<{ client_id: string; last_seen: string | null }>;

  const map = new Map<string, string>();
  for (const row of rows) {
    if (row.last_seen) map.set(row.client_id, row.last_seen);
  }
  return map;
}

export function latestHeartbeatFor(db: Database, clientId: string): string | null {
  const row = db
    .query("SELECT MAX(last_heartbeat_at) AS last_seen FROM sessions WHERE client_id = ?")
    .get(clientId) as { last_seen: string | null } | null;
  return row?.last_seen ?? null;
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

export function insertClient(db: Database, client: NewClientRow): ClientRow {
  db.query(
    `INSERT INTO clients
      (id, name, token_hash, token_prefix, base_url, target, artifact_path,
       artifact_size, downloads, created_at, revoked_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL)`,
  ).run(
    client.id,
    client.name,
    client.tokenHash,
    client.tokenPrefix,
    client.baseUrl,
    client.target,
    client.artifactPath,
    client.artifactSize,
    client.createdAt,
  );

  const row = getClientRow(db, client.id);
  if (!row) throw new Error("Client row disappeared after insert");
  return row;
}

export function revokeClient(db: Database, id: string, now = new Date().toISOString()): boolean {
  const result = db
    .query("UPDATE clients SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
    .run(now, id);
  return result.changes > 0;
}

export function incrementDownloads(db: Database, id: string): void {
  db.query("UPDATE clients SET downloads = downloads + 1 WHERE id = ?").run(id);
}
