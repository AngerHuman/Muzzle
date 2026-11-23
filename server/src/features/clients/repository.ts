import type { Database } from "bun:sqlite";
import type { ClientRow, NewClientRow } from "./types";

const CLIENT_SELECT = `
  SELECT id, name, token_hash, token_prefix, base_url, target, artifact_path,
         artifact_size, downloads, created_at, revoked_at
  FROM clients
`;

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

export function countClients(db: Database): { total: number; active: number; revoked: number } {
  return db
    .query(
      `SELECT COUNT(*) AS total,
              COALESCE(SUM(CASE WHEN revoked_at IS NULL THEN 1 ELSE 0 END), 0) AS active,
              COALESCE(SUM(CASE WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END), 0) AS revoked
       FROM clients`,
    )
    .get() as { total: number; active: number; revoked: number };
}
