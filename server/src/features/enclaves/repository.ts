import type { Database } from "bun:sqlite";
import type { EnclaveRow, NewEnclaveRow } from "./types";

const ENCLAVE_SELECT = `
  SELECT id, name, token_hash, token_prefix, cert_fingerprint, base_url, target,
         artifact_path, artifact_size, downloads, conflict_count, last_conflict_at,
         created_at, revoked_at
  FROM enclaves
`;

export function listEnclaveRows(db: Database): EnclaveRow[] {
  return db.query(`${ENCLAVE_SELECT} ORDER BY created_at DESC`).all() as EnclaveRow[];
}

export function getEnclaveRow(db: Database, id: string): EnclaveRow | undefined {
  return (db.query(`${ENCLAVE_SELECT} WHERE id = ?`).get(id) as EnclaveRow | null) ?? undefined;
}

export function getEnclaveRowByName(db: Database, name: string): EnclaveRow | undefined {
  return (
    (db.query(`${ENCLAVE_SELECT} WHERE name = ? COLLATE NOCASE`).get(name) as EnclaveRow | null) ??
    undefined
  );
}

export function getEnclaveRowByTokenHash(db: Database, tokenHash: string): EnclaveRow | undefined {
  return (
    (db.query(`${ENCLAVE_SELECT} WHERE token_hash = ?`).get(tokenHash) as EnclaveRow | null) ??
    undefined
  );
}

/** mTLS lookup: the enclave TCP transport identifies peers by certificate fingerprint. */
export function getEnclaveRowByCertFingerprint(
  db: Database,
  certFingerprint: string,
): EnclaveRow | undefined {
  const row = db
    .query(`${ENCLAVE_SELECT} WHERE cert_fingerprint = ?`)
    .get(certFingerprint) as EnclaveRow | null;
  return row ?? undefined;
}

export function latestHeartbeatMap(db: Database): Map<string, string> {
  const rows = db
    .query(
      "SELECT enclave_id, MAX(last_heartbeat_at) AS last_seen FROM sessions GROUP BY enclave_id",
    )
    .all() as Array<{ enclave_id: string; last_seen: string | null }>;

  const map = new Map<string, string>();
  for (const row of rows) {
    if (row.last_seen) map.set(row.enclave_id, row.last_seen);
  }
  return map;
}

export function latestHeartbeatFor(db: Database, enclaveId: string): string | null {
  const row = db
    .query("SELECT MAX(last_heartbeat_at) AS last_seen FROM sessions WHERE enclave_id = ?")
    .get(enclaveId) as { last_seen: string | null } | null;
  return row?.last_seen ?? null;
}

export function insertEnclave(db: Database, enclave: NewEnclaveRow): EnclaveRow {
  db.query(
    `INSERT INTO enclaves
      (id, name, token_hash, token_prefix, cert_fingerprint, base_url, target, artifact_path,
       artifact_size, downloads, created_at, revoked_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL)`,
  ).run(
    enclave.id,
    enclave.name,
    enclave.tokenHash,
    enclave.tokenPrefix,
    enclave.certFingerprint,
    enclave.baseUrl,
    enclave.target,
    enclave.artifactPath,
    enclave.artifactSize,
    enclave.createdAt,
  );

  const row = getEnclaveRow(db, enclave.id);
  if (!row) throw new Error("Enclave row disappeared after insert");
  return row;
}

export function revokeEnclave(db: Database, id: string, now = new Date().toISOString()): boolean {
  const result = db
    .query("UPDATE enclaves SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
    .run(now, id);
  return result.changes > 0;
}

/**
 * Hard-deletes the enclave row; `sessions` rows cascade (see the schema).
 * True when a row was actually removed, false for an unknown id.
 */
export function deleteEnclaveRow(db: Database, id: string): boolean {
  return db.query("DELETE FROM enclaves WHERE id = ?").run(id).changes > 0;
}

export function incrementDownloads(db: Database, id: string): void {
  db.query("UPDATE enclaves SET downloads = downloads + 1 WHERE id = ?").run(id);
}

/** Counts a rejected duplicate connection: the detectable "copied binary" event. */
export function recordConflict(db: Database, id: string, now = new Date().toISOString()): boolean {
  const result = db
    .query(
      "UPDATE enclaves SET conflict_count = conflict_count + 1, last_conflict_at = ? WHERE id = ?",
    )
    .run(now, id);
  return result.changes > 0;
}

export function countEnclaves(db: Database): { total: number; active: number; revoked: number } {
  return db
    .query(
      `SELECT COUNT(*) AS total,
              COALESCE(SUM(CASE WHEN revoked_at IS NULL THEN 1 ELSE 0 END), 0) AS active,
              COALESCE(SUM(CASE WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END), 0) AS revoked
       FROM enclaves`,
    )
    .get() as { total: number; active: number; revoked: number };
}
