import type { Database } from "bun:sqlite";
import type { ExclaveRow, NewExclaveRow } from "./types";

const EXCLAVE_SELECT = `
  SELECT id, name, token_hash, token_prefix, cert_fingerprint, base_url, target,
         artifact_path, artifact_size, downloads, conflict_count, last_conflict_at,
         created_at, revoked_at, last_seen_at, last_pins_hash,
         last_posture_json, last_posture_at, binary_version,
         sudo_enabled, sudo_policy, sudo_allowed_bins, sudo_lease_expires_at
  FROM exclaves
`;

export function listExclaveRows(db: Database): ExclaveRow[] {
  return db.query(`${EXCLAVE_SELECT} ORDER BY created_at DESC`).all() as ExclaveRow[];
}

export function getExclaveRow(db: Database, id: string): ExclaveRow | undefined {
  return (db.query(`${EXCLAVE_SELECT} WHERE id = ?`).get(id) as ExclaveRow | null) ?? undefined;
}

export function getExclaveRowByName(db: Database, name: string): ExclaveRow | undefined {
  return (
    (db.query(`${EXCLAVE_SELECT} WHERE name = ? COLLATE NOCASE`).get(name) as ExclaveRow | null) ??
    undefined
  );
}

/** mTLS lookup: the exclave TCP transport identifies peers by certificate fingerprint. */
export function getExclaveRowByCertFingerprint(
  db: Database,
  certFingerprint: string,
): ExclaveRow | undefined {
  const row = db
    .query(`${EXCLAVE_SELECT} WHERE cert_fingerprint = ?`)
    .get(certFingerprint) as ExclaveRow | null;
  return row ?? undefined;
}

export function latestHeartbeatMap(db: Database): Map<string, string> {
  const rows = db
    .query(
      "SELECT exclave_id, MAX(last_heartbeat_at) AS last_seen FROM sessions GROUP BY exclave_id",
    )
    .all() as Array<{ exclave_id: string; last_seen: string | null }>;

  const map = new Map<string, string>();
  for (const row of rows) {
    if (row.last_seen) map.set(row.exclave_id, row.last_seen);
  }
  return map;
}

export function latestHeartbeatFor(db: Database, exclaveId: string): string | null {
  const row = db
    .query("SELECT MAX(last_heartbeat_at) AS last_seen FROM sessions WHERE exclave_id = ?")
    .get(exclaveId) as { last_seen: string | null } | null;
  return row?.last_seen ?? null;
}

export function insertExclave(db: Database, exclave: NewExclaveRow): ExclaveRow {
  db.query(
    `INSERT INTO exclaves
      (id, name, token_hash, token_prefix, cert_fingerprint, base_url, target, artifact_path,
       artifact_size, downloads, created_at, revoked_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL)`,
  ).run(
    exclave.id,
    exclave.name,
    exclave.tokenHash,
    exclave.tokenPrefix,
    exclave.certFingerprint,
    exclave.baseUrl,
    exclave.target,
    exclave.artifactPath,
    exclave.artifactSize,
    exclave.createdAt,
  );

  const row = getExclaveRow(db, exclave.id);
  if (!row) throw new Error("Exclave row disappeared after insert");
  return row;
}

export function revokeExclave(db: Database, id: string, now = new Date().toISOString()): boolean {
  const result = db
    .query("UPDATE exclaves SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
    .run(now, id);
  return result.changes > 0;
}

/**
 * Hard-deletes the exclave row; `sessions` rows cascade (see the schema).
 * True when a row was actually removed, false for an unknown id.
 */
export function deleteExclaveRow(db: Database, id: string): boolean {
  return db.query("DELETE FROM exclaves WHERE id = ?").run(id).changes > 0;
}

export function incrementDownloads(db: Database, id: string): void {
  db.query("UPDATE exclaves SET downloads = downloads + 1 WHERE id = ?").run(id);
}

/**
 * Stamps the last successful mTLS handshake — the liveness input to the
 * rotation gate. When the client also attested its embedded server-pin set
 * (`pins` frame), the hash is recorded too: it proves which binary generation
 * is running, which `last_seen_at` alone cannot.
 */
export function touchExclaveSeen(
  db: Database,
  id: string,
  now = new Date().toISOString(),
  pinsHash?: string,
): void {
  if (pinsHash === undefined) {
    db.query("UPDATE exclaves SET last_seen_at = ? WHERE id = ?").run(now, id);
  } else {
    db.query("UPDATE exclaves SET last_seen_at = ?, last_pins_hash = ? WHERE id = ?").run(
      now,
      pinsHash,
      id,
    );
  }
}

/**
 * Persists the posture the exclave attested in an `ATTEST` frame: the JSON
 * snapshot and its timestamp, atomically. A no-op for an unknown id — UPDATE
 * simply matches zero rows, so callers never have to pre-check existence.
 */
export function updateExclavePosture(
  db: Database,
  id: string,
  postureJson: string,
  now: string = new Date().toISOString(),
): void {
  db.query("UPDATE exclaves SET last_posture_json = ?, last_posture_at = ? WHERE id = ?").run(
    postureJson,
    now,
    id,
  );
}

/**
 * Persists the product version the exclave attested (`Attest.binaryVersion`).
 * A no-op for an unknown id, like `updateExclavePosture`. Nothing reads it for
 * admission: it is the input to the console's soft "outdated" badge only.
 */
export function updateExclaveBinaryVersion(db: Database, id: string, version: string): void {
  db.query("UPDATE exclaves SET binary_version = ? WHERE id = ?").run(version, id);
}

/** Counts a rejected duplicate connection: the detectable "copied binary" event. */
export function recordConflict(db: Database, id: string, now = new Date().toISOString()): boolean {
  const result = db
    .query(
      "UPDATE exclaves SET conflict_count = conflict_count + 1, last_conflict_at = ? WHERE id = ?",
    )
    .run(now, id);
  return result.changes > 0;
}

export function countExclaves(db: Database): { total: number; active: number; revoked: number } {
  return db
    .query(
      `SELECT COUNT(*) AS total,
              COALESCE(SUM(CASE WHEN revoked_at IS NULL THEN 1 ELSE 0 END), 0) AS active,
              COALESCE(SUM(CASE WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END), 0) AS revoked
       FROM exclaves`,
    )
    .get() as { total: number; active: number; revoked: number };
}
