import type { Database } from "bun:sqlite";
import type { ExclaveRow, NewExclaveRow } from "./types";

const EXCLAVE_SELECT = `
  SELECT id, name, token_hash, token_prefix, cert_fingerprint, base_url, target,
         artifact_path, artifact_size, downloads, conflict_count, last_conflict_at,
         created_at, revoked_at, last_seen_at, last_pins_hash,
         last_posture_json, last_posture_at, binary_version,
         sudo_enabled, sudo_policy, sudo_allowed_bins, sudo_lease_expires_at,
         artifact_version, artifact_sha256, artifact_cert_fingerprint,
         artifact_allow_downgrade, previous_artifact_path, previous_artifact_version,
         previous_artifact_sha256, previous_artifact_size,
         previous_artifact_cert_fingerprint,
         next_cert_fingerprint, previous_cert_fingerprint, previous_cert_expires_at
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

/**
 * How a peer certificate resolved to an exclave: the identity currently in use
 * (`current`), a rebuilt identity waiting for its first handshake (`next`), or
 * the identity a rollback would restore, still inside its grace window
 * (`previous`). The caller promotes `next` and needs to know which it was.
 */
export type CertFingerprintMatch = "current" | "next" | "previous";

export interface ResolvedExclaveCert {
  row: ExclaveRow;
  match: CertFingerprintMatch;
}

/**
 * mTLS lookup: the exclave TCP transport identifies peers by certificate
 * fingerprint. Three fingerprints can match one exclave (`docs/design/
 * self-update.md`): the current identity, the rebuilt one whose first
 * handshake promotes it, and the previous one inside its grace window — the
 * last is what keeps a host that fell back to `.prev` connected.
 *
 * `now` is an ISO timestamp, so the grace window is judged in SQL and cannot
 * drift between the read and the caller's decision.
 */
export function resolveExclaveByCertFingerprint(
  db: Database,
  certFingerprint: string,
  now: string = new Date().toISOString(),
): ResolvedExclaveCert | undefined {
  const row = db
    .query(
      `${EXCLAVE_SELECT}
       WHERE cert_fingerprint = ?
          OR next_cert_fingerprint = ?
          OR (previous_cert_fingerprint = ?
              AND (previous_cert_expires_at IS NULL OR previous_cert_expires_at > ?))`,
    )
    .get(certFingerprint, certFingerprint, certFingerprint, now) as ExclaveRow | null;
  if (!row) return undefined;
  if (row.cert_fingerprint === certFingerprint) return { row, match: "current" };
  if (row.next_cert_fingerprint === certFingerprint) return { row, match: "next" };
  return { row, match: "previous" };
}

/** Backwards-compatible single-fingerprint lookup (current identity only). */
export function getExclaveRowByCertFingerprint(
  db: Database,
  certFingerprint: string,
): ExclaveRow | undefined {
  const row = db
    .query(`${EXCLAVE_SELECT} WHERE cert_fingerprint = ?`)
    .get(certFingerprint) as ExclaveRow | null;
  return row ?? undefined;
}

/**
 * Enrollment-token lookup (0.10.10 T24b): the raw `ex_live_…` token is never
 * stored — only its sha256 — so the enrollment endpoint hashes the presented
 * Bearer token and resolves the row here. The hash column is UNIQUE, so one
 * token names exactly one exclave.
 */
export function getExclaveRowByTokenHash(db: Database, tokenHash: string): ExclaveRow | undefined {
  const row = db
    .query(`${EXCLAVE_SELECT} WHERE token_hash = ?`)
    .get(tokenHash) as ExclaveRow | null;
  return row ?? undefined;
}

/**
 * Rotates the enrollment token of an existing exclave (0.10.10 T24b): a
 * rebuild mints a fresh token, persists its hash here and embeds the raw
 * value into the new artifact. The previous token dies with this write, so
 * an artifact cloned before the rebuild can no longer enroll.
 */
export function rotateEnrollmentToken(
  db: Database,
  id: string,
  tokenHash: string,
  tokenPrefix: string,
): boolean {
  return (
    db
      .query("UPDATE exclaves SET token_hash = ?, token_prefix = ? WHERE id = ?")
      .run(tokenHash, tokenPrefix, id).changes > 0
  );
}

/**
 * Records the fingerprint of a certificate the Hub just issued through CSR
 * enrollment (0.10.10 T24b).
 *
 * - Initial enrollment (the row has no identity yet): the fingerprint becomes
 *   `cert_fingerprint` directly — there is no running binary to protect.
 * - Rotation (the row already has an identity): the fingerprint lands in
 *   `next_cert_fingerprint`, which admission already accepts and whose first
 *   successful handshake promotes it (`promoteNextCertFingerprint`), retiring
 *   the previous identity into its grace window. Last writer wins on the
 *   pending slot: a re-enrollment replaces a stale pending identity.
 *
 * Returns which of the two happened, so the caller can report it.
 */
export function recordEnrolledIdentity(
  db: Database,
  id: string,
  fingerprint: string,
): "initial" | "rotation" {
  const initial = db
    .query("UPDATE exclaves SET cert_fingerprint = ? WHERE id = ? AND cert_fingerprint IS NULL")
    .run(fingerprint, id).changes;
  if (initial > 0) return "initial";
  db.query(
    `UPDATE exclaves SET next_cert_fingerprint = ?
      WHERE id = ? AND cert_fingerprint IS NOT NULL AND cert_fingerprint <> ?`,
  ).run(fingerprint, id, fingerprint);
  return "rotation";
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
       artifact_size, artifact_version, artifact_sha256, artifact_cert_fingerprint,
       downloads, created_at, revoked_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, NULL)`,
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
    exclave.artifactVersion,
    exclave.artifactSha256,
    exclave.artifactCertFingerprint,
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
 * (`Attest.pins`), the hash is recorded too: it proves which binary generation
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

// --- self-update release state -------------------------------------------------------

/** The release an update installs: the artifact plus the identity it carries. */
export interface ArtifactRelease {
  path: string;
  version: string;
  sha256: string;
  sizeBytes: number;
  /**
   * Fingerprint of the client certificate embedded in this artifact; null for
   * enrollment-era artifacts (0.10.10 T24b), which carry no identity — the
   * running binary enrolls at first start and `recordEnrolledIdentity` stores
   * the issued fingerprint then.
   */
  certFingerprint: string | null;
}

/**
 * Records a freshly built release as the one `update.check` offers, keeping the
 * artifact it replaces as the rollback target.
 *
 * `cert_fingerprint` is deliberately untouched: the running binaries still
 * present it, so it must stay accepted until the rebuilt artifact's identity
 * completes a handshake and is promoted (`promoteNextCertFingerprint`).
 * `artifact_allow_downgrade` is cleared here — a new build cancels the
 * operator's rollback exception.
 *
 * With a null `certFingerprint` (enrollment-era artifact) no pending identity
 * is staged: `next_cert_fingerprint` is left untouched and the enrollment
 * endpoint stages the issued fingerprint when the new binary first runs.
 */
export function writeArtifactRelease(db: Database, id: string, release: ArtifactRelease): void {
  db.query(
    `UPDATE exclaves
        SET previous_artifact_path = artifact_path,
            previous_artifact_version = artifact_version,
            previous_artifact_sha256 = artifact_sha256,
            previous_artifact_size = artifact_size,
            previous_artifact_cert_fingerprint = artifact_cert_fingerprint,
            artifact_path = ?,
            artifact_version = ?,
            artifact_sha256 = ?,
            artifact_size = ?,
            artifact_cert_fingerprint = ?,
            artifact_allow_downgrade = 0
      WHERE id = ?`,
  ).run(
    release.path,
    release.version,
    release.sha256,
    release.sizeBytes,
    release.certFingerprint,
    id,
  );
  if (release.certFingerprint !== null) {
    db.query(
      `UPDATE exclaves
          SET next_cert_fingerprint = ?
        WHERE id = ?`,
    ).run(release.certFingerprint, id);
  }
}

/**
 * Makes the previous release current again and offers its identity as the next
 * one. `cert_fingerprint` stays as it is — a host that already installed the
 * newer binary must not be cut off mid-rollback; the restored identity is
 * accepted through `next_cert_fingerprint` and promoted by its own handshake.
 *
 * `certFingerprint` may be null (a legacy artifact without a recorded identity);
 * the rollback then restores the version without touching the fingerprint
 * columns.
 */
export function swapArtifactRelease(
  db: Database,
  id: string,
  certFingerprint: string | null,
): void {
  db.transaction(() => {
    db.query(
      `UPDATE exclaves
          SET artifact_path = previous_artifact_path,
              artifact_version = previous_artifact_version,
              artifact_sha256 = previous_artifact_sha256,
              artifact_cert_fingerprint = previous_artifact_cert_fingerprint,
              artifact_size = previous_artifact_size,
              previous_artifact_path = artifact_path,
              previous_artifact_version = artifact_version,
              previous_artifact_sha256 = artifact_sha256,
              previous_artifact_size = artifact_size,
              previous_artifact_cert_fingerprint = artifact_cert_fingerprint,
              artifact_allow_downgrade = 1
        WHERE id = ?`,
    ).run(id);
    if (certFingerprint !== null) {
      db.query(
        `UPDATE exclaves
            SET next_cert_fingerprint = ?
          WHERE id = ? AND cert_fingerprint <> ?`,
      ).run(certFingerprint, id, certFingerprint);
    }
  })();
}

/** Stores a lazily computed artifact sha256 (a row built before release metadata). */
export function setArtifactSha256(db: Database, id: string, sha256: string): void {
  db.query("UPDATE exclaves SET artifact_sha256 = ? WHERE id = ?").run(sha256, id);
}

/**
 * Promotes `next_cert_fingerprint` to the current identity and retires the
 * current one into a bounded grace window.
 *
 * Runs exactly once per rebuilt identity: the caller has already matched the
 * peer certificate against `next_cert_fingerprint`, and the UPDATE is guarded
 * by `next_cert_fingerprint = ?` so two racing handshakes cannot promote twice
 * (the loser is a no-op). `artifact_allow_downgrade` is cleared: the host that
 * was allowed to install a lower version has now connected with it.
 */
export function promoteNextCertFingerprint(
  db: Database,
  id: string,
  nextFingerprint: string,
  graceMs: number,
  now: Date = new Date(),
): boolean {
  const expiresAt = new Date(now.getTime() + graceMs).toISOString();
  return (
    db
      .query(
        `UPDATE exclaves
            SET previous_cert_fingerprint = cert_fingerprint,
                previous_cert_expires_at = ?,
                cert_fingerprint = next_cert_fingerprint,
                next_cert_fingerprint = NULL,
                artifact_allow_downgrade = 0
          WHERE id = ? AND next_cert_fingerprint = ?`,
      )
      .run(expiresAt, id, nextFingerprint).changes > 0
  );
}
