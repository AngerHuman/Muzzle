import type { Database } from "bun:sqlite";
import type { SelfSignedCertAlgorithm } from "@muzzle/protocol/x509";
import { randomHex, sha256Hex } from "../../core/crypto";
import { DEFAULT_CERT_ALG, DEFAULT_CERT_DAYS, generateSelfSignedCert } from "../../core/tls";
import {
  getExclaveRow,
  latestHeartbeatFor,
  latestHeartbeatMap,
  listExclaveRows,
} from "./repository";
import {
  type BuildTarget,
  type ExclaveCredentials,
  type ExclavePresence,
  type ExclaveRecord,
  type ExclaveRow,
  type ExclaveStatus,
  type PresenceSource,
} from "./types";

const EMPTY_PRESENCE: ExclavePresence = {
  connected: false,
  activeSessions: 0,
  lastSeenAt: null,
};

export function artifactFileName(name: string, tokenPrefix: string, target: BuildTarget): string {
  return `muzzle-${name}-${tokenPrefix}${target === "bun-windows-x64" ? ".exe" : ""}`;
}

export async function createExclaveCredentials(
  name: string,
  target: BuildTarget,
  algorithm: SelfSignedCertAlgorithm = DEFAULT_CERT_ALG,
  days: number = DEFAULT_CERT_DAYS,
): Promise<ExclaveCredentials> {
  const token = `ex_live_${randomHex(24)}`;
  const tokenPrefix = token.slice(-8);
  const id = `ex_${randomHex(4)}`;
  // mTLS identity: self-signed client cert per exclave (algorithm + days from
  // config). Only the fingerprint is stored server-side; the key is embedded in
  // the built binary and never leaves this process otherwise.
  const client = generateSelfSignedCert({ cn: id, days, algorithm });

  return {
    id,
    token,
    tokenHash: await sha256Hex(token),
    tokenPrefix,
    clientCert: client.certPem,
    clientKey: client.keyPem,
    certFingerprint: client.fingerprint,
    fileName: artifactFileName(name, tokenPrefix, target),
  };
}

export function toExclaveRecord(
  row: ExclaveRow,
  presence: ExclavePresence = EMPTY_PRESENCE,
  fallbackLastSeen: string | null = null,
): ExclaveRecord {
  const status: ExclaveStatus = row.revoked_at ? "revoked" : "active";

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

export function listExclaves(db: Database, presence?: PresenceSource): ExclaveRecord[] {
  const lastSeen = latestHeartbeatMap(db);
  return listExclaveRows(db).map((row) =>
    toExclaveRecord(
      row,
      presence?.getPresence(row.id) ?? EMPTY_PRESENCE,
      lastSeen.get(row.id) ?? null,
    ),
  );
}

export function getExclaveRecord(
  db: Database,
  id: string,
  presence?: PresenceSource,
): ExclaveRecord | undefined {
  const row = getExclaveRow(db, id);
  if (!row) return undefined;

  return toExclaveRecord(
    row,
    presence?.getPresence(id) ?? EMPTY_PRESENCE,
    latestHeartbeatFor(db, id),
  );
}

export {
  countExclaves,
  deleteExclaveRow,
  getExclaveRow,
  getExclaveRowByCertFingerprint,
  getExclaveRowByName,
  getExclaveRowByTokenHash,
  incrementDownloads,
  insertExclave,
  listExclaveRows,
  recordConflict,
  revokeExclave,
  touchExclaveSeen,
} from "./repository";
