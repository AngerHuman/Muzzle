import type { Database } from "bun:sqlite";
import { type ExclaveSudoState, isExclaveSudoState } from "@muzzle/protocol/sudo";
import {
  type ExclaveUpdateState,
  SHA256_HEX_RE,
  UPDATE_STATUSES,
  type UpdateStatus,
} from "@muzzle/protocol/update";
import { MAX_PRODUCT_VERSION_LENGTH, PRODUCT_VERSION_RE } from "@muzzle/protocol/vocabulary";
import type { SelfSignedCertAlgorithm } from "@muzzle/protocol/x509";
import { IsIn, IsOptional, IsString, Matches, MaxLength, Trim, Validator } from "@muzzle/validator";
import { randomHex, sha256Hex } from "../../core/crypto";
import { parseExclaveSudoState } from "../../core/sudo-state";
import { DEFAULT_CERT_ALG, DEFAULT_CERT_DAYS, generateSelfSignedCert } from "../../core/tls";
import { isBinaryVersionOutdated } from "../../core/version";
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
  legacyEmbed = false,
): Promise<ExclaveCredentials> {
  const token = `ex_live_${randomHex(24)}`;
  const tokenPrefix = token.slice(-8);
  const id = `ex_${randomHex(4)}`;
  const base = {
    id,
    token,
    tokenHash: await sha256Hex(token),
    tokenPrefix,
    fileName: artifactFileName(name, tokenPrefix, target),
  };
  // 0.10.10 T24b: the enrollment token above is the artifact's only secret by
  // default — the binary generates its own keypair at first run and enrolls
  // through POST /api/exclaves/:id/enroll, so no private key is ever embedded.
  // Legacy embed (config.exclaveLegacyEmbed) keeps the pre-0.10.10 behavior:
  // a self-signed client cert minted here, key embedded in the binary, only
  // the fingerprint stored server-side.
  if (!legacyEmbed) return base;
  const client = generateSelfSignedCert({ cn: id, days, algorithm });
  return {
    ...base,
    clientCert: client.certPem,
    clientKey: client.keyPem,
    certFingerprint: client.fingerprint,
  };
}

/**
 * Projects the sudo gate state from the row through the shared
 * `core/sudo-state` decoder: corrupt or foreign JSON degrades instead of
 * throwing (a bad posture reads as `null`), and an unknown policy falls back
 * to `always`. Imports only `@muzzle/protocol` and `core/` — never
 * `features/sudo` — so the exclave → sudo cycle the architecture test
 * forbids cannot form.
 */
function sudoProjection(row: ExclaveRow): ExclaveSudoState {
  return parseExclaveSudoState({
    enabled: row.sudo_enabled,
    policy: row.sudo_policy,
    leaseExpiresAt: row.sudo_lease_expires_at,
    postureJson: row.last_posture_json,
    postureAt: row.last_posture_at,
  });
}

/**
 * Whether the record carries a `sudo` projection at all: an exclave that never
 * touched the gate (fail-closed defaults, no posture) keeps the exact pre-sudo
 * record shape, so old REST/WS consumers see no new field.
 */
function hasSudoState(row: ExclaveRow): boolean {
  return (
    row.sudo_enabled === 1 ||
    row.sudo_policy !== "always" ||
    row.sudo_allowed_bins !== "[]" ||
    row.last_posture_json !== null
  );
}

/** Longest failure reason the console renders (the wire posture caps at 8 KiB anyway). */
const MAX_UPDATE_ERROR_LENGTH = 512;

/**
 * The self-update block of `Attest.posture`, read back out of the stored JSON.
 *
 * It is validated, not trusted: the posture is whatever the exclave sent, so a
 * hand-edited or truncated value must degrade to "no update state" instead of
 * reaching the console as a malformed record. Every field is optional, which is
 * exactly what a pre-self-update binary attests.
 */
class UpdatePostureDto extends Validator {
  @Matches(PRODUCT_VERSION_RE)
  @MaxLength(MAX_PRODUCT_VERSION_LENGTH)
  @Trim()
  @IsString()
  @IsOptional()
  stagedVersion?: string;

  @IsIn(UPDATE_STATUSES)
  @IsOptional()
  updateStatus?: UpdateStatus;

  @MaxLength(MAX_UPDATE_ERROR_LENGTH)
  @Trim()
  @IsString()
  @IsOptional()
  updateError?: string;

  @Matches(SHA256_HEX_RE)
  @Trim()
  @IsString()
  @IsOptional()
  binarySha256?: string;
}

function updateStateOf(row: ExclaveRow): ExclaveUpdateState {
  if (row.last_posture_json === null) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(row.last_posture_json);
  } catch {
    // Corrupt JSON is a posture fact, not a crash: no update state.
    return {};
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return {};
  const source = parsed as Record<string, unknown>;
  const picked = UpdatePostureDto.validate({
    stagedVersion: source.stagedVersion,
    updateStatus: source.updateStatus,
    updateError: source.updateError,
    binarySha256: source.binarySha256,
  });
  if (!picked.ok) return {};
  const state: ExclaveUpdateState = {};
  if (picked.value.stagedVersion !== undefined) state.stagedVersion = picked.value.stagedVersion;
  if (picked.value.updateStatus !== undefined) state.updateStatus = picked.value.updateStatus;
  if (picked.value.updateError !== undefined) state.updateError = picked.value.updateError;
  if (picked.value.binarySha256 !== undefined) state.binarySha256 = picked.value.binarySha256;
  return state;
}

export function toExclaveRecord(
  row: ExclaveRow,
  presence: ExclavePresence = EMPTY_PRESENCE,
  fallbackLastSeen: string | null = null,
): ExclaveRecord {
  const status: ExclaveStatus = row.revoked_at ? "revoked" : "active";
  const sudo = hasSudoState(row) ? sudoProjection(row) : null;
  const update = updateStateOf(row);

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
    // Software telemetry: the attested binary version and whether it lags this
    // Hub. Both are display-only — a mismatch never closes a connection.
    binaryVersion: row.binary_version,
    binaryVersionOutdated: isBinaryVersionOutdated(row.binary_version),
    // Self-update: what this Hub would hand out (the release) and what the
    // exclave reported about its own staging. Both are additive and stay
    // absent for a row/binary that predates them.
    ...(row.artifact_version !== null ? { availableVersion: row.artifact_version } : {}),
    ...(row.previous_artifact_version !== null
      ? { rollbackVersion: row.previous_artifact_version }
      : {}),
    ...update,
    ...(sudo !== null && isExclaveSudoState(sudo) ? { sudo } : {}),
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
  type ArtifactRelease,
  countExclaves,
  deleteExclaveRow,
  getExclaveRow,
  getExclaveRowByCertFingerprint,
  getExclaveRowByName,
  getExclaveRowByTokenHash,
  incrementDownloads,
  insertExclave,
  listExclaveRows,
  promoteNextCertFingerprint,
  recordConflict,
  recordEnrolledIdentity,
  resolveExclaveByCertFingerprint,
  revokeExclave,
  rotateEnrollmentToken,
  setArtifactSha256,
  swapArtifactRelease,
  touchExclaveSeen,
  updateExclaveBinaryVersion,
  updateExclavePosture,
  writeArtifactRelease,
} from "./repository";
