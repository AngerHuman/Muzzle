/**
 * Self-update release management (`docs/design/self-update.md`).
 *
 * An update is a rebuild, not a patch: every artifact carries its own exclave
 * provisioning (id, server pins, base URL, and either a legacy embedded
 * client certificate/key pair or — since 0.10.10 T24b — an enrollment token
 * the binary exchanges for a Hub-issued certificate at first run), so moving
 * a host to a new version means compiling a new binary and letting the
 * running exclave replace itself. This module owns the Hub half:
 *
 * - build the new artifact and record it as the release `update.check` hands
 *   out, keeping the artifact it replaces as the rollback target;
 * - expose the release the running host should be on (`releaseInfo`);
 * - roll back to the previous artifact, explicitly, with a downgrade exception
 *   that only that operator action can set.
 *
 * The identity rule is the load-bearing one. Legacy-embed rebuilds mint a new
 * client certificate, so `cert_fingerprint` keeps identifying the *running*
 * binary until the new identity completes a handshake and
 * `promoteNextCertFingerprint` (features/hub) swaps it. Enrollment-era
 * rebuilds mint no certificate at all: they rotate the enrollment token
 * (killing artifacts cloned before the rebuild) and the new binary enrolls
 * its own keypair at first start, staging the issued fingerprint through
 * `recordEnrolledIdentity`. See `repository.ts` for the column semantics.
 */

import type { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { createReadStream, statSync } from "node:fs";
import { join } from "node:path";
import type { ExclaveReleaseInfo, UpdateManifest } from "@muzzle/protocol/update";
import type { ServerConfig } from "../../core/config";
import { HttpError } from "../../core/errors";
import type { ServerCertificate } from "../../core/tls";
import { PRODUCT_VERSION } from "../../core/version";
import { type BuildQueue, buildArtifact, removeIfPresent } from "./build";
import {
  artifactFileName,
  createExclaveCredentials,
  getExclaveRow,
  listExclaveRows,
  rotateEnrollmentToken,
  setArtifactSha256,
  swapArtifactRelease,
  toExclaveRecord,
  writeArtifactRelease,
} from "./service";
import {
  type BuildTarget,
  type ExclaveRecord,
  type ExclaveRow,
  type PresenceSource,
  SHA256_HEX_RE,
} from "./types";

export interface ExclaveUpdateDeps {
  config: ServerConfig;
  db: Database;
  buildQueue: BuildQueue;
  /** The Hub's TLS certificate: pinned into every artifact, as on a first build. */
  serverCertificate: ServerCertificate;
  /** Bound exclave mTLS port the rebuilt binary must dial. */
  exclaveTcpPort: number;
  /** Provider of source credential env var names to scrub from builds. */
  sourceCredentialNames?: () => string[];
  /** Live presence for the records this module returns. */
  presence?: PresenceSource;
  /** Broadcasts `exclave.updated`; injected so this feature never imports the hub. */
  announce?: (record: ExclaveRecord) => void;
}

/** sha256 of a file, streamed: a compiled Bun binary is tens of MiB. */
function sha256File(path: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = createHash("sha256");
    const stream = createReadStream(path);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
    stream.on("error", reject);
  });
}

function fileSize(path: string): number | null {
  try {
    const stats = statSync(path);
    return stats.isFile() ? stats.size : null;
  } catch {
    return null;
  }
}

/**
 * The manifest this Hub would hand `exclaveId`, or `null` when it has nothing
 * to offer.
 *
 * `null` covers both "no artifact" and "artifact built before release metadata
 * existed": the Hub cannot label a binary it did not build, and a guessed
 * version would either strand the host (a `--self-check` mismatch) or let it
 * install a downgrade it cannot order. `POST /api/exclaves/:id/update` is what
 * upgrades such a row into a self-describing release.
 */
export async function manifestFor(
  deps: Pick<ExclaveUpdateDeps, "db">,
  exclaveId: string,
): Promise<UpdateManifest | null> {
  const row = getExclaveRow(deps.db, exclaveId);
  if (!row || row.revoked_at) return null;
  if (row.artifact_path === null || row.artifact_version === null) return null;
  const size = fileSize(row.artifact_path);
  if (size === null) return null;

  let sha256 = row.artifact_sha256;
  if (sha256 === null || !SHA256_HEX_RE.test(sha256)) {
    // First check of a pre-metadata row: hash once and keep it, so a fleet
    // polling every ten minutes never re-reads the same file.
    sha256 = await sha256File(row.artifact_path);
    setArtifactSha256(deps.db, exclaveId, sha256);
  }

  return {
    version: row.artifact_version,
    sha256,
    sizeBytes: size,
    allowDowngrade: row.artifact_allow_downgrade === 1,
  };
}

/**
 * The artifact file the Hub serves, or a 404-shaped error for the ops handler.
 * `version`/`sha256` are the release metadata the `update.fetch` audit policy
 * correlates attempts by; both are null on legacy rows, where the policy
 * falls back to a path/size snapshot key.
 */
export function artifactFileFor(
  db: Database,
  exclaveId: string,
): { path: string; sizeBytes: number; version: string | null; sha256: string | null } | undefined {
  const row = getExclaveRow(db, exclaveId);
  if (!row || row.revoked_at || row.artifact_path === null) return undefined;
  const size = fileSize(row.artifact_path);
  if (size === null) return undefined;
  return {
    path: row.artifact_path,
    sizeBytes: size,
    version: row.artifact_version,
    sha256: row.artifact_sha256,
  };
}

function fileNameForUpdate(row: ExclaveRow): string {
  const target = row.target as BuildTarget;
  const ext = target === "bun-windows-x64" ? ".exe" : "";
  const base = artifactFileName(row.name, row.token_prefix, target).replace(/\.exe$/, "");
  // Version and a short random suffix: two updates never collide, and the name
  // still says which exclave and which release the file is.
  const suffix = crypto.randomUUID().slice(0, 8);
  return `${base}-v${PRODUCT_VERSION}-${suffix}${ext}`;
}

/**
 * Rebuilds one exclave's artifact and records it as the offered release.
 *
 * The row keeps its `cert_fingerprint`: that is the identity the running binary
 * presents, and it must stay valid until the new binary connects. A legacy-
 * embed rebuild stages the new identity as `next_cert_fingerprint`, which the
 * handshake accepts and promotes. An enrollment-era rebuild (0.10.10 T24b)
 * stages no fingerprint — it rotates the enrollment token instead (artifacts
 * cloned before the rebuild can no longer enroll) and the new binary enrolls
 * its own keypair at first start. Nothing about the live session is touched —
 * the update is pulled by the exclave on its own schedule.
 */
export async function updateExclave(
  deps: ExclaveUpdateDeps,
  exclaveId: string,
): Promise<ExclaveRecord> {
  const row = getExclaveRow(deps.db, exclaveId);
  if (!row) throw new HttpError(404, "Exclave not found.");
  if (row.revoked_at) {
    throw new HttpError(409, "This exclave has been revoked and cannot be updated.");
  }

  const target = row.target as BuildTarget;
  const legacyEmbed = deps.config.exclaveLegacyEmbed;
  const credentials = await createExclaveCredentials(
    row.name,
    target,
    deps.config.exclaveCertAlg,
    deps.config.tlsCertDays,
    legacyEmbed,
  );
  const fileName = fileNameForUpdate(row);
  const artifactPath = join(deps.config.artifactDir, fileName);

  let size: number;
  try {
    size = await deps.buildQueue.run(() =>
      buildArtifact({
        config: deps.config,
        exclaveId: row.id,
        name: row.name,
        target,
        baseUrl: row.base_url,
        exclaveTcpPort: deps.exclaveTcpPort,
        ...(credentials.clientCert !== undefined && credentials.clientKey !== undefined
          ? { clientCert: credentials.clientCert, clientKey: credentials.clientKey }
          : { enrollToken: credentials.token }),
        serverCertPem: deps.serverCertificate.certPem,
        fileName,
        createdAt: new Date().toISOString(),
        secretEnvNames: deps.sourceCredentialNames?.(),
      }),
    );
  } catch (error) {
    removeIfPresent(artifactPath);
    throw error;
  }

  // Enrollment-era rebuild: persist the rotated token so the embedded value
  // verifies, and the previous token (and any artifact cloned with it) dies.
  if (!legacyEmbed) {
    rotateEnrollmentToken(deps.db, row.id, credentials.tokenHash, credentials.tokenPrefix);
  }

  const sha256 = await sha256File(artifactPath);
  const superseded = row.previous_artifact_path;

  writeArtifactRelease(deps.db, row.id, {
    path: artifactPath,
    version: PRODUCT_VERSION,
    sha256,
    sizeBytes: size,
    certFingerprint: credentials.certFingerprint ?? null,
  });

  // The artifact two releases back is no longer reachable (only one step of
  // rollback is kept), so its file goes now rather than leaking in artifactDir.
  if (superseded !== null && superseded !== row.artifact_path && superseded !== artifactPath) {
    removeIfPresent(superseded);
  }

  return recordAfter(deps, row.id);
}

/**
 * Rebuilds every active exclave. Sequential on purpose: the shared build queue
 * already caps parallelism at two compiles, and a fleet update that reports
 * per-exclave failures is more useful than one that reports a single timeout.
 * A failed build leaves that exclave on its current release and is reported,
 * never thrown — one bad host must not stop the fleet.
 */
export async function updateAllExclaves(deps: ExclaveUpdateDeps): Promise<{
  updated: string[];
  failed: Array<{ id: string; name: string; error: string }>;
}> {
  const updated: string[] = [];
  const failed: Array<{ id: string; name: string; error: string }> = [];
  for (const row of listExclaveRows(deps.db)) {
    if (row.revoked_at) continue;
    try {
      await updateExclave(deps, row.id);
      updated.push(row.id);
    } catch (error) {
      failed.push({
        id: row.id,
        name: row.name,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }
  return { updated, failed };
}

/**
 * Restores the previous release and re-offers its identity.
 *
 * `allowDowngrade` is the operator's explicit consent: the running host is on a
 * newer version, and only this exception lets the updater install something it
 * would otherwise refuse as a downgrade. It is stored on the row (so the
 * manifest carries it) and cleared by the next successful promotion or build.
 */
export async function rollbackExclave(
  deps: ExclaveUpdateDeps,
  exclaveId: string,
): Promise<ExclaveRecord> {
  const row = getExclaveRow(deps.db, exclaveId);
  if (!row) throw new HttpError(404, "Exclave not found.");
  if (row.revoked_at) {
    throw new HttpError(409, "This exclave has been revoked and cannot be rolled back.");
  }
  if (row.previous_artifact_path === null || row.previous_artifact_version === null) {
    throw new HttpError(409, "This exclave has no previous release to roll back to.");
  }
  if (fileSize(row.previous_artifact_path) === null) {
    throw new HttpError(409, "The previous artifact is no longer on disk; rebuild the exclave.");
  }

  swapArtifactRelease(deps.db, row.id, row.previous_artifact_cert_fingerprint);
  return recordAfter(deps, row.id);
}

/** The release state of one exclave; `undefined` for an unknown id. */
export function releaseInfo(db: Database, exclaveId: string): ExclaveReleaseInfo | undefined {
  const row = getExclaveRow(db, exclaveId);
  if (!row) return undefined;
  return {
    exclaveId: row.id,
    productVersion: PRODUCT_VERSION,
    version: row.artifact_version,
    sha256: row.artifact_sha256,
    sizeBytes: row.artifact_size,
    allowDowngrade: row.artifact_allow_downgrade === 1,
    certFingerprint: row.artifact_cert_fingerprint,
    rollbackFingerprint: row.previous_artifact_cert_fingerprint,
    previous:
      row.previous_artifact_version === null && row.previous_artifact_path === null
        ? null
        : {
            version: row.previous_artifact_version,
            sha256: row.previous_artifact_sha256,
            sizeBytes: row.previous_artifact_size,
          },
  };
}

/** Re-reads the row, projects it and announces it — one shape for every mutation. */
function recordAfter(deps: ExclaveUpdateDeps, exclaveId: string): ExclaveRecord {
  const row = getExclaveRow(deps.db, exclaveId);
  if (!row) throw new HttpError(500, "Exclave row disappeared during an update.");
  const record = toExclaveRecord(row, deps.presence?.getPresence(exclaveId));
  deps.announce?.(record);
  return record;
}
