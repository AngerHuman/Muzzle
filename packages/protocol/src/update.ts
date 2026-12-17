/**
 * The self-update contract (`docs/design/self-update.md`): the manifest the Hub
 * offers one exclave, the chunked transfer that carries the artifact over the
 * existing mTLS ops plane, and the updater state an exclave reports back in its
 * posture.
 *
 * Pure data and guards — no Node, no server imports — so the Hub, the exclave
 * binary and the console read one shape. There is no protocol version here: the
 * manifest is addressed to the certificate that asked for it, which is the
 * whole authorization model.
 */

import { compareProductVersions, PRODUCT_VERSION_RE } from "./vocabulary";

/** The product SemVer an artifact carries, validated by every reader. */
export const UPDATE_VERSION_RE = PRODUCT_VERSION_RE;

/** sha256 of a downloaded artifact, lowercase hex (the only shape accepted). */
export const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/**
 * Where an exclave's updater stands. `idle` and `downloading` are transient,
 * `staged` means the verified binary is on disk and waits for an idle moment,
 * `failed` keeps the last error until the next successful stage.
 */
export const UPDATE_STATUSES = ["idle", "downloading", "staged", "failed"] as const;
export type UpdateStatus = (typeof UPDATE_STATUSES)[number];

export function isUpdateStatus(value: unknown): value is UpdateStatus {
  return typeof value === "string" && (UPDATE_STATUSES as readonly string[]).includes(value);
}

/**
 * The Hub's offer for one exclave. `version` is the product version embedded in
 * the artifact itself, not the version of the Hub serving it: an artifact built
 * by an older Hub stays honestly labelled, and the exclave's post-download
 * `--self-check` compares itself against this same value.
 */
export interface UpdateManifest {
  version: string;
  /** sha256 of the whole artifact file, lowercase hex. */
  sha256: string;
  sizeBytes: number;
  /**
   * Set only when an operator deliberately rolled this exclave back. Without
   * it an exclave refuses to install anything it cannot order above its own
   * version, so a stale or rolled-back manifest can never downgrade a host.
   */
  allowDowngrade: boolean;
}

/**
 * One chunk of the artifact. `offset`/`length` are byte positions in the file;
 * the answer is base64 because the ops plane is JSON, cached in the Hub only
 * for the duration of the answer.
 */
export interface UpdateChunk {
  offset: number;
  /** Raw artifact bytes, base64 (`index` is byte 0 of the file at `offset: 0`). */
  dataBase64: string;
  /** True when this chunk reached the end of the file. */
  eof: boolean;
  sizeBytes: number;
}

/** Largest raw chunk an exclave asks for: base64 stays well inside the ops frame cap. */
export const MAX_UPDATE_CHUNK_BYTES = 48 * 1024;

/**
 * Hard ceiling on an artifact this product will download: a compiled Bun binary
 * plus the embedded identity is tens of MiB, so a manifest claiming more is a
 * defect (or an attack), not an update.
 */
export const MAX_UPDATE_ARTIFACT_BYTES = 512 * 1024 * 1024;

/** `--self-check` gets its own deadline: it must never hang the updater. */
export const SELF_CHECK_TIMEOUT_MS = 15_000;

/** Default self-update poll interval (5–15 min with jitter, see the updater). */
export const UPDATE_POLL_MIN_MS = 5 * 60 * 1000;
export const UPDATE_POLL_MAX_MS = 15 * 60 * 1000;

/**
 * The updater facts an exclave attests in `Attest.posture`. Every field is
 * optional: a binary that predates self-update attests none of them, and the
 * Hub must keep accepting that posture unchanged.
 */
export interface ExclaveUpdateState {
  /** Product version of the verified binary waiting for an idle moment. */
  stagedVersion?: string;
  /** Where the updater stands right now. */
  updateStatus?: UpdateStatus;
  /** Human-readable reason of the last failure (already trimmed for the wire). */
  updateError?: string;
  /** sha256 of the binary this process is running. */
  binarySha256?: string;
}

/**
 * The release the Hub currently offers one exclave (`GET
 * /api/exclaves/:id/release`). Absent fields mean "this Hub has no such
 * artifact": a legacy row built before release metadata existed, or an exclave
 * that was never built.
 */
export interface ExclaveReleaseInfo {
  exclaveId: string;
  /** The Hub's own product version — what a rebuild would embed. */
  productVersion: string;
  /** The artifact the Hub hands out on `update.check`. */
  version: string | null;
  sha256: string | null;
  sizeBytes: number;
  /** An operator rolled this exclave back; a lower version may install. */
  allowDowngrade: boolean;
  /** Fingerprint of the certificate the offered artifact carries, when known. */
  certFingerprint: string | null;
  /**
   * Fingerprint of the artifact one step back, kept for `rollback`; null when
   * there is nothing to roll back to.
   */
  rollbackFingerprint: string | null;
  previous: {
    version: string | null;
    sha256: string | null;
    sizeBytes: number;
  } | null;
}

/**
 * Whether `manifest` is an acceptable install for an exclave currently running
 * `currentVersion`. The rules, in order:
 *
 * - the manifest must be a product SemVer (an unorderable version is refused —
 *   the exclave cannot prove it is not a downgrade);
 * - a strictly newer version installs;
 * - an older version installs only when the Hub explicitly allows a downgrade
 *   (an operator rollback);
 * - an equal version is not an update and is never installed.
 *
 * A `currentVersion` the exclave cannot parse (e.g. `unknown` for a binary built
 * without one) accepts any newer-or-equal offer, because refusing would strand a
 * binary that was never given a version at all.
 */
export function isUpdateAcceptable(
  manifest: UpdateManifest,
  currentVersion: string,
): "install" | "current" | "downgrade" | "unorderable" {
  const order = compareProductVersions(manifest.version, currentVersion);
  if (order === null) {
    // One side is not a product SemVer. A manifest that is not one is never
    // installable; an exclave whose own version is unorderable (a local build
    // reporting `unknown`) has no baseline to protect, so a valid manifest is
    // the only thing that can move it forward at all.
    if (!UPDATE_VERSION_RE.test(manifest.version)) return "unorderable";
    return isKnownVersion(currentVersion) ? "unorderable" : "install";
  }
  if (order > 0) return "install";
  if (order === 0) return "current";
  return manifest.allowDowngrade ? "install" : "downgrade";
}

function isKnownVersion(value: string): boolean {
  return compareProductVersions(value, value) !== null;
}
