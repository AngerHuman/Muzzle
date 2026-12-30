import type { BuildTarget } from "@muzzle/protocol";
import { SHA256_HEX_LENGTH, SHA256_HEX_RE } from "@muzzle/protocol/wire-shapes";

export type { BuildExclaveResponse, ExclaveRecord, ExclaveStatus } from "@muzzle/protocol";
export { BUILD_TARGETS } from "@muzzle/protocol";
export type { BuildTarget };

/** A sha256 hex digest, as stored and compared for certificates and pins — the shared wire shape. */
export { SHA256_HEX_LENGTH, SHA256_HEX_RE };

export interface ExclavePresence {
  connected: boolean;
  activeSessions: number;
  lastSeenAt: string | null;
}

export interface ExclaveRow {
  id: string;
  name: string;
  token_hash: string;
  token_prefix: string;
  cert_fingerprint: string | null;
  base_url: string;
  target: string;
  artifact_path: string | null;
  artifact_size: number;
  downloads: number;
  conflict_count: number;
  last_conflict_at: string | null;
  created_at: string;
  revoked_at: string | null;
  /** ISO timestamp of the last successful mTLS handshake (rotation gate liveness). */
  last_seen_at: string | null;
  /**
   * sha256 over the sorted fingerprints of the server-pin set the connected
   * binary attested in `Attest.pins`; null when the binary never attested a
   * pin set (rotation gate upgrade check).
   */
  last_pins_hash: string | null;
  /** Last non-empty `Attest.posture` accepted from the exclave, serialized; null when never attested. */
  last_posture_json: string | null;
  /** ISO timestamp of the posture write; null when never attested. */
  last_posture_at: string | null;
  /**
   * Product version the binary last attested in `Attest.binaryVersion`; null
   * when it never reported a valid one. Telemetry only — no handshake reads it.
   */
  binary_version: string | null;
  /** Sudo gate toggle; 0 = off (fail-closed default), 1 = operator-enabled. */
  sudo_enabled: number;
  /** Sudo decision policy; only `always` is open, the CHECK admits all three. */
  sudo_policy: string;
  /** JSON array of allowed binaries; `[]` denies everything, `"*"` allows any. */
  sudo_allowed_bins: string;
  /** ISO expiry of a `lease`-policy grant window; null for the other policies. */
  sudo_lease_expires_at: string | null;
  /**
   * Self-update release metadata (`docs/design/self-update.md`). `artifact_version`
   * is the product version embedded in the offered artifact; NULL means the row
   * predates release metadata (or has no artifact), which keeps it out of
   * `update.check` — the Hub cannot label a binary it did not build.
   */
  artifact_version: string | null;
  /** sha256 of the offered artifact file (lowercase hex); computed on first check when NULL. */
  artifact_sha256: string | null;
  /**
   * The client-certificate fingerprint the offered artifact carries; null for
   * enrollment-era artifacts (0.10.10 T24b), which carry no identity — the
   * running binary's fingerprint arrives through CSR enrollment instead.
   */
  artifact_cert_fingerprint: string | null;
  /** 1 = an operator rolled this exclave back, so a lower version may install once. */
  artifact_allow_downgrade: number;
  /** The artifact offered before the last update (the rollback target). */
  previous_artifact_path: string | null;
  previous_artifact_version: string | null;
  previous_artifact_sha256: string | null;
  previous_artifact_size: number;
  previous_artifact_cert_fingerprint: string | null;
  /** A rebuilt identity, accepted until its first successful handshake promotes it. */
  next_cert_fingerprint: string | null;
  /** The identity that was current before the last promotion; accepted during grace. */
  previous_cert_fingerprint: string | null;
  /** ISO end of the grace window for `previous_cert_fingerprint`; NULL = no window. */
  previous_cert_expires_at: string | null;
}

export interface PresenceSource {
  getPresence(exclaveId: string): ExclavePresence;
}

export interface NewExclaveRow {
  id: string;
  name: string;
  tokenHash: string;
  tokenPrefix: string;
  /**
   * Fingerprint of the embedded client certificate; null for enrollment-era
   * artifacts, which carry no identity — the fingerprint arrives later through
   * CSR enrollment (`recordEnrolledIdentity`).
   */
  certFingerprint: string | null;
  baseUrl: string;
  target: BuildTarget;
  artifactPath: string;
  artifactSize: number;
  /** Product version embedded in the artifact (the building Hub's version). */
  artifactVersion: string;
  /** sha256 of the artifact file (lowercase hex), computed right after the build. */
  artifactSha256: string;
  /** Fingerprint of the client certificate the artifact carries; null when it carries none. */
  artifactCertFingerprint: string | null;
  createdAt: string;
}

export interface ExclaveCredentials {
  id: string;
  token: string;
  tokenHash: string;
  tokenPrefix: string;
  /**
   * Self-signed client certificate (PEM) for the exclave TCP channel; ML-DSA-65
   * by default. Present only for legacy-embed builds
   * (`config.exclaveLegacyEmbed`); enrollment-era builds carry no identity and
   * the binary enrolls at first run instead.
   */
  clientCert?: string;
  /** PKCS#8 PEM private key matching `clientCert`; embedded in legacy-embed binaries only. */
  clientKey?: string;
  /** Normalized sha256 fingerprint of `clientCert`; stored server-side for mTLS lookup. */
  certFingerprint?: string;
  fileName: string;
}
