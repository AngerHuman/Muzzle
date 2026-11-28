export type ExclaveStatus = "active" | "revoked";

export const BUILD_TARGETS = [
  "bun-linux-x64",
  "bun-linux-arm64",
  "bun-darwin-arm64",
  "bun-darwin-x64",
  "bun-windows-x64",
] as const;

export type BuildTarget = (typeof BUILD_TARGETS)[number];

export function isBuildTarget(value: unknown): value is BuildTarget {
  return typeof value === "string" && (BUILD_TARGETS as readonly string[]).includes(value);
}

export interface ExclaveRecord {
  id: string;
  name: string;
  token: string;
  baseUrl: string;
  target: BuildTarget;
  createdAt: string;
  status: ExclaveStatus;
  sizeBytes: number;
  downloads: number;
  revokedAt?: string;
  connected: boolean;
  activeSessions: number;
  lastSeenAt: string | null;
  conflictCount: number;
  lastConflictAt: string | null;
}

export interface BuildExclaveResponse {
  exclave: ExclaveRecord;
  fileName: string;
}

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
}

export interface PresenceSource {
  getPresence(exclaveId: string): ExclavePresence;
}

export interface NewExclaveRow {
  id: string;
  name: string;
  tokenHash: string;
  tokenPrefix: string;
  certFingerprint: string;
  baseUrl: string;
  target: BuildTarget;
  artifactPath: string;
  artifactSize: number;
  createdAt: string;
}

export interface ExclaveCredentials {
  id: string;
  token: string;
  tokenHash: string;
  tokenPrefix: string;
  /** Self-signed Ed25519 client certificate (PEM) for the exclave TCP channel. */
  clientCert: string;
  /** PKCS#8 PEM private key matching `clientCert`; embedded in the binary at build time. */
  clientKey: string;
  /** Normalized sha256 fingerprint of `clientCert`; stored server-side for mTLS lookup. */
  certFingerprint: string;
  fileName: string;
}
