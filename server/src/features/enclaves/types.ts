export type EnclaveStatus = "active" | "revoked";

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

export interface EnclaveRecord {
  id: string;
  name: string;
  token: string;
  baseUrl: string;
  target: BuildTarget;
  createdAt: string;
  status: EnclaveStatus;
  sizeBytes: number;
  downloads: number;
  revokedAt?: string;
  connected: boolean;
  activeSessions: number;
  lastSeenAt: string | null;
  conflictCount: number;
  lastConflictAt: string | null;
}

export interface BuildEnclaveInput {
  name: string;
  baseUrl: string;
  port: number;
  target: BuildTarget;
}

export interface BuildEnclaveResponse {
  enclave: EnclaveRecord;
  fileName: string;
}

export interface EnclavePresence {
  connected: boolean;
  activeSessions: number;
  lastSeenAt: string | null;
}

export const EMPTY_PRESENCE: EnclavePresence = {
  connected: false,
  activeSessions: 0,
  lastSeenAt: null,
};

export interface EnclaveRow {
  id: string;
  name: string;
  token_hash: string;
  token_prefix: string;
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
  getPresence(enclaveId: string): EnclavePresence;
}

export interface NewEnclaveRow {
  id: string;
  name: string;
  tokenHash: string;
  tokenPrefix: string;
  baseUrl: string;
  target: BuildTarget;
  artifactPath: string;
  artifactSize: number;
  createdAt: string;
}

export interface EnclaveCredentials {
  id: string;
  token: string;
  tokenHash: string;
  tokenPrefix: string;
  fileName: string;
}
