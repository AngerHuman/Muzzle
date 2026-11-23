export type ClientStatus = "active" | "revoked";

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

export interface ClientRecord {
  id: string;
  name: string;
  token: string;
  baseUrl: string;
  target: BuildTarget;
  createdAt: string;
  status: ClientStatus;
  sizeBytes: number;
  downloads: number;
  revokedAt?: string;
  connected: boolean;
  activeSessions: number;
  lastSeenAt: string | null;
}

export interface BuildClientInput {
  name: string;
  baseUrl: string;
  port: number;
  target: BuildTarget;
}

export interface BuildClientResponse {
  client: ClientRecord;
  fileName: string;
}

export interface ClientPresence {
  connected: boolean;
  activeSessions: number;
  lastSeenAt: string | null;
}

export const EMPTY_PRESENCE: ClientPresence = {
  connected: false,
  activeSessions: 0,
  lastSeenAt: null,
};

export interface ClientRow {
  id: string;
  name: string;
  token_hash: string;
  token_prefix: string;
  base_url: string;
  target: string;
  artifact_path: string | null;
  artifact_size: number;
  downloads: number;
  created_at: string;
  revoked_at: string | null;
}

export interface PresenceSource {
  getPresence(clientId: string): ClientPresence;
}

export interface NewClientRow {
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

export interface ClientCredentials {
  id: string;
  token: string;
  tokenHash: string;
  tokenPrefix: string;
  fileName: string;
}
