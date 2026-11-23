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

export interface SecretModes {
  plain: boolean;
  inject: boolean;
  rest: boolean;
}

export interface SecretRecord {
  id: string;
  key: string;
  maskedValue: string;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
  updatedAt: string;
}

export interface SessionUser {
  name: string;
  role: string;
}

export interface LoginResponse {
  user: SessionUser;
  expiresAt: string;
}

export interface SessionResponse extends LoginResponse {
  authenticated: true;
}

export interface SessionRecord {
  id: string;
  clientId: string;
  clientName: string;
  connectedAt: string;
  disconnectedAt: string | null;
  lastHeartbeatAt: string;
  remoteAddr: string | null;
  userAgent: string | null;
  closeReason: string | null;
  durationSeconds: number | null;
}

export interface Stats {
  clients: { total: number; active: number; revoked: number; connected: number };
  secrets: { total: number };
  sessions: { active: number; total: number };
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
