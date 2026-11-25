export type ClientStatus = "active" | "revoked";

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

export interface SecretDraft {
  key: string;
  /** Empty on edit means "keep the stored value". */
  value: string;
  modes: SecretModes;
  allowedDomains: string[];
  allowedBins: string[];
}

export type SecretPatch = Partial<SecretDraft>;

export interface SessionUser {
  name: string;
  role: string;
}

export interface LoginResponse {
  user: SessionUser;
  expiresAt: string;
}

export const BUILD_TARGETS = [
  { value: "bun-linux-x64", label: "Linux x64", os: "Linux" },
  { value: "bun-linux-arm64", label: "Linux arm64", os: "Linux" },
  { value: "bun-darwin-arm64", label: "macOS arm64", os: "macOS" },
  { value: "bun-darwin-x64", label: "macOS x64", os: "macOS" },
  { value: "bun-windows-x64", label: "Windows x64", os: "Windows" },
] as const;

export type BuildTarget = (typeof BUILD_TARGETS)[number]["value"];

export function getTargetLabel(target: string): string {
  return BUILD_TARGETS.find((item) => item.value === target)?.label ?? target;
}

export function isBuildTarget(value: string): value is BuildTarget {
  return BUILD_TARGETS.some((item) => item.value === value);
}
