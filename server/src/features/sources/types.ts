import type { FreshnessMode } from "../../core/providers/port";

export const SOURCE_KINDS = ["bitwarden-cli", "vaultwarden"] as const;
export type SourceKind = (typeof SOURCE_KINDS)[number];

export const KNOWN_SOURCE_KINDS = ["bitwarden-cli", "http", "vaultwarden"] as const;

export interface BitwardenCliConfig {
  cliPath: string;
  appDataDir: string;
  env: Record<string, string>;
  timeoutMs?: number;
  outputCapBytes?: number;
}

export interface VaultwardenConfig {
  email: string;
  clientIdEnv?: string;
  clientSecretEnv?: string;
  masterPasswordEnv: string;
  timeoutMs?: number;
  outputCapBytes?: number;
}

export type SourceDriverConfig = BitwardenCliConfig | VaultwardenConfig;

export interface SourceRow {
  id: string;
  name: string;
  kind: string;
  base_url: string | null;
  config_json: string;
  credential_ref: string | null;
  refresh_mode: string;
  refresh_ttl_ms: number | null;
  max_concurrent: number;
  enabled: number;
  decryptable: number;
  last_sync_at: string | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

export interface SourceRecord {
  id: string;
  name: string;
  kind: SourceKind;
  baseUrl: string | null;
  enabled: boolean;
  decryptable: boolean;
  freshness: { mode: FreshnessMode; syncedAt: string | null };
  refreshTtlMs: number | null;
  maxConcurrent: number;
  credentialRef: string | null;
  config: Record<string, unknown>;
  status: string;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ValidatedSourceCreate {
  name: string;
  kind: SourceKind;
  baseUrl: string | null;
  config: SourceDriverConfig;
  credentialRef: string | null;
  refreshMode: FreshnessMode;
  refreshTtlMs: number | null;
  maxConcurrent: number;
  enabled: boolean;
}

export interface ValidatedSourcePatch {
  baseUrl?: string | null;
  config?: SourceDriverConfig;
  credentialRef?: string | null;
  refreshMode?: FreshnessMode;
  refreshTtlMs?: number | null;
  maxConcurrent?: number;
  enabled?: boolean;
}
