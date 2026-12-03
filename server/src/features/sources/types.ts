import type { FreshnessMode, ProviderDefaultModes } from "../../core/providers/port";
import type { VaultwardenConfig } from "./drivers/vaultwarden-config";

export type { VaultwardenConfig };
export const SOURCE_KINDS = ["vaultwarden"] as const;
export type SourceKind = (typeof SOURCE_KINDS)[number];

export const KNOWN_SOURCE_KINDS = ["vaultwarden", "http"] as const;

export type SourceDriverConfig = VaultwardenConfig;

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
  default_plain: number;
  default_inject: number;
  default_rest: number;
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
  /** Modes a newly imported item of this source receives. */
  defaultModes: ProviderDefaultModes;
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
  defaultModes: ProviderDefaultModes;
  enabled: boolean;
}

export interface ValidatedSourcePatch {
  name?: string;
  baseUrl?: string | null;
  config?: SourceDriverConfig;
  credentialRef?: string | null;
  refreshMode?: FreshnessMode;
  refreshTtlMs?: number | null;
  maxConcurrent?: number;
  /** Partial default-modes update; applied to future imports only. */
  defaultModes?: Partial<ProviderDefaultModes>;
  enabled?: boolean;
}
