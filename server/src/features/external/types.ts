import type { FreshnessMode } from "../../core/providers/port";
import type { LoginUri, SecretType } from "../secrets";

export interface BindingRow {
  secret_id: string;
  source_id: string;
  external_ref: string;
  item_type: string;
  presence_json: string;
  uris_json: string;
  revision: string | null;
  external_updated_at: string | null;
  external_deleted_at: string | null;
  last_check_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface BindingView {
  secretId: string;
  sourceId: string;
  sourceName: string;
  sourceEnabled: boolean;
  decryptable: boolean;
  refreshMode: FreshnessMode;
  syncedAt: string | null;
  externalRef: string;
  itemType: SecretType;
  presence: Record<string, boolean>;
  uris: LoginUri[];
  revision: string | null;
  updatedAt: string | null;
  deletedAt: string | null;
  lastCheckAt: string | null;
}

export interface PresenceSyncReport {
  sourceId: string;
  checked: number;
  applied: number;
  missing: string[];
}
