/**
 * The external secret-provider port.
 *
 * Nothing here knows about Bitwarden, HTTP, or any concrete CLI. It lives in
 * `core/providers/` so `features/sources` (implements drivers), `features/external`
 * (manages bindings), and `features/vault` (composes policy + value stores)
 * share the contract without importing each other.
 */

export type ProviderKind = "bitwarden-cli" | "http" | "vaultwarden";

export type FreshnessMode = "op" | "cache" | "local";

export interface ExternalRef {
  sourceId: string;
  ref: string;
  revision?: string;
}

export interface ProviderUri {
  uri: string;
  match?: string;
}

export interface ProviderSecretMeta {
  externalRef: string;
  type: string;
  fieldPresence: Record<string, boolean>;
  uris?: ProviderUri[];
  label?: string;
  collection?: string;
  revision?: string;
  updatedAt?: string;
  deletedAt?: string | null;
  decryptable: boolean;
}

export type ProviderError =
  | "not_found"
  | "deleted"
  | "field_missing"
  | "revision_mismatch"
  | "not_decryptable"
  | "locked"
  | "disabled"
  | "invalid_response"
  | "size"
  | "upstream_unavailable"
  | "upstream_auth"
  | "upstream_timeout"
  | "upstream_rate_limited";

export interface ProviderFailure {
  error: ProviderError;
  detail?: string;
}

export interface ProviderSuccess {
  fields: Record<string, string>;
  revision?: string;
  updatedAt?: string;
  freshness: FreshnessMode;
  syncedAt?: string | null;
}

export type ProviderReveal = ProviderSuccess | ProviderFailure;

export interface ProviderProbe {
  ok: boolean;
  status?: string;
  syncedAt?: string | null;
  detail?: string;
}

export type ProviderListResult = { items: ProviderSecretMeta[] } | ProviderFailure;

export interface SecretProvider {
  readonly kind: ProviderKind;
  probe(): Promise<ProviderProbe>;
  list(): Promise<ProviderListResult>;
  reveal(ref: ExternalRef): Promise<ProviderReveal>;
  dispose?(): void | Promise<void>;
}

export type RegistryErrorCode = "disabled" | "inflight_overflow";

export class RegistryError extends Error {
  readonly code: RegistryErrorCode;
  readonly sourceId: string;

  constructor(code: RegistryErrorCode, sourceId: string, message: string) {
    super(message);
    this.name = "RegistryError";
    this.code = code;
    this.sourceId = sourceId;
  }
}

export interface ProviderSlot {
  provider: SecretProvider;
  maxConcurrent: number;
}

export type ProviderLoader = (sourceId: string) => ProviderSlot | undefined;

export interface ProviderRegistry {
  withProvider<T>(sourceId: string, fn: (provider: SecretProvider) => Promise<T>): Promise<T>;
  invalidate(sourceId: string): void;
  dispose(): void;
}
