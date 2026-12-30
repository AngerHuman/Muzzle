/**
 * The external secret-provider port.
 *
 * Nothing here knows about Bitwarden, HTTP, or any concrete CLI — not even by
 * name: provider identity is a feature concern (`features/sources/specs.ts`).
 * It lives in
 * `core/providers/` so `features/sources` (implements drivers), `features/external`
 * (manages bindings), and `features/vault` (composes policy + value stores)
 * share the contract without importing each other.
 */

import type { FreshnessMode, SecretModes } from "@muzzle/protocol";

export type { FreshnessMode };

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
  /**
   * Every field this item can serve, and nothing else. A field the provider
   * omits is reported to the operator as EMPTY, so `list()` must declare the
   * whole payload it is willing to reveal — `{}` means "no readable fields".
   */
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
  | "missing"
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
  probe(): Promise<ProviderProbe>;
  list(): Promise<ProviderListResult>;
  /**
   * `signal` (T21) is the Hub-internal op-cancellation signal of the calling
   * op, when one is attached: an aborted reveal must stop the upstream fetch.
   * Hub-internal only — never on the wire, never logged.
   */
  reveal(ref: ExternalRef, signal?: AbortSignal): Promise<ProviderReveal>;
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
  /**
   * `signal` (T21) is passed through to `fn` as its second argument so the
   * caller's op-cancellation signal reaches the provider fetch; the
   * concurrency accounting is unchanged.
   */
  withProvider<T>(
    sourceId: string,
    fn: (provider: SecretProvider, signal?: AbortSignal) => Promise<T>,
    signal?: AbortSignal,
  ): Promise<T>;
  invalidate(sourceId: string): void;
  dispose(): void;
}

/**
 * What a feature may learn about a secret source without owning the table.
 *
 * `features/external` needs to resolve a source and walk the enabled ones; it
 * used to import those functions straight from `features/sources`, which made
 * one feature depend on another for a lookup. The directory is a port: the
 * owning feature implements it, the composition root injects it, and consumers
 * see only this shape.
 *
 * Deliberately narrow — identity, health, and the default modes the import path
 * applies to newly created rows. A consumer that needs more (refresh policy,
 * config) should get a purpose-built port instead of a wider view of the row.
 */
/** The wire `SecretModes` shape, named by the role it plays on the provider port. */
export type ProviderDefaultModes = SecretModes;

export interface SourceView {
  id: string;
  name: string;
  enabled: boolean;
  decryptable: boolean;
  syncedAt: string | null;
  defaultModes: ProviderDefaultModes;
}

export interface SourceHealthUpdate {
  decryptable: boolean;
  syncedAt: string | null;
  lastError: string | null;
}

export interface SourceDirectory {
  get(id: string): SourceView | undefined;
  listEnabled(): SourceView[];
  recordHealth(id: string, health: SourceHealthUpdate): void;
}
