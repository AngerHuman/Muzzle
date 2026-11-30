import type { Database } from "bun:sqlite";
import type { ServerConfig } from "../../core/config";
import { HttpError } from "../../core/errors";
import {
  type ProviderError,
  type ProviderProbe,
  type ProviderRegistry,
  type ProviderSecretMeta,
  type ProviderSlot,
  RegistryError,
} from "../../core/providers/port";
import { isRecord } from "../../core/validation";
import { BitwardenCliDriver } from "./drivers/bitwarden-cli";
import { VaultwardenDriver } from "./drivers/vaultwarden";
import {
  deleteSourceRow,
  getSourceRow,
  getSourceRowByName,
  insertSourceRow,
  listCredentialRefs,
  listEnabledSourceRows,
  listSourceRows,
  recordSourceHealth,
  updateSourceRow,
} from "./repository";
import type {
  BitwardenCliConfig,
  SourceKind,
  SourceRecord,
  SourceRow,
  ValidatedSourceCreate,
  ValidatedSourcePatch,
} from "./types";
import { validateBitwardenCliConfig, validateVaultwardenConfig } from "./validation";

export function parseSourceConfig(row: SourceRow): BitwardenCliConfig {
  let raw: unknown;
  try {
    raw = JSON.parse(row.config_json);
  } catch {
    throw new HttpError(409, `Source "${row.name}" has an unreadable config.`);
  }
  try {
    return validateBitwardenCliConfig(raw);
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    throw new HttpError(409, `Source "${row.name}" has an invalid config: ${msg}`);
  }
}

export function loadProviderSlot(
  db: Database,
  sourceId: string,
  config: ServerConfig,
): ProviderSlot | undefined {
  const row = getSourceRow(db, sourceId);
  if (row?.enabled !== 1) return undefined;
  try {
    if (row.kind === "bitwarden-cli") {
      const driverConfig = parseSourceConfig(row);
      return {
        provider: new BitwardenCliDriver({
          config: driverConfig,
          credentialEnv: row.credential_ref,
          timeoutMs: config.sourceTimeoutMs,
          outputCapBytes: config.sourceOutputCapBytes,
        }),
        maxConcurrent: row.max_concurrent || config.sourceMaxConcurrent,
      };
    }
    if (row.kind === "vaultwarden" && row.base_url) {
      const raw = JSON.parse(row.config_json) as unknown;
      const vwConfig = validateVaultwardenConfig(raw);
      return {
        provider: new VaultwardenDriver({
          baseUrl: row.base_url,
          config: vwConfig,
          timeoutMs: config.sourceTimeoutMs,
          outputCapBytes: config.sourceOutputCapBytes,
        }),
        maxConcurrent: row.max_concurrent || config.sourceMaxConcurrent,
      };
    }
    return undefined;
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    console.warn(`[sources] no driver for "${row.name}": ${msg}`);
    return undefined;
  }
}

export function httpStatusForProvider(code: ProviderError | "inflight_overflow"): number {
  switch (code) {
    case "not_found":
    case "deleted":
      return 404;
    case "upstream_timeout":
      return 504;
    case "upstream_rate_limited":
    case "inflight_overflow":
      return 429;
    case "not_decryptable":
    case "disabled":
      return 409;
    default:
      return 502;
  }
}

function deriveStatus(row: SourceRow): string {
  if (row.enabled !== 1) return "disabled";
  if (row.decryptable === 0) return "locked";
  if (row.last_error) return "degraded";
  if (!row.last_sync_at) return "unprobed";
  return "ready";
}

function safeParse(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    return {};
  }
}

export function toSourceRecord(row: SourceRow): SourceRecord {
  const parsed = safeParse(row.config_json);
  return {
    id: row.id,
    name: row.name,
    kind: row.kind as SourceKind,
    baseUrl: row.base_url,
    enabled: row.enabled === 1,
    decryptable: row.decryptable === 1,
    freshness: {
      mode: row.refresh_mode === "op" ? "op" : "cache",
      syncedAt: row.last_sync_at,
    },
    refreshTtlMs: row.refresh_ttl_ms,
    maxConcurrent: row.max_concurrent,
    credentialRef: row.credential_ref,
    config: isRecord(parsed) ? parsed : {},
    status: deriveStatus(row),
    lastError: row.last_error,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function listSources(db: Database): SourceRecord[] {
  return listSourceRows(db).map(toSourceRecord);
}

export function getSource(db: Database, id: string): SourceRow | undefined {
  return getSourceRow(db, id);
}

export function createSource(db: Database, input: ValidatedSourceCreate): SourceRecord {
  if (getSourceRowByName(db, input.name)) {
    throw new HttpError(409, `A source named "${input.name}" already exists.`);
  }
  try {
    return toSourceRecord(insertSourceRow(db, input));
  } catch (error) {
    if (error instanceof Error && error.message.includes("UNIQUE constraint failed")) {
      throw new HttpError(409, `A source named "${input.name}" already exists.`);
    }
    throw error;
  }
}

export function updateSource(
  db: Database,
  row: SourceRow,
  patch: ValidatedSourcePatch,
  registry: ProviderRegistry,
): SourceRecord {
  const columns: Parameters<typeof updateSourceRow>[2] = {};
  if (patch.baseUrl !== undefined) columns.base_url = patch.baseUrl;
  if (patch.config !== undefined) columns.config_json = JSON.stringify(patch.config);
  if (patch.credentialRef !== undefined) columns.credential_ref = patch.credentialRef;
  if (patch.refreshMode !== undefined) columns.refresh_mode = patch.refreshMode;
  if (patch.refreshTtlMs !== undefined) columns.refresh_ttl_ms = patch.refreshTtlMs;
  if (patch.maxConcurrent !== undefined) columns.max_concurrent = patch.maxConcurrent;
  if (patch.enabled !== undefined) columns.enabled = patch.enabled ? 1 : 0;

  const updated = Object.keys(columns).length > 0 ? updateSourceRow(db, row, columns) : row;
  registry.invalidate(row.id);
  return toSourceRecord(updated);
}

export function deleteSource(
  db: Database,
  row: SourceRow,
  registry: ProviderRegistry,
): { id: string; name: string } {
  try {
    deleteSourceRow(db, row.id);
  } catch (error) {
    if (error instanceof Error && error.message.includes("FOREIGN KEY constraint failed")) {
      throw new HttpError(
        409,
        `Source "${row.name}" still has bound secrets. Unbind them before deleting.`,
      );
    }
    throw error;
  }
  registry.invalidate(row.id);
  return { id: row.id, name: row.name };
}

function truncate(text: string): string {
  return text.length <= 400 ? text : `${text.slice(0, 400)}…`;
}

export async function probeSource(
  db: Database,
  row: SourceRow,
  registry: ProviderRegistry,
): Promise<SourceRecord> {
  let probe: ProviderProbe;
  try {
    probe = await registry.withProvider(row.id, (provider) => provider.probe());
  } catch (error) {
    if (error instanceof RegistryError) {
      throw new HttpError(httpStatusForProvider(error.code), error.message);
    }
    probe = { ok: false, status: "failed", detail: error instanceof Error ? error.message : String(error) };
  }

  const updated = recordSourceHealth(db, row, {
    decryptable: probe.ok,
    syncedAt: probe.syncedAt ?? row.last_sync_at,
    lastError: probe.ok ? null : truncate(probe.detail ?? probe.status ?? "probe failed"),
  });
  return toSourceRecord(updated);
}

export async function listSourceItems(
  row: SourceRow,
  registry: ProviderRegistry,
): Promise<{ items: ProviderSecretMeta[]; total: number }> {
  try {
    const res = await registry.withProvider(row.id, (provider) => provider.list());
    if ("error" in res) {
      throw new HttpError(httpStatusForProvider(res.error), res.detail ?? res.error);
    }
    return { items: res.items, total: res.items.length };
  } catch (error) {
    if (error instanceof RegistryError) {
      throw new HttpError(httpStatusForProvider(error.code), error.message);
    }
    throw error;
  }
}

export interface SourceSyncReport {
  checked: number;
  degraded: number;
  disabled: number;
}

export async function runSourceSyncPass(
  db: Database,
  registry: ProviderRegistry,
): Promise<SourceSyncReport> {
  const report: SourceSyncReport = { checked: 0, degraded: 0, disabled: 0 };
  for (const row of listEnabledSourceRows(db)) {
    report.checked += 1;
    if (row.credential_ref && !(process.env[row.credential_ref] ?? "")) {
      updateSourceRow(db, row, {
        enabled: 0,
        last_error: `Environment variable ${row.credential_ref} is not set`,
      });
      registry.invalidate(row.id);
      report.disabled += 1;
      continue;
    }
    try {
      const probe = await registry.withProvider(row.id, (provider) => provider.probe());
      recordSourceHealth(db, row, {
        decryptable: probe.ok,
        syncedAt: probe.syncedAt ?? row.last_sync_at,
        lastError: probe.ok ? null : truncate(probe.detail ?? probe.status ?? "probe failed"),
      });
      if (!probe.ok) report.degraded += 1;
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      recordSourceHealth(db, row, {
        decryptable: false,
        syncedAt: row.last_sync_at,
        lastError: truncate(detail),
      });
      report.degraded += 1;
    }
  }
  return report;
}

export { listCredentialRefs, listEnabledSourceRows };
