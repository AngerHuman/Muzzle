import type { Database } from "bun:sqlite";
import { type SourceStatus, type SourceSyncReport, secretModesFromFlags } from "@muzzle/protocol";
import type { ServerConfig } from "../../core/config";
import { isSqliteConstraintError } from "../../core/db";
import { HttpError } from "../../core/errors";
import { httpStatusForProvider } from "../../core/providers/http-status";
import {
  type ProviderProbe,
  type ProviderRegistry,
  type ProviderSecretMeta,
  type ProviderSlot,
  RegistryError,
  type SourceDirectory,
} from "../../core/providers/port";
import { truncate } from "../../core/text";
import { isRecord } from "../../core/validation";
import type { SourceKindSpec } from "./driver-spec";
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
import { specFor } from "./specs";
import type {
  SourceDriverConfig,
  SourceKind,
  SourceRecord,
  SourceRow,
  ValidatedSourceCreate,
  ValidatedSourcePatch,
} from "./types";

function readConfig(spec: SourceKindSpec, row: SourceRow): SourceDriverConfig {
  let raw: unknown;
  try {
    raw = JSON.parse(row.config_json);
  } catch {
    throw new HttpError(409, `Source "${row.name}" has an unreadable config.`);
  }
  try {
    return spec.parseConfig(raw);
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
  const spec = specFor(row.kind);
  if (!spec) return undefined;
  if (spec.requiresBaseUrl && !row.base_url) return undefined;
  try {
    return spec.build({
      baseUrl: row.base_url,
      config: readConfig(spec, row),
      server: config,
      maxConcurrent: row.max_concurrent || config.sourceMaxConcurrent,
    });
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    console.warn(`[sources] no driver for "${row.name}": ${msg}`);
    return undefined;
  }
}

function deriveStatus(row: SourceRow): SourceStatus {
  if (row.enabled !== 1) return "disabled";
  if (!specFor(row.kind)) return "no_driver";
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

function redactedKey(name: string): string {
  return `has${name.charAt(0).toUpperCase()}${name.slice(1)}`;
}

export function toSourceRecord(row: SourceRow): SourceRecord {
  const spec = specFor(row.kind);
  const secretKeys = new Set(spec?.secretConfigKeys ?? []);
  // A kind with no driver in this build declares no secret set, so the loop
  // below would copy every stored value raw. Fail closed instead: no config
  // crosses the wire for a row this build cannot interpret.
  const parsed = spec ? safeParse(row.config_json) : {};
  const safeConfig: Record<string, unknown> = {};
  if (isRecord(parsed)) {
    for (const [k, v] of Object.entries(parsed)) {
      // Secret config values never cross the wire; only their presence does.
      // Which keys those are is declared by the kind's spec, so a second
      // provider cannot leak by being added.
      if (secretKeys.has(k)) {
        safeConfig[redactedKey(k)] = typeof v === "string" && v.length > 0;
        continue;
      }
      safeConfig[k] = v;
    }
  }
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
    defaultModes: secretModesFromFlags(row.default_plain, row.default_inject, row.default_browser),
    credentialRef: row.credential_ref,
    config: safeConfig,
    status: deriveStatus(row),
    lastError: row.last_error,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * The `SourceDirectory` port this feature publishes: a lookup and a health
 * recorder, not a read model. Consumers outside the feature get identity,
 * health and the default modes the import path applies to new rows.
 */
export function createSourceDirectory(db: Database): SourceDirectory {
  return {
    get(id) {
      const row = getSourceRow(db, id);
      if (!row) return undefined;
      return {
        id: row.id,
        name: row.name,
        enabled: row.enabled === 1,
        decryptable: row.decryptable === 1,
        syncedAt: row.last_sync_at,
        defaultModes: secretModesFromFlags(
          row.default_plain,
          row.default_inject,
          row.default_browser,
        ),
      };
    },
    listEnabled() {
      return listEnabledSourceRows(db).map((row) => ({
        id: row.id,
        name: row.name,
        enabled: true,
        decryptable: row.decryptable === 1,
        syncedAt: row.last_sync_at,
        defaultModes: secretModesFromFlags(
          row.default_plain,
          row.default_inject,
          row.default_browser,
        ),
      }));
    },
    recordHealth(id, health) {
      const row = getSourceRow(db, id);
      if (!row) return;
      recordSourceHealth(db, row, health);
    },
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
    if (isSqliteConstraintError(error, "UNIQUE")) {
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
  if (patch.name !== undefined) {
    // The name is the handle operators script against, so a rename must not
    // silently take a name another row already answers to.
    const clash = getSourceRowByName(db, patch.name);
    if (clash && clash.id !== row.id) {
      throw new HttpError(409, `A source named "${patch.name}" already exists.`);
    }
    columns.name = patch.name;
  }
  if (patch.baseUrl !== undefined) columns.base_url = patch.baseUrl;
  if (patch.config !== undefined) columns.config_json = JSON.stringify(patch.config);
  if (patch.credentialRef !== undefined) columns.credential_ref = patch.credentialRef;
  if (patch.refreshMode !== undefined) columns.refresh_mode = patch.refreshMode;
  if (patch.refreshTtlMs !== undefined) columns.refresh_ttl_ms = patch.refreshTtlMs;
  if (patch.maxConcurrent !== undefined) columns.max_concurrent = patch.maxConcurrent;
  if (patch.defaultModes !== undefined) {
    const modes = {
      ...secretModesFromFlags(row.default_plain, row.default_inject, row.default_browser),
      ...patch.defaultModes,
    };
    columns.default_plain = modes.plain ? 1 : 0;
    columns.default_inject = modes.inject ? 1 : 0;
    columns.default_browser = modes.browser ? 1 : 0;
  }
  if (patch.enabled !== undefined) columns.enabled = patch.enabled ? 1 : 0;

  let updated: SourceRow;
  try {
    updated = Object.keys(columns).length > 0 ? updateSourceRow(db, row, columns) : row;
  } catch (error) {
    // A second writer between the check above and this UPDATE still loses the
    // race, and the operator should see the same 409 as the first one would.
    if (isSqliteConstraintError(error, "UNIQUE")) {
      throw new HttpError(409, `A source named "${patch.name ?? row.name}" already exists.`);
    }
    throw error;
  }
  // A rename or a default-modes change is pure policy: it needs no new driver
  // and would throw away an unlocked Vaultwarden key for nothing.
  const touchesDriver =
    patch.baseUrl !== undefined ||
    patch.config !== undefined ||
    patch.credentialRef !== undefined ||
    patch.refreshMode !== undefined ||
    patch.refreshTtlMs !== undefined ||
    patch.maxConcurrent !== undefined ||
    patch.enabled !== undefined;
  if (touchesDriver) registry.invalidate(row.id);
  return toSourceRecord(updated);
}

export function deleteSource(
  db: Database,
  row: SourceRow,
  registry: ProviderRegistry,
  options?: { force?: boolean; onForceUnbind?: (sourceId: string) => number },
): { id: string; name: string; unbound: number } {
  let unbound = 0;
  try {
    db.transaction(() => {
      if (options?.force && options.onForceUnbind) {
        unbound = options.onForceUnbind(row.id);
      }
      deleteSourceRow(db, row.id);
    })();
  } catch (error) {
    if (isSqliteConstraintError(error, "FOREIGN KEY")) {
      throw new HttpError(
        409,
        `Source "${row.name}" still has bound secrets. Unbind them before deleting.`,
      );
    }
    throw error;
  }
  registry.invalidate(row.id);
  return { id: row.id, name: row.name, unbound };
}

function requireDriver(row: SourceRow): void {
  if (specFor(row.kind)) return;
  throw new HttpError(
    409,
    `Source "${row.name}" uses kind "${row.kind}", which this build has no driver for.`,
  );
}

export async function probeSource(
  db: Database,
  row: SourceRow,
  registry: ProviderRegistry,
): Promise<SourceRecord> {
  requireDriver(row);
  let probe: ProviderProbe;
  try {
    probe = await registry.withProvider(row.id, (provider) => provider.probe());
  } catch (error) {
    if (error instanceof RegistryError) {
      throw new HttpError(httpStatusForProvider(error.code), error.message);
    }
    probe = {
      ok: false,
      status: "failed",
      detail: error instanceof Error ? error.message : String(error),
    };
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
  requireDriver(row);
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

export type { SourceSyncReport };

export async function runSourceSyncPass(
  db: Database,
  registry: ProviderRegistry,
): Promise<SourceSyncReport> {
  const report: SourceSyncReport = { checked: 0, degraded: 0 };
  for (const row of listEnabledSourceRows(db)) {
    report.checked += 1;
    if (!specFor(row.kind)) {
      updateSourceRow(db, row, { last_error: `No driver for kind "${row.kind}" in this build` });
      registry.invalidate(row.id);
      report.degraded += 1;
      continue;
    }
    if (row.credential_ref && !(process.env[row.credential_ref] ?? "")) {
      // A missing credential is a health fact, not a switch: the variable can
      // appear later (container start order), and disabling the row here would
      // make a PATCH the only way back.
      updateSourceRow(db, row, {
        last_error: `Environment variable ${row.credential_ref} is not set`,
      });
      registry.invalidate(row.id);
      report.degraded += 1;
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
