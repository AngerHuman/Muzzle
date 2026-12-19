import { existsSync } from "node:fs";
import type { HostState } from "@muzzle/protocol/host-state";
import { type ExecdRuntimeConfig, type GrantKeySet, loadGrantKeys, loadHostState } from "./config";

/** One immutable { config, host, keys } generation; SIGHUP swaps the reference in one assignment. */
export interface HostSnapshot {
  readonly config: ExecdRuntimeConfig;
  readonly host: HostState;
  readonly keys: GrantKeySet;
}

/**
 * Deep freeze: keep-previous reload reuses the previous host/keys objects BY
 * IDENTITY, so every nested surface must be read-only at runtime (freeze is
 * shallow).
 */
export function createHostSnapshot(
  config: ExecdRuntimeConfig,
  host: HostState,
  keys: GrantKeySet,
): HostSnapshot {
  Object.freeze(config);
  Object.freeze(host.allowedUids);
  Object.freeze(host.allowedExclaves);
  Object.freeze(host);
  for (const key of keys.keys) Object.freeze(key);
  Object.freeze(keys.keys);
  Object.freeze(keys);
  return Object.freeze({ config, host, keys });
}

export interface SnapshotReloadResult {
  snapshot: HostSnapshot;
  errors: string[];
}

/**
 * The SIGHUP decision before the swap: a broken keys/host file keeps the previous
 * half, a deleted keys file is explicit deny-all, a changed hostId is refused.
 */
export function reloadSnapshot(
  options: { hostPath: string; keysPath: string },
  current: HostSnapshot,
  loaderOptions?: { enforcePermissions?: boolean },
): SnapshotReloadResult {
  const errors: string[] = [];

  let keys = current.keys;
  try {
    keys = existsSync(options.keysPath)
      ? loadGrantKeys(options.keysPath, loaderOptions)
      : { keys: [] };
  } catch (error) {
    errors.push(
      `${options.keysPath} rejected, keeping previous keys: ` +
        `${error instanceof Error ? error.message : String(error)}`,
    );
  }

  let host = current.host;
  try {
    const next = loadHostState(options.hostPath, loaderOptions);
    if (next.hostId !== current.host.hostId) {
      errors.push(
        `${options.hostPath} hostId changed (${current.host.hostId} -> ${next.hostId}), keeping previous state: ` +
          "hostId is immutable, recreate the host pairing instead of renaming it.",
      );
    } else {
      host = next;
    }
  } catch (error) {
    errors.push(
      `${options.hostPath} rejected, keeping previous state: ` +
        `${error instanceof Error ? error.message : String(error)}`,
    );
  }

  return { snapshot: createHostSnapshot(current.config, host, keys), errors };
}
