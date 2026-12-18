import { existsSync } from "node:fs";
import type { HostState } from "@muzzle/protocol/host-state";
import { type ExecdRuntimeConfig, type GrantKeySet, loadGrantKeys, loadHostState } from "./config";

/**
 * `HostSnapshot` — the immutable { config, keys, policy } triple the ticket
 * asks for, in this codebase's names:
 *
 * - `config` — the compiled-in ceilings (`EXECD_DEFAULTS` plus the CLI path
 *   overrides); immutable across reloads by construction;
 * - `keys` — the pinned grant-signing public keys (`grant-keys.json`);
 * - `host` — fills the ticket's *policy* slot: `host.json`'s `allowedUids` /
 *   `allowedExclaves` are the only host-side policy input. There is no local
 *   command policy file — the Hub is the only command-policy source — so the
 *   host state allow-lists are what a SIGHUP can change.
 *
 * A snapshot is a frozen value, never mutated in place: SIGHUP builds a NEW
 * snapshot and swaps the holder's reference in one assignment, so a request
 * in flight keeps reading one consistent generation (config + host + keys
 * from the same instant) while the next request sees the new one. The
 * keep-previous / deny-all reload semantics live in `reloadState` below and
 * are unchanged by the swap.
 */
export interface HostSnapshot {
  readonly config: ExecdRuntimeConfig;
  readonly host: HostState;
  readonly keys: GrantKeySet;
}

/**
 * Builds a frozen snapshot. The freeze is DEEP, not just on the outer
 * object: a generation is read-only at runtime, so every nested mutable
 * surface (the config, the host object and its two allow lists, the key set
 * object, its array and each key entry) is frozen explicitly —
 * `Object.freeze` is shallow, and freezing a wrapper would leave the
 * contents writable under an in-flight reader. Identities are preserved:
 * freezing is idempotent, so the keep-previous reload path can hand the
 * previous generation's host/keys straight into the next snapshot, and the
 * config object is the same reference across every generation.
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

/**
 * The single mutable reference the whole daemon shares. `swap` is one
 * assignment — atomic with respect to every reader, because readers either
 * hold the old frozen value or the new one, never a mix.
 */
export class HostSnapshotHolder {
  private current: HostSnapshot;

  constructor(initial: HostSnapshot) {
    this.current = initial;
  }

  get(): HostSnapshot {
    return this.current;
  }

  swap(next: HostSnapshot): void {
    this.current = next;
  }
}

/** The state a SIGHUP produces: reloaded host/keys plus any journald lines. */
export interface ReloadResult {
  host: HostState;
  keys: GrantKeySet;
  errors: string[];
}

/**
 * Pure SIGHUP decision, extracted so the keep-old rules are testable without a
 * live socket or root:
 * - a broken `grant-keys.json` keeps the previous key set (a typo must not take
 *   a working host offline);
 * - a deleted `grant-keys.json` becomes the empty set (explicit deny-all);
 * - a broken `host.json` keeps the previous state (admit the uids/exclaves the
 *   host was already serving rather than locking every agent out);
 * - a `host.json` whose `hostId` changed is refused outright: every signed
 *   grant is bound to the old id, so accepting the new one would silently
 *   invalidate the whole host identity mid-flight;
 * - a deleted `host.json` is an error, not an empty state: an absent file means
 *   the operator removed the host pairing, which needs a restart to be
 *   deliberate.
 */
export function reloadState(
  options: { hostPath: string; keysPath: string },
  current: { host: HostState; keys: GrantKeySet },
  loaderOptions?: { enforcePermissions?: boolean },
): ReloadResult {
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

  return { host, keys, errors };
}

/** The result of a SIGHUP at the snapshot level: the next generation + errors. */
export interface SnapshotReloadResult {
  snapshot: HostSnapshot;
  errors: string[];
}

/**
 * Builds the next snapshot generation from the current one. The config rides
 * over untouched (it is compiled in; a reload never widens a ceiling), the
 * host/keys follow `reloadState`'s keep-previous/deny-all rules, and the
 * result is a fresh frozen value — the holder's `swap` is then the whole
 * reload.
 */
export function reloadSnapshot(
  options: { hostPath: string; keysPath: string },
  current: HostSnapshot,
  loaderOptions?: { enforcePermissions?: boolean },
): SnapshotReloadResult {
  const next = reloadState(options, { host: current.host, keys: current.keys }, loaderOptions);
  return {
    snapshot: createHostSnapshot(current.config, next.host, next.keys),
    errors: next.errors,
  };
}
