/**
 * Host-level installation snippets for `muzzle-execd`: one systemd unit plus
 * the root-owned `grant-keys.json` example an operator copies into
 * `/etc/muzzle`.
 *
 * These strings are the single source of truth for the systemd unit and the
 * web console "Host setup" block: a unit that drifts between the binary and
 * the docs is how a pilot host ends up running with a directory no agent
 * group can traverse.
 *
 * The unit's paths and group default are DERIVED from the shared contract
 * modules (SSOT-12) — `@muzzle/protocol/host-state` (state dir, host-state
 * file) and `@muzzle/protocol/execd` (socket group) — so the generated unit
 * and the executor's compiled-in defaults cannot disagree.
 */

import { DEFAULT_EXECD_SOCKET_GROUP } from "./execd";
import { DEFAULT_HOST_STATE_PATH, EXECD_STATE_DIR_NAME } from "./host-state";

/** Where the unit belongs on a systemd host. */
export const EXECD_UNIT_PATH = "/etc/systemd/system/muzzle-execd.service";

/** The installed executor binary path (`0755 root:root`). */
export const EXECD_BINARY_PATH = "/usr/local/sbin/muzzle-execd";

/** The root-owned config directory the unit and the installer share. */
export const EXECD_CONFIG_DIR = "/etc/muzzle";

/** `/etc/muzzle/grant-keys.json` — the pinned grant-signing public keys. */
export const EXECD_GRANT_KEYS_PATH = "/etc/muzzle/grant-keys.json";

/** The only `v` field `grant-keys.json` may declare; bumped on any format change. */
export const GRANT_KEYS_VERSION = 1;

export interface ExecdUnitOptions {
  /** Installed binary path (`0755 root:root`). */
  binaryPath?: string;
  /** Root-owned config directory. */
  configDir?: string;
  /** Primary group of the service; also owns the runtime directory and socket. Defaults to DEFAULT_EXECD_SOCKET_GROUP. */
  socketGroup?: string;
  /** Runtime directory name under `/run` (created by systemd). */
  runtimeDir?: string;
  /** State directory name under `/var/lib` (created by systemd). Defaults to EXECD_STATE_DIR_NAME. */
  stateDir?: string;
}

/**
 * The unit is deliberately boring: `User=root` because the executor exists to
 * elevate, `Group=<socketGroup>` so the 0750 runtime directory and the 0660
 * socket share one traversable group. Configuration is a command-line
 * argument, never an embedded env: the binary carries no keys.
 *
 * The unit carries no sandboxing beyond the two explicitly neutral directives
 * below: the payload is spawned via `systemd-run --scope`, whose child is
 * forked inside this unit, so seccomp filters (`RestrictAddressFamilies`,
 * `SystemCallFilter`), mount-namespace options (`ProtectHome`,
 * `ProtectSystem`, …) and `UMask` are inherited by the payload and would
 * constrain the command, not just the daemon (e.g. `EAFNOSUPPORT` for
 * AF_INET/AF_INET6, read-only `/root`, 0640 file modes). Command policy
 * belongs to the Hub alone; the daemon itself still opens no network
 * listener. Every file the daemon creates is chmod'd explicitly, so no
 * restrictive umask is needed for its own hygiene.
 */
export function execdSystemdUnit(options: ExecdUnitOptions = {}): string {
  const binaryPath = options.binaryPath ?? EXECD_BINARY_PATH;
  const configDir = options.configDir ?? EXECD_CONFIG_DIR;
  const socketGroup = options.socketGroup ?? DEFAULT_EXECD_SOCKET_GROUP;
  const runtimeDir = options.runtimeDir ?? "muzzle";
  const stateDir = options.stateDir ?? EXECD_STATE_DIR_NAME;

  return [
    "[Unit]",
    "Description=Muzzle Host Root Executor (muzzle-execd)",
    "After=local-fs.target",
    "",
    "[Service]",
    "Type=simple",
    "User=root",
    `Group=${socketGroup}`,
    `RuntimeDirectory=${runtimeDir}`,
    "RuntimeDirectoryMode=0750",
    `StateDirectory=${stateDir}`,
    "StateDirectoryMode=0700",
    "ConfigurationDirectory=muzzle",
    "ConfigurationDirectoryMode=0755",
    `ExecStart=${binaryPath} \\`,
    `  --host ${DEFAULT_HOST_STATE_PATH} \\`,
    `  --keys ${configDir}/grant-keys.json`,
    "ExecReload=/bin/kill -HUP $MAINPID",
    "Restart=on-failure",
    "RestartSec=3",
    "# Deliberately NOT sandboxed (a `systemd-run --scope` child inherits the",
    "# unit's seccomp filter, mount namespace and umask, so any restrictive",
    "# directive here would also constrain the spawned command):",
    "PrivateTmp=no",
    "NoNewPrivileges=no",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
    "",
  ].join("\n");
}

/** One public grant key as served by `GET /api/sudo/signing-keys`. */
export interface ExecdGrantKey {
  kid: string;
  alg: string;
  pubPem: string;
}

export interface GrantKeysJsonOptions {
  /**
   * Append the trailing newline of the on-disk file format (default `true`).
   * REST callers (`GET /api/sudo/signing-keys` → `grantKeysJson`) pass
   * `false`: the public field carries the JSON without the newline, and a
   * refactor that lets the `\n` leak into the REST payload breaks the
   * characterization test, not the operators.
   */
  trailingNewline?: boolean;
}

/**
 * `/etc/muzzle/grant-keys.json`. Order is preserved so an operator can keep
 * `[old, new]` during the two-step rotation; comments are impossible in JSON,
 * so the README carries the explanation.
 */
export function grantKeysJson(
  keys: readonly ExecdGrantKey[],
  options: GrantKeysJsonOptions = {},
): string {
  const payload = {
    v: GRANT_KEYS_VERSION,
    keys: keys.map((key) => ({ kid: key.kid, alg: key.alg, pubPem: key.pubPem })),
  };
  const json = JSON.stringify(payload, null, 2);
  return options.trailingNewline === false ? json : `${json}\n`;
}
