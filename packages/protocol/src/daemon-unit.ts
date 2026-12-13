/**
 * Host-level installation snippets for `muzzle-execd`: one systemd unit plus
 * the root-owned `grant-keys.json` example an operator copies into
 * `/etc/muzzle`.
 *
 * These strings are the single source of truth for the systemd unit and the
 * web console "Host setup" block: a unit that drifts between the binary and
 * the docs is how a pilot host ends up running with a directory no agent
 * group can traverse.
 */

/** Where the unit belongs on a systemd host. */
export const EXECD_UNIT_PATH = "/etc/systemd/system/muzzle-execd.service";

export interface ExecdUnitOptions {
  /** Installed binary path (`0755 root:root`). */
  binaryPath?: string;
  /** Root-owned config directory. */
  configDir?: string;
  /** Primary group of the service; also owns the runtime directory and socket. */
  socketGroup?: string;
  /** Runtime directory name under `/run` (created by systemd). */
  runtimeDir?: string;
  /** State directory name under `/var/lib` (created by systemd). */
  stateDir?: string;
}

/**
 * The unit is deliberately boring: `User=root` because the executor exists to
 * elevate, `Group=<socketGroup>` so the 0750 runtime directory and the 0660
 * socket share one traversable group, and no network address family beyond
 * AF_UNIX/AF_NETLINK (`systemd-run` needs the latter). Configuration is a
 * command-line argument, never an embedded env: the binary carries no keys.
 */
export function execdSystemdUnit(options: ExecdUnitOptions = {}): string {
  const binaryPath = options.binaryPath ?? "/usr/local/sbin/muzzle-execd";
  const configDir = options.configDir ?? "/etc/muzzle";
  const socketGroup = options.socketGroup ?? "muzzle-sudo";
  const runtimeDir = options.runtimeDir ?? "muzzle";
  const stateDir = options.stateDir ?? "muzzle-execd";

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
    `  --host /var/lib/muzzle-execd/host.json \\`,
    `  --keys ${configDir}/grant-keys.json`,
    "ExecReload=/bin/kill -HUP $MAINPID",
    "Restart=on-failure",
    "RestartSec=3",
    "UMask=0027",
    "# Hardening (compatible with launching systemctl from the executor):",
    "PrivateTmp=no",
    "ProtectHome=read-only",
    "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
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
    v: 1,
    keys: keys.map((key) => ({ kid: key.kid, alg: key.alg, pubPem: key.pubPem })),
  };
  const json = JSON.stringify(payload, null, 2);
  return options.trailingNewline === false ? json : `${json}\n`;
}
