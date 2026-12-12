/**
 * Host-level installation snippets for `muzzle-execd`: one systemd unit plus
 * the three root-owned config examples an operator copies into `/etc/muzzle`.
 *
 * These strings are the single source of truth for both `muzzle-execd
 * --print-unit` and the Phase 4 web console "Host setup" block: a unit that
 * drifts between the binary and the docs is how a pilot host ends up running
 * with a directory no agent group can traverse.
 */

import { DEFAULT_EXECD_SOCKET_PATH } from "./execd";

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
    `  --config ${configDir}/executor.json \\`,
    `  --keys ${configDir}/grant-keys.json \\`,
    `  --policy ${configDir}/sudo-policy.json`,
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

export interface ExecdExecutorConfigOptions {
  hostId?: string;
  allowedUids?: number[];
}

/** `/etc/muzzle/executor.json` example; the host id is generated at install time. */
export function executorJsonExample(options: ExecdExecutorConfigOptions = {}): string {
  const payload = {
    v: 1,
    hostId: options.hostId ?? "host_0194f0c0-1111-7222-8333-444455556666",
    socketPath: DEFAULT_EXECD_SOCKET_PATH,
    socketGroup: "muzzle-sudo",
    jtiDbPath: "/var/lib/muzzle-execd/jti.db",
    allowedUids: options.allowedUids ?? [1000],
    maxGrantTtlSec: 60,
    clockSkewSec: 5,
    maxConcurrentExecs: 2,
    maxConcurrentPerUid: 2,
    defaultTimeoutMs: 60_000,
    maxTimeoutMs: 600_000,
    maxOutputBytes: 1_048_576,
    useSystemdScope: true,
  };
  return `${JSON.stringify(payload, null, 2)}\n`;
}

/**
 * `/etc/muzzle/sudo-policy.json` example: one narrow, shell-free profile.
 * The local policy is a hard ceiling — a Hub grant may only narrow it.
 */
export function sudoPolicyJsonExample(): string {
  const payload = {
    v: 1,
    allowedExclaves: ["ex_a1b2c3d4"],
    profiles: [
      {
        name: "systemctl-app",
        execPath: "/usr/bin/systemctl",
        argv: [
          { enum: ["status", "restart", "reload"] },
          { literal: "--" },
          { enum: ["my-app.service", "nginx.service"] },
        ],
        allowedCwd: ["/"],
        runAsUid: 0,
        runAsGid: 0,
        env: { SYSTEMD_PAGER: "", SYSTEMD_COLORS: "0" },
        maxTimeoutMs: 30_000,
        maxOutputBytes: 262_144,
      },
    ],
  };
  return `${JSON.stringify(payload, null, 2)}\n`;
}
