/**
 * Every path the ops commands (`status`, `keys set`, `uninstall`) look at, in
 * one object — the root-executor half of the installer's `SudoGatePaths`.
 *
 * Three of them are imported from the contract modules rather than re-typed:
 * the unit path (`@muzzle/protocol/daemon-unit`), the host state file
 * (`@muzzle/protocol/host-state`) and the socket (`@muzzle/protocol/execd`).
 * The rest are literals here because nothing else in `clients/execd` needs
 * them, and the installer's copy in `clients/basic/src/sudo-gate/paths.ts`
 * lives in a package this binary must not depend on (the executor is the small,
 * root-only side; it never links the agent).
 *
 * Reading these paths is all `status` does — no file here is written by it.
 */

import { EXECD_UNIT_PATH } from "@muzzle/protocol/daemon-unit";
import { DEFAULT_EXECD_SOCKET_PATH } from "@muzzle/protocol/execd";
import { DEFAULT_HOST_STATE_PATH } from "@muzzle/protocol/host-state";

/** `/usr/local/sbin/muzzle-execd-shim` — the fd-exec shim every exec runs through. */
export const DEFAULT_EXECD_SHIM_PATH = "/usr/local/sbin/muzzle-execd-shim";

export interface ExecdPaths {
  /** `/usr/local/sbin/muzzle-execd` — what `uninstall` removes. */
  binary: string;
  /** `/usr/local/sbin/muzzle-execd-shim` — the fd-exec shim `uninstall` also removes. */
  shim: string;
  /** `/etc/systemd/system/muzzle-execd.service`. */
  unit: string;
  /** `/etc/muzzle` — the root-owned config directory. */
  configDir: string;
  /** `/etc/muzzle/grant-keys.json` — the pinned grant-signing public keys. */
  grantKeys: string;
  /** `/var/lib/muzzle-execd` — `StateDirectory` of the unit. */
  stateDir: string;
  /** `/var/lib/muzzle-execd/host.json` — `hostId` + the two allow lists. */
  hostState: string;
  /** `/run/muzzle/exec.sock` — the UDS the daemon listens on. */
  socket: string;
  /** `/etc/passwd` — uid → account name, for the `status` report. */
  passwd: string;
  /** `/etc/group` — group name of the socket owner and of the caller. */
  group: string;
  /** `/etc/sudoers` — the privileged-uid warning. */
  sudoers: string;
  /** `/etc/sudoers.d` — the drop-ins the privileged-uid warning also reads. */
  sudoersDir: string;
  /** `/opt/muzzle/agents` — one directory per exclave-installed binary. */
  agentsDir: string;
  /** `/run/systemd/system` — presence means a real systemd manages this host. */
  systemdDir: string;
}

/** What a host installed by `sudo ./muzzle-mcp --sudo-gate` looks like. */
export const EXECD_PATHS: ExecdPaths = {
  binary: "/usr/local/sbin/muzzle-execd",
  shim: DEFAULT_EXECD_SHIM_PATH,
  unit: EXECD_UNIT_PATH,
  configDir: "/etc/muzzle",
  grantKeys: "/etc/muzzle/grant-keys.json",
  stateDir: "/var/lib/muzzle-execd",
  hostState: DEFAULT_HOST_STATE_PATH,
  socket: DEFAULT_EXECD_SOCKET_PATH,
  passwd: "/etc/passwd",
  group: "/etc/group",
  sudoers: "/etc/sudoers",
  sudoersDir: "/etc/sudoers.d",
  agentsDir: "/opt/muzzle/agents",
  systemdDir: "/run/systemd/system",
};

/** The exclave-installed `muzzle-mcp`, i.e. what an exclave loses when execd goes. */
export function installedBinaryPath(paths: ExecdPaths, exclaveId: string): string {
  return `${paths.agentsDir}/${exclaveId}/muzzle-mcp`;
}

/** `/usr/bin/sudo`, `/bin/runuser`: the two ways to become an allowed uid for one probe. */
export const SUDO_CANDIDATES = ["/usr/bin/sudo", "/bin/sudo"] as const;
export const RUNUSER_CANDIDATES = [
  "/usr/sbin/runuser",
  "/sbin/runuser",
  "/usr/bin/runuser",
] as const;
