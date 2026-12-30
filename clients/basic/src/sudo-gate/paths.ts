/**
 * Every path `sudo ./muzzle-mcp --sudo-gate` touches, in one object.
 *
 * The installer runs as root and writes to six different places under three
 * different trees (`/opt`, `/etc`, `/var/lib`), so the paths are data rather
 * than literals scattered through the flow: the production defaults live here,
 * and every other module in this folder takes a `SudoGatePaths` argument. That
 * is also what makes the installer testable without root — a test hands in a
 * temp root and gets the same code path.
 *
 * The muzzle-owned locations are imported from the contract modules
 * (`@muzzle/protocol/daemon-unit`, `@muzzle/protocol/host-state`,
 * `@muzzle/protocol/execd`) — the same constants `clients/execd/src/paths.ts`
 * imports, so the installer and the executor cannot drift. The remaining
 * literals are OS-standard file locations.
 */

import {
  EXECD_BINARY_PATH,
  EXECD_CONFIG_DIR,
  EXECD_GRANT_KEYS_PATH,
  EXECD_UNIT_PATH,
} from "@muzzle/protocol/daemon-unit";
import { DEFAULT_EXECD_SOCKET_GROUP, DEFAULT_EXECD_SOCKET_PATH } from "@muzzle/protocol/execd";
import { DEFAULT_HOST_STATE_PATH } from "@muzzle/protocol/host-state";

/** The install locations the plan pins; overridden only by tests. */
export interface SudoGatePaths {
  /** `/etc/passwd` — user lookup (the installer never creates a user). */
  passwd: string;
  /** `/etc/group` — group membership and the privileged-group check. */
  group: string;
  /** `/etc/sudoers` — the main sudoers file. */
  sudoers: string;
  /** `/etc/sudoers.d` — the drop-in directory. */
  sudoersDir: string;
  /** `/etc/muzzle` — root-owned config directory. */
  configDir: string;
  /** `/etc/muzzle/grant-keys.json` — the pinned grant public keys. */
  grantKeys: string;
  /** `/usr/local/sbin/muzzle-execd` — the installed executor binary. */
  execdBinary: string;
  /** `/var/lib/muzzle-execd/host.json` — the single host state file. */
  hostState: string;
  /** `/etc/systemd/system/muzzle-execd.service`. */
  unit: string;
  /** `/run/systemd/system` — presence means "a real systemd manages this host". */
  systemdDir: string;
  /** The UDS the daemon listens on (`DEFAULT_EXECD_SOCKET_PATH`). */
  socket: string;
}

/** What the plan specifies on a real host. */
export const SUDO_GATE_PATHS: SudoGatePaths = {
  passwd: "/etc/passwd",
  group: "/etc/group",
  sudoers: "/etc/sudoers",
  sudoersDir: "/etc/sudoers.d",
  configDir: EXECD_CONFIG_DIR,
  grantKeys: EXECD_GRANT_KEYS_PATH,
  execdBinary: EXECD_BINARY_PATH,
  hostState: DEFAULT_HOST_STATE_PATH,
  unit: EXECD_UNIT_PATH,
  systemdDir: "/run/systemd/system",
  socket: DEFAULT_EXECD_SOCKET_PATH,
};

/**
 * The group that owns the socket; the agent user must be added to it. An
 * alias of the shared protocol constant (SSOT-12) — the same value the
 * generated unit and the executor's compiled-in default carry.
 */
export const EXECD_SOCKET_GROUP = DEFAULT_EXECD_SOCKET_GROUP;

/**
 * `/usr/bin/sudo`, `/bin/sudo`: the first way to become the agent uid for the
 * posture probe. Mirrored from `clients/execd/src/paths.ts` because the two
 * packages must not link each other (the root executor never links the agent).
 */
export const SUDO_CANDIDATES = ["/usr/bin/sudo", "/bin/sudo"] as const;

/** The fallback when sudo is absent: `/usr/sbin/runuser`, `/sbin/runuser`, … */
export const RUNUSER_CANDIDATES = [
  "/usr/sbin/runuser",
  "/sbin/runuser",
  "/usr/bin/runuser",
] as const;

/**
 * The user-owned runtime directory of one exclave (`docs/design/self-update.md`):
 * `<agent home>/.local/share/muzzle/<exclaveId>`, mode `0700`, owned by the
 * agent uid. The agent's MCP binary lives here and the agent itself replaces it
 * on update — root never writes this path.
 */
export function runtimeDirPath(agentHome: string, exclaveId: string): string {
  return `${agentHome}/.local/share/muzzle/${exclaveId}`;
}

/** The binary inside {@link runtimeDirPath}: what the agent's MCP config points at. */
export function runtimeBinaryPath(agentHome: string, exclaveId: string): string {
  return `${runtimeDirPath(agentHome, exclaveId)}/muzzle-mcp`;
}
