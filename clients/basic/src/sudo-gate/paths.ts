/**
 * Every path `sudo ./muzzle-mcp --sudo-gate` touches, in one object.
 *
 * The installer runs as root and writes to six different places under three
 * different trees (`/opt`, `/etc`, `/var/lib`), so the paths are data rather
 * than literals scattered through the flow: the production defaults live here,
 * and every other module in this folder takes a `SudoGatePaths` argument. That
 * is also what makes the installer testable without root — a test hands in a
 * temp root and gets the same code path.
 */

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
  /** `/usr/local/sbin/muzzle-execd-shim` — the fd-exec shim the executor fails closed without. */
  execdShim: string;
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
  configDir: "/etc/muzzle",
  grantKeys: "/etc/muzzle/grant-keys.json",
  execdBinary: "/usr/local/sbin/muzzle-execd",
  execdShim: "/usr/local/sbin/muzzle-execd-shim",
  hostState: "/var/lib/muzzle-execd/host.json",
  unit: "/etc/systemd/system/muzzle-execd.service",
  systemdDir: "/run/systemd/system",
  socket: "/run/muzzle/exec.sock",
};

/** The group that owns the socket; the agent user must be added to it. */
export const EXECD_SOCKET_GROUP = "muzzle-sudo";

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
