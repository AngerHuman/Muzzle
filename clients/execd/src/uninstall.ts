/**
 * `muzzle-execd uninstall [--purge] [--force]` — take the gate off a host.
 *
 * The order is the one that fails safe: stop accepting work
 * (`systemctl disable --now`), remove the unit, `daemon-reload`, then remove
 * the binary. Between "disabled" and "binary removed" the host is in exactly
 * the state a partial install leaves — no daemon, no socket, agents fall back
 * to their own `sudo_unavailable` — which is why the command prints what it is
 * about to do before it does it.
 *
 * Two things it refuses to guess:
 * - **a shared host.** `host.json` may list several exclaves (one `--sudo-gate`
 *   run per agent). Removing the single daemon takes the gate from *all* of
 *   them, so more than one entry is a refusal unless `--force` says "I know,
 *   all of them".
 * - **the agent accounts.** It never deletes a user, a home directory or
 *   anything under `/opt/muzzle/agents`: the gate is a convenience on top of
 *   the agent account, and deleting a login is not this command's business.
 *
 * `--purge` also drops the two root-owned trees the installer created
 * (`/etc/muzzle`, `/var/lib/muzzle-execd` — the pinned keys and the `jti`
 * ledger). Both are regenerable: the installer recreates them, and a fresh
 * `host.json` mints a new `hostId` (which invalidates every grant still in
 * flight, so purge is a "this host leaves the fleet" action).
 */

import { existsSync, rmSync, unlinkSync } from "node:fs";
import { loadHostState } from "./config";
import { EXECD_PATHS, type ExecdPaths, installedBinaryPath } from "./paths";
import type { ExecFn } from "./status";

export interface UninstallOptions {
  /** Also remove `/etc/muzzle` and `/var/lib/muzzle-execd`. */
  purge: boolean;
  /** Remove the gate even though `host.json` lists more than one exclave. */
  force: boolean;
}

export interface UninstallDeps {
  paths?: Partial<ExecdPaths>;
  exec?: ExecFn;
  getuid?: () => number | null;
  exists?: (path: string) => boolean;
  unlink?: (path: string) => void;
  removeTree?: (path: string) => void;
  out?: (line: string) => void;
  err?: (line: string) => void;
  /** `false` only for tests running as a non-root user (see `config.ts`). */
  enforcePermissions?: boolean;
}

/** The production command runner: no shell, inherited `PATH`, captured output. */
const defaultExec: ExecFn = (argv) => {
  const proc = Bun.spawnSync(argv, {
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
    env: { PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL: "C" },
  });
  return {
    status: proc.exitCode ?? 1,
    stdout: proc.stdout.toString(),
    stderr: proc.stderr.toString(),
  };
};

export function runUninstall(options: UninstallOptions, deps: UninstallDeps = {}): number {
  const out = deps.out ?? ((line: string) => process.stdout.write(`${line}\n`));
  const err = deps.err ?? ((line: string) => process.stderr.write(`${line}\n`));
  const exec = deps.exec ?? defaultExec;
  const getuid =
    deps.getuid ?? (() => (typeof process.getuid === "function" ? process.getuid() : null));
  const paths: ExecdPaths = { ...EXECD_PATHS, ...deps.paths };
  const exists = deps.exists ?? ((path: string) => existsSync(path));
  const unlink =
    deps.unlink ??
    ((path: string) => {
      unlinkSync(path);
    });
  const removeTree =
    deps.removeTree ??
    ((path: string) => {
      rmSync(path, { recursive: true, force: true });
    });

  if (getuid() !== 0) {
    err(
      "muzzle-execd uninstall: the unit and the executor binary are root-owned; re-run with sudo.",
    );
    return 1;
  }

  // The blast radius first: stopping the daemon kills whatever is running.
  err(
    "WARNING: `systemctl disable --now muzzle-execd` stops the daemon. A command that is running " +
      "right now is killed by the SIGTERM/drain path; agents get `sudo_unavailable` afterwards.",
  );

  // A multi-exclave host loses the gate for every agent — say so, unless told.
  const hostPath = paths.hostState;
  if (exists(hostPath)) {
    try {
      const state = loadHostState(hostPath, {
        enforcePermissions: deps.enforcePermissions ?? true,
      });
      if (state.allowedExclaves.length > 1 && !options.force) {
        err(
          `muzzle-execd uninstall: ${hostPath} lists ${state.allowedExclaves.length} exclaves. ` +
            "Removing the single host executor takes the gate from all of them:",
        );
        for (const exclave of state.allowedExclaves) {
          err(`  - ${exclave} (${installedBinaryPath(paths, exclave)})`);
        }
        err(
          `  admitted uids: ${state.allowedUids.join(", ")} — none of those accounts can elevate ` +
            "afterwards. Re-run with --force if that is what you want.",
        );
        return 1;
      }
    } catch (error) {
      // A broken host.json must not block an uninstall: the operator may be
      // removing a host precisely because the file is wedged.
      err(
        `WARNING: ${hostPath} is unreadable (${error instanceof Error ? error.message : String(error)}); ` +
          "continuing without the multi-exclave check.",
      );
    }
  }

  const problems: string[] = [];

  const disabled = exec(["systemctl", "disable", "--now", "muzzle-execd"]);
  if (disabled.status !== 0) {
    err(
      `WARNING: \`systemctl disable --now muzzle-execd\` failed ` +
        `(${disabled.stderr.trim() || `exit ${disabled.status}`}); continuing with the files.`,
    );
  } else {
    out("service           muzzle-execd disabled and stopped");
  }

  try {
    unlink(paths.unit);
    out(`unit              removed ${paths.unit}`);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
      problems.push(
        `cannot remove ${paths.unit}: ${error instanceof Error ? error.message : String(error)}`,
      );
    } else {
      out(`unit              ${paths.unit} was already absent`);
    }
  }

  const reload = exec(["systemctl", "daemon-reload"]);
  if (reload.status !== 0) {
    problems.push(
      `systemctl daemon-reload failed: ${reload.stderr.trim() || `exit ${reload.status}`}`,
    );
  } else {
    out("systemd           daemon-reload");
  }

  for (const [label, target] of [
    ["binary", paths.binary],
    ["shim", paths.shim],
  ] as const) {
    try {
      unlink(target);
      out(`${label.padEnd(18)}removed ${target}`);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        problems.push(
          `cannot remove ${target}: ${error instanceof Error ? error.message : String(error)}`,
        );
      } else {
        out(`${label.padEnd(18)}${target} was already absent`);
      }
    }
  }

  if (options.purge) {
    for (const target of [paths.configDir, paths.stateDir]) {
      try {
        removeTree(target);
        out(`purge             removed ${target}`);
      } catch (error) {
        problems.push(
          `cannot purge ${target}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }
  } else {
    out(
      `kept              ${paths.configDir} (grant keys) and ${paths.stateDir} (host.json, jti.db)`,
    );
    out("                  re-run with --purge to remove them");
  }

  out(
    `kept              ${paths.agentsDir} — agent accounts and their home directories were not touched`,
  );

  if (problems.length > 0) {
    for (const problem of problems) err(`ERROR: ${problem}`);
    return 1;
  }
  out("verdict           muzzle-execd removed");
  return 0;
}
