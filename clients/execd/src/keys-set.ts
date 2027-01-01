/**
 * `muzzle-execd keys set <path>` — the grant-key rotation path.
 *
 * The installer writes `/etc/muzzle/grant-keys.json` **only when it is absent**
 * (`clients/basic/src/sudo-gate`): a re-run must never flatten a rotation that
 * is in progress back to the Hub's current pair. That leaves rotation to the
 * operator, and this command is the whole of it:
 *
 * 1. validate the candidate with the same `loadGrantKeys` the daemon runs at
 *    startup (so a typo fails here, in a readable terminal, instead of in
 *    journald after the next reload) — including the file rule: a regular,
 *    root-owned file that no non-root local user can write;
 * 2. re-serialise it canonically (`grantKeysJson`, the same string the Console
 *    hands out) and put it in place atomically: temp file in the same
 *    directory → `fsync` → `chmod 0644` → `chown 0:0` → `rename` → `fsync` the
 *    directory. A reader either sees the old file or the new one, never a
 *    half-written key set;
 * 3. `systemctl reload muzzle-execd` — the unit's `ExecReload=/bin/kill -HUP
 *    $MAINPID`, i.e. `SIGHUP`, which re-reads keys and `host.json` without
 *    dropping a running command.
 *
 * Emptying the set is allowed on purpose: it is the emergency-revoke path
 * (`{"v":1,"keys":[]}` = deny every grant), and the command says so loudly
 * instead of pretending the host is healthy.
 */

import { writeAtomicRootOwned } from "@muzzle/node-kit/fs";
import { grantKeysJson } from "@muzzle/protocol/daemon-unit";
import { loadGrantKeys } from "./config";
import { defaultExec, type ExecFn } from "./status";

export interface KeysSetOptions {
  /** `keys set <path>` — the candidate file to install. */
  sourcePath: string;
  /** `--keys <path>` — the file the unit passes to the daemon. */
  targetPath: string;
}

export interface KeysSetDeps {
  exec?: ExecFn;
  getuid?: () => number | null;
  out?: (line: string) => void;
  err?: (line: string) => void;
  /** `false` only for tests running as a non-root user (see `config.ts`). */
  enforcePermissions?: boolean;
}

/**
 * Validates → writes → reloads. Every failure is one actionable line; the
 * command never leaves a half-installed key file behind (the rename is the
 * only step that changes the target).
 */
export function runKeysSet(options: KeysSetOptions, deps: KeysSetDeps = {}): number {
  const out = deps.out ?? ((line: string) => process.stdout.write(`${line}\n`));
  const err = deps.err ?? ((line: string) => process.stderr.write(`${line}\n`));
  const exec = deps.exec ?? defaultExec;
  const getuid =
    deps.getuid ?? (() => (typeof process.getuid === "function" ? process.getuid() : null));

  if (getuid() !== 0) {
    err(`muzzle-execd keys set: ${options.targetPath} is root-owned; re-run it with sudo.`);
    return 1;
  }

  let keys: ReturnType<typeof loadGrantKeys>;
  try {
    keys = loadGrantKeys(options.sourcePath, {
      enforcePermissions: deps.enforcePermissions ?? true,
    });
  } catch (error) {
    err(
      `muzzle-execd keys set: refused ${options.sourcePath} — ` +
        `${error instanceof Error ? error.message : String(error)}. Nothing was written.`,
    );
    return 1;
  }

  const kids = keys.keys.map((key) => key.kid);
  // grantKeysJson is the single whitelist projection (kid/alg/pubPem, order
  // preserved); the validated entries also carry spkiSha256 and the parsed
  // key, which it strips — no second mapping here.
  const body = grantKeysJson(keys.keys);

  try {
    writeAtomicRootOwned(options.targetPath, body, { mode: 0o644 });
  } catch (error) {
    err(
      `muzzle-execd keys set: cannot write ${options.targetPath} — ` +
        `${error instanceof Error ? error.message : String(error)}. The previous key set is intact.`,
    );
    return 1;
  }
  out(`grant-keys.json — wrote ${options.targetPath} (0644 root:root)`);
  out(
    `  kids            ${kids.length === 0 ? "none (deny-all: every grant will be refused)" : kids.join(", ")}`,
  );
  if (kids.length === 0) {
    err(
      "WARNING: this key set pins no key. Every grant is refused until a key is restored — " +
        "that is the emergency-revoke shape, not a rotation.",
    );
  }

  const reload = exec(["systemctl", "reload", "muzzle-execd"]);
  if (reload.status !== 0) {
    err(
      `muzzle-execd keys set: ${options.targetPath} is in place, but \`systemctl reload muzzle-execd\` ` +
        `failed (${reload.stderr.trim() || `exit ${reload.status}`}). The daemon is still on the ` +
        "previous key set; reload it by hand (`systemctl reload muzzle-execd`).",
    );
    return 1;
  }
  out("  reload          systemctl reload muzzle-execd (SIGHUP: keys + host.json re-read)");
  return 0;
}
