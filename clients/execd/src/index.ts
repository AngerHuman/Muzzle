import { DEFAULT_HOST_STATE_PATH, type HostState } from "@muzzle/protocol/host-state";
import { createAuditSink } from "./audit";
import {
  EXECD_DEFAULTS,
  type ExecdRuntimeConfig,
  ExecdStartupError,
  type GrantKeySet,
  loadGrantKeys,
  loadHostState,
} from "./config";
import { createHostSnapshot, HostSnapshotHolder, reloadSnapshot } from "./host-snapshot";
import { JtiStore } from "./jti-store";
import { runKeysSet } from "./keys-set";
import { probeSocket } from "./probe";
import { Executor } from "./runner";
import { type ExecdServer, peerCredSupported, startExecdServer } from "./server";
import { runStatus } from "./status";
import { runUninstall } from "./uninstall";
import { EXECD_VERSION } from "./version";

export type { ReloadResult } from "./host-snapshot";
export { reloadState } from "./host-snapshot";

/**
 * `muzzle-execd` CLI and process lifecycle. The binary is host-level and
 * root-only: it takes three root-owned paths from systemd (`--host`, `--keys`,
 * `--socket`), never reads the environment for configuration, and refuses to
 * run off Linux.
 *
 * With no subcommand it runs the daemon; the operator commands live in their
 * own modules and share only the flag parsing here: `status` (`./status.ts`,
 * read-only diagnosis), `keys set` (`./keys-set.ts`, the rotation path) and
 * `uninstall` (`./uninstall.ts`). `--probe` is the hidden mode `status` spawns
 * as an allowed uid — one UDS probe, no daemon work.
 *
 * Two inputs, both reloadable, and one that is not:
 * - `--host host.json` — `hostId` + the `allowedUids`/`allowedExclaves` lists.
 *   Reloadable, except `hostId`, which a SIGHUP may never change;
 * - `--keys grant-keys.json` — the pinned grant-signing public keys;
 * - the resource/time ceilings are compiled in (`EXECD_DEFAULTS`): the allow-all
 *   gate has no policy file, so there is nothing on disk that could widen them.
 */

const DEFAULT_KEYS_PATH = "/etc/muzzle/grant-keys.json";

export type CliMode =
  | "run"
  | "version"
  | "requires-shim"
  | "help"
  | "status"
  | "keys-set"
  | "uninstall"
  /** Hidden: one UDS probe as the calling uid (`status` spawns this). */
  | "probe";

export interface CliOptions {
  mode: CliMode;
  hostPath: string;
  keysPath: string;
  socketPath: string | null;
  socketGroup: string | null;
  jtiDbPath: string | null;
  /** `--shim <path>`: override the fd-exec shim location. */
  shimPath: string | null;
  /** `keys set <path>`: the candidate file to validate and install. */
  sourceKeysPath: string | null;
  /** `uninstall --purge`: also drop `/etc/muzzle` and `/var/lib/muzzle-execd`. */
  purge: boolean;
  /** `uninstall --force`: remove the gate even with several exclaves on the host. */
  force: boolean;
}

export const USAGE = `muzzle-execd — Muzzle host root executor (Linux only)

Usage: muzzle-execd [options]                 run the daemon (what the unit does)
       muzzle-execd status                    diagnose the host, read-only
       muzzle-execd keys set <path>           install a grant-keys.json + reload
       muzzle-execd uninstall [--purge] [--force]
       muzzle-execd --version | --help

Commands:
  run                run the executor (the default; this is the systemd unit)
  status             validate host.json + grant-keys.json, show the socket,
                     the unit, and probe the socket as every allowed uid
  keys set <path>    validate <path>, write it to --keys atomically, reload
  uninstall          disable + remove the unit and the binary
                     --purge   also remove /etc/muzzle and /var/lib/muzzle-execd
                     --force   remove it even if host.json lists several exclaves

Options:
  --host <path>      host.json       (default ${DEFAULT_HOST_STATE_PATH})
  --keys <path>      grant-keys.json (default ${DEFAULT_KEYS_PATH})
  --socket <path>    override the default UDS path (${EXECD_DEFAULTS.socketPath})
  --socket-group <g> override the socket group (${EXECD_DEFAULTS.socketGroup})
  --jti <path>       override the replay store (${EXECD_DEFAULTS.jtiDbPath})
  --shim <path>      override the fd-exec shim (${EXECD_DEFAULTS.shimPath})
  --version          print the execd version (clients/execd/version.txt), then exit
  --requires-shim    print "true" when this build execs payloads through the
                     fd-exec shim, then exit (installers probe this to decide
                     whether a host needs the shim installed; builds that
                     predate the shim do not know the flag and exit 2)
  --help             this text

Signals (run):
  SIGHUP             re-read host.json and grant-keys.json (a changed hostId
                     is refused, the previous state stays active)
  SIGTERM / SIGINT   drain running execs, then exit
`;

/**
 * Argument parsing is intentionally tiny: long flags only, `--flag=value` or
 * `--flag value`, and unknown input is an error (exit 2) rather than silently
 * ignored — a typo in a unit file must not start the executor on defaults.
 */
export function parseArgs(argv: readonly string[]): CliOptions {
  const options: CliOptions = {
    mode: "run",
    hostPath: DEFAULT_HOST_STATE_PATH,
    keysPath: DEFAULT_KEYS_PATH,
    socketPath: null,
    socketGroup: null,
    jtiDbPath: null,
    shimPath: null,
    sourceKeysPath: null,
    purge: false,
    force: false,
  };
  /** Non-flag words: `status`, `keys set <path>`, `uninstall`. */
  const positional: string[] = [];
  let help = false;
  let version = false;
  let requiresShim = false;
  let probe = false;

  const takeValue = (flag: string, inline: string | undefined, index: number): [string, number] => {
    if (inline !== undefined && inline !== "") return [inline, index];
    const next = argv[index + 1];
    if (next === undefined) throw new Error(`${flag} requires a value`);
    return [next, index + 1];
  };

  for (let i = 0; i < argv.length; i += 1) {
    const raw = argv[i];
    if (raw === undefined) continue;
    const eq = raw.indexOf("=");
    const flag = eq === -1 ? raw : raw.slice(0, eq);
    const inline = eq === -1 ? undefined : raw.slice(eq + 1);

    switch (flag) {
      case "--help":
      case "-h":
        help = true;
        break;
      case "--version":
      case "-v":
        version = true;
        break;
      case "--requires-shim":
        // Capability probe for installers (sudo-gate): this build execs every
        // payload through the fd-exec shim, so a host needs the shim installed
        // beside the daemon. Builds predating the shim do not know this flag
        // and exit 2 — installers read that as "legacy, no shim required".
        requiresShim = true;
        break;
      case "--probe":
        // Hidden: `status` re-executes this binary as an allowed uid to make
        // exactly one UDS probe. Not a user-facing command.
        probe = true;
        break;
      case "--purge":
        options.purge = true;
        break;
      case "--force":
        options.force = true;
        break;
      case "--host": {
        const [value, at] = takeValue(flag, inline, i);
        options.hostPath = value;
        i = at;
        break;
      }
      case "--keys": {
        const [value, at] = takeValue(flag, inline, i);
        options.keysPath = value;
        i = at;
        break;
      }
      case "--socket": {
        const [value, at] = takeValue(flag, inline, i);
        options.socketPath = value;
        i = at;
        break;
      }
      case "--socket-group": {
        const [value, at] = takeValue(flag, inline, i);
        options.socketGroup = value;
        i = at;
        break;
      }
      case "--jti": {
        const [value, at] = takeValue(flag, inline, i);
        options.jtiDbPath = value;
        i = at;
        break;
      }
      case "--shim": {
        const [value, at] = takeValue(flag, inline, i);
        options.shimPath = value;
        i = at;
        break;
      }
      default:
        // A bare word is a subcommand (`status`, `keys set …`, `uninstall`);
        // anything that looks like a flag is a typo and must fail loudly — a
        // unit file with a bad flag must not start the executor on defaults.
        if (raw.startsWith("-")) throw new Error(`unknown argument: ${raw}`);
        positional.push(raw);
    }
  }

  const command = resolveCommand(positional);
  if ((options.purge || options.force) && command.mode !== "uninstall") {
    throw new Error("--purge and --force are only valid for `uninstall`");
  }

  options.sourceKeysPath = command.sourceKeysPath;
  options.mode = help
    ? "help"
    : version
      ? "version"
      : requiresShim
        ? "requires-shim"
        : probe
          ? "probe"
          : command.mode;
  return options;
}

/**
 * Maps the positional words to a mode. `status` and `uninstall` take no
 * arguments; `keys` is only meaningful as `keys set <path>` — anything else is
 * a usage error rather than a silently ignored word.
 */
function resolveCommand(positional: readonly string[]): {
  mode: CliMode;
  sourceKeysPath: string | null;
} {
  const [command, ...rest] = positional;
  if (command === undefined) return { mode: "run", sourceKeysPath: null };
  switch (command) {
    case "run":
      if (rest.length > 0) throw new Error(`run takes no arguments, got: ${rest.join(" ")}`);
      return { mode: "run", sourceKeysPath: null };
    case "status":
      if (rest.length > 0) throw new Error(`status takes no arguments, got: ${rest.join(" ")}`);
      return { mode: "status", sourceKeysPath: null };
    case "uninstall":
      if (rest.length > 0) throw new Error(`uninstall takes no arguments, got: ${rest.join(" ")}`);
      return { mode: "uninstall", sourceKeysPath: null };
    case "keys": {
      const [subcommand, path, ...extra] = rest;
      if (subcommand !== "set") {
        throw new Error(`unknown command: keys ${rest.join(" ")} (expected \`keys set <path>\`)`);
      }
      if (path === undefined) throw new Error("keys set requires a <path>");
      if (extra.length > 0) throw new Error(`unexpected argument: ${extra.join(" ")}`);
      return { mode: "keys-set", sourceKeysPath: path };
    }
    default:
      throw new Error(`unknown command: ${command}`);
  }
}

function log(message: string): void {
  process.stderr.write(`[muzzle-execd] ${message}\n`);
}

async function run(options: CliOptions): Promise<number> {
  if (!peerCredSupported()) {
    log("SO_PEERCRED is unavailable; refusing to start");
    return 1;
  }

  const config: ExecdRuntimeConfig = {
    ...EXECD_DEFAULTS,
    ...(options.socketPath === null ? {} : { socketPath: options.socketPath }),
    ...(options.socketGroup === null ? {} : { socketGroup: options.socketGroup }),
    ...(options.jtiDbPath === null ? {} : { jtiDbPath: options.jtiDbPath }),
    ...(options.shimPath === null ? {} : { shimPath: options.shimPath }),
  };

  let host: HostState;
  let keys: GrantKeySet;
  try {
    host = loadHostState(options.hostPath);
    keys = loadGrantKeys(options.keysPath);
  } catch (error) {
    log(error instanceof ExecdStartupError ? error.message : String(error));
    return 1;
  }

  const audit = createAuditSink();

  let jti: JtiStore;
  try {
    jti = JtiStore.open(config.jtiDbPath);
  } catch (error) {
    log(
      `cannot open ${config.jtiDbPath}: ${error instanceof Error ? error.message : String(error)}`,
    );
    return 1;
  }

  // The one mutable reference in the daemon: an immutable snapshot whose
  // pointer SIGHUP swaps in a single assignment. The executor and the server
  // read through the holder, so a reload never mutates state under an
  // in-flight request — it hands the NEXT request a new frozen generation.
  const holder = new HostSnapshotHolder(createHostSnapshot(config, host, keys));

  const executor = new Executor({
    snapshot: () => holder.get(),
    jti,
    audit,
  });

  let server: ExecdServer;
  try {
    server = await startExecdServer({
      // The same holder the executor reads through: `probe` and the uid gate
      // share ONE snapshot storage, so SIGHUP never needs a `server.reload()`
      // to stay in sync (F07).
      snapshot: () => holder.get(),
      executor,
      audit,
      ...(options.socketPath === null ? {} : { socketPath: options.socketPath }),
    });
  } catch (error) {
    log(
      `cannot start the executor socket: ${error instanceof Error ? error.message : String(error)}`,
    );
    await executor.shutdown();
    jti.close();
    return 1;
  }

  log(`listening on ${server.socketPath} as host ${holder.get().host.hostId}`);

  // The jti table is append-only between restarts; without this timer it grows
  // for the lifetime of the daemon. `unref` keeps shutdown independent of it.
  const pruneTimer = setInterval(() => jti.prune(Date.now()), 5 * 60 * 1000);
  pruneTimer.unref?.();

  const reload = (): void => {
    // Build the next generation off-disk first, then swap the reference once:
    // the keep-previous/deny-all decisions happen before the swap, so a broken
    // file can never leave the daemon serving a half-reloaded state.
    const next = reloadSnapshot(options, holder.get());
    for (const error of next.errors) log(`SIGHUP: ${error}`);
    holder.swap(next.snapshot);
    // No `server.reload`: the server reads the snapshot through the same
    // holder, so rebinding it here IS the whole reload (F07).
    log(
      `SIGHUP: reloaded ${next.snapshot.keys.keys.length} key(s), ` +
        `${next.snapshot.host.allowedUids.length} uid(s), ` +
        `${next.snapshot.host.allowedExclaves.length} exclave(s)`,
    );
  };

  let stopping = false;
  const shutdown = async (signal: string): Promise<void> => {
    // SIGTERM followed by SIGINT must not close the database twice.
    if (stopping) return;
    stopping = true;
    log(`${signal}: draining`);
    clearInterval(pruneTimer);
    await server.close();
    await executor.shutdown();
    jti.close();
    log("stopped");
    process.exit(0);
  };

  process.on("SIGHUP", reload);
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));

  // Keep the process alive until a signal initiates shutdown.
  await new Promise<void>(() => {});
  return 0;
}

/** CLI entry point; returns the process exit code instead of calling `exit`. */
export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  let options: CliOptions;
  try {
    options = parseArgs(argv);
  } catch (error) {
    log(error instanceof Error ? error.message : String(error));
    process.stderr.write(USAGE);
    return 2;
  }

  if (options.mode === "help") {
    process.stdout.write(USAGE);
    return 0;
  }

  if (options.mode === "version") {
    // The execd's own SemVer, embedded at build time from
    // clients/execd/version.txt — one line, no protocol version.
    process.stdout.write(`${EXECD_VERSION}\n`);
    return 0;
  }

  if (options.mode === "requires-shim") {
    // Capability probe for installers: every build from this tree execs
    // payloads through the fd-exec shim unconditionally, so the answer is
    // always "true" here. The installer falls back to "legacy, no shim
    // required" only when the binary does not know the flag at all (exit 2).
    process.stdout.write("true\n");
    return 0;
  }

  if (options.mode === "probe") {
    // The hidden half of `status`: one probe, printed as one JSON line, exit
    // 0/1. Runs as whatever uid systemd/sudo gave us — that is the point.
    const outcome = await probeSocket(options.socketPath ?? EXECD_DEFAULTS.socketPath);
    process.stdout.write(`${JSON.stringify(outcome)}\n`);
    if (!outcome.ok) process.stderr.write(`muzzle-execd probe: ${outcome.reason}\n`);
    return outcome.ok ? 0 : 1;
  }

  if (process.platform !== "linux") {
    process.stderr.write("muzzle-execd supports Linux only in v2\n");
    return 1;
  }

  switch (options.mode) {
    case "status":
      return runStatus({
        hostPath: options.hostPath,
        keysPath: options.keysPath,
        socketPath: options.socketPath ?? EXECD_DEFAULTS.socketPath,
      });
    case "keys-set": {
      const sourcePath = options.sourceKeysPath;
      if (sourcePath === null) {
        // Unreachable through `parseArgs`; kept so the mode carries its own
        // precondition instead of asserting it away.
        log("keys set requires a <path>");
        return 2;
      }
      return runKeysSet({ sourcePath, targetPath: options.keysPath });
    }
    case "uninstall":
      return runUninstall({ purge: options.purge, force: options.force });
    default:
      return run(options);
  }
}

if (import.meta.main) {
  process.exitCode = await main();
}
