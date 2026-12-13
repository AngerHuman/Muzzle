import { existsSync } from "node:fs";
import {
  EXECD_UNIT_PATH,
  execdSystemdUnit,
  executorJsonExample,
  grantKeysJson,
  sudoPolicyJsonExample,
} from "@muzzle/protocol/daemon-unit";
import { createAuditSink } from "./audit";
import {
  type ExecdConfig,
  ExecdStartupError,
  type GrantKeySet,
  loadExecutorConfig,
  loadGrantKeys,
} from "./config";
import { JtiStore } from "./jti-store";
import { type LoadedPolicy, loadSudoPolicy } from "./policy";
import { Executor } from "./runner";
import { type ExecdServer, peerCredSupported, startExecdServer } from "./server";

/**
 * `muzzle-execd` CLI and process lifecycle. The binary is host-level and
 * root-only: it takes three root-owned paths from systemd, never reads the
 * environment for configuration, and refuses to run off Linux.
 *
 * `--print-unit` and `--check-config` are the operator's two offline commands:
 * one emits the exact unit + config snippets the host needs, the other answers
 * "would this boot?" without opening the socket.
 */

const DEFAULT_CONFIG_PATH = "/etc/muzzle/executor.json";
const DEFAULT_KEYS_PATH = "/etc/muzzle/grant-keys.json";
const DEFAULT_POLICY_PATH = "/etc/muzzle/sudo-policy.json";

export type CliMode = "run" | "print-unit" | "check-config" | "help";

export interface CliOptions {
  mode: CliMode;
  configPath: string;
  keysPath: string;
  policyPath: string;
  socketPath: string | null;
}

export const USAGE = `muzzle-execd — Muzzle host root executor (Linux only)

Usage: muzzle-execd [options]

  --config <path>    executor.json   (default ${DEFAULT_CONFIG_PATH})
  --keys <path>      grant-keys.json (default ${DEFAULT_KEYS_PATH})
  --policy <path>    sudo-policy.json (default ${DEFAULT_POLICY_PATH})
  --socket <path>    override the socket path from executor.json
  --print-unit       print the systemd unit and /etc/muzzle snippets, then exit
  --check-config     validate the three files without serving, then exit
  --help             this text
`;

/**
 * Argument parsing is intentionally tiny: long flags only, `--flag=value` or
 * `--flag value`, and unknown input is an error (exit 2) rather than silently
 * ignored — a typo in a unit file must not start the executor on defaults.
 */
export function parseArgs(argv: readonly string[]): CliOptions {
  const options: CliOptions = {
    mode: "run",
    configPath: DEFAULT_CONFIG_PATH,
    keysPath: DEFAULT_KEYS_PATH,
    policyPath: DEFAULT_POLICY_PATH,
    socketPath: null,
  };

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
        options.mode = "help";
        break;
      case "--print-unit":
        options.mode = "print-unit";
        break;
      case "--check-config":
        options.mode = "check-config";
        break;
      case "--config": {
        const [value, at] = takeValue(flag, inline, i);
        options.configPath = value;
        i = at;
        break;
      }
      case "--keys": {
        const [value, at] = takeValue(flag, inline, i);
        options.keysPath = value;
        i = at;
        break;
      }
      case "--policy": {
        const [value, at] = takeValue(flag, inline, i);
        options.policyPath = value;
        i = at;
        break;
      }
      case "--socket": {
        const [value, at] = takeValue(flag, inline, i);
        options.socketPath = value;
        i = at;
        break;
      }
      default:
        throw new Error(`unknown argument: ${raw}`);
    }
  }

  return options;
}

function log(message: string): void {
  process.stderr.write(`[muzzle-execd] ${message}\n`);
}

/** The state a SIGHUP produces: reloaded keys/policy plus any journald lines. */
export interface ReloadResult {
  keys: GrantKeySet;
  policy: LoadedPolicy;
  errors: string[];
}

/**
 * Pure SIGHUP decision, extracted so the keep-old / deny-all rules are
 * testable without a live socket or root:
 * - broken `grant-keys.json` keeps the previous key set (a typo must not take a
 *   working host offline);
 * - a deleted `grant-keys.json` becomes the empty set (explicit deny-all);
 * - any `sudo-policy.json` problem becomes deny-all via the loader itself.
 */
export function reloadState(
  options: Pick<CliOptions, "keysPath" | "policyPath">,
  current: { keys: GrantKeySet },
  loaderOptions?: { enforcePermissions?: boolean },
): ReloadResult {
  const errors: string[] = [];
  let keys = current.keys;
  try {
    keys = existsSync(options.keysPath)
      ? loadGrantKeys(options.keysPath, loaderOptions)
      : { keys: [], byKid: new Map() };
  } catch (error) {
    errors.push(
      `grant-keys.json rejected, keeping previous keys: ` +
        `${error instanceof Error ? error.message : String(error)}`,
    );
  }
  const policy = loadSudoPolicy(options.policyPath, loaderOptions);
  if (policy.error !== null) {
    errors.push(`sudo-policy.json unusable, deny-all: ${policy.error}`);
  }
  return { keys, policy, errors };
}

function loadPolicyOrDenyAll(path: string): LoadedPolicy {
  const policy = loadSudoPolicy(path);
  if (policy.error !== null) {
    log(`sudo policy unavailable (${policy.error}); deny-all until fixed`);
  }
  return policy;
}

function printUnit(options: CliOptions): void {
  let keys: GrantKeySet | null = null;
  if (existsSync(options.keysPath)) {
    try {
      // Printing is unprivileged and offline; permissions were enforced when
      // the daemon loaded the same file, so the snippet may still render.
      keys = loadGrantKeys(options.keysPath, { enforcePermissions: false });
    } catch {
      keys = null;
    }
  }
  const snippets = [
    `# ${EXECD_UNIT_PATH}`,
    execdSystemdUnit(),
    "# /etc/muzzle/grant-keys.json",
    keys === null ? grantKeysJson([]) : grantKeysJson(keys.keys),
    "# /etc/muzzle/executor.json",
    executorJsonExample(),
    "# /etc/muzzle/sudo-policy.json",
    sudoPolicyJsonExample(),
  ];
  process.stdout.write(`${snippets.join("\n")}\n`);
}

function checkConfig(options: CliOptions): number {
  let failed = false;
  try {
    const config = loadExecutorConfig(options.configPath);
    log(`executor.json ok (host ${config.hostId})`);
  } catch (error) {
    failed = true;
    log(error instanceof ExecdStartupError ? error.message : String(error));
  }
  try {
    const keys = loadGrantKeys(options.keysPath);
    log(`grant-keys.json ok (${keys.keys.length} key(s))`);
  } catch (error) {
    failed = true;
    log(error instanceof ExecdStartupError ? error.message : String(error));
  }
  const policy = loadSudoPolicy(options.policyPath);
  if (policy.error !== null) {
    failed = true;
    log(`sudo-policy.json unusable: ${policy.error}`);
  } else {
    log(
      `sudo-policy.json ok (${policy.profiles.length} profile(s), ${policy.profiles.length === 0 ? "deny-all" : "active"})`,
    );
  }
  return failed ? 1 : 0;
}

async function run(options: CliOptions): Promise<number> {
  if (!peerCredSupported()) {
    log("SO_PEERCRED is unavailable; refusing to start");
    return 1;
  }

  let config: ExecdConfig;
  let keys: GrantKeySet;
  try {
    config = loadExecutorConfig(options.configPath);
    keys = loadGrantKeys(options.keysPath);
  } catch (error) {
    log(error instanceof ExecdStartupError ? error.message : String(error));
    return 1;
  }

  const policy = loadPolicyOrDenyAll(options.policyPath);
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

  // SIGHUP mutates these two references under the running process; the
  // executor reads through the accessors, so a reload never needs a restart.
  let currentKeys: GrantKeySet = keys;
  let currentPolicy: LoadedPolicy = policy;

  const executor = new Executor({
    config,
    keys: () => currentKeys,
    policy: () => currentPolicy,
    jti,
    audit,
  });

  let server: ExecdServer;
  try {
    server = await startExecdServer({
      config,
      // The same reload closures the executor reads through: `probe` and the
      // executor share ONE key set/policy storage, so SIGHUP never needs a
      // `server.reload()` to stay in sync (F07).
      keys: () => currentKeys,
      policy: () => currentPolicy,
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

  log(`listening on ${server.socketPath} as host ${config.hostId}`);

  // The jti table is append-only between restarts; without this timer it grows
  // for the lifetime of the daemon. `unref` keeps shutdown independent of it.
  const pruneTimer = setInterval(() => jti.prune(Date.now()), 5 * 60 * 1000);
  pruneTimer.unref?.();

  const reload = (): void => {
    const next = reloadState(options, { keys: currentKeys });
    for (const error of next.errors) log(`SIGHUP: ${error}`);
    currentKeys = next.keys;
    currentPolicy = next.policy;
    // No `server.reload`: the server reads keys/policy through the same
    // closures above, so rebinding them here IS the whole reload (F07).
    log(
      `SIGHUP: reloaded ${currentKeys.keys.length} key(s), ${currentPolicy.profiles.length} profile(s)`,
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

  if (process.platform !== "linux") {
    process.stderr.write("muzzle-execd supports Linux only in v1\n");
    return 1;
  }

  if (options.mode === "print-unit") {
    printUnit(options);
    return 0;
  }
  if (options.mode === "check-config") {
    return checkConfig(options);
  }

  return run(options);
}

if (import.meta.main) {
  process.exitCode = await main();
}
