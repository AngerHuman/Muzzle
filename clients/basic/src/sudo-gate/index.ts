/**
 * `sudo ./muzzle-mcp --sudo-gate` — the one-command host setup.
 *
 * This runs *instead of* the MCP loop, before any stdio is touched, because it
 * is an installer and not an agent: it never connects to the Hub, never reads a
 * secret, and exits. Everything it writes is root-owned and idempotent, so a
 * re-run after an upgrade or for a second exclave on the same host only
 * appends:
 *
 *   1. refuse unless uid 0 and a real systemd is present (fail fast, the daemon
 *      needs `systemd-run --scope` and a socket-activated unit);
 *   2. refuse to run from a source an unprivileged user could have written (a
 *      world-writable download directory is the classic hole). The binary is NOT
 *      copied anywhere: the agent's runtime binary is user-owned
 *      (`~/.local/share/muzzle/<exclaveId>/muzzle-mcp`, see
 *      `docs/design/self-update.md`) and this installer never writes it;
 *   3. validate the agent account (`--allow-uid` / `--agent-user`): it must
 *      exist, be non-root, and be root-equivalent nowhere. Never created;
 *   4. install `muzzle-execd`, plus the fd-exec shim (`muzzle-execd-shim`)
 *      when the executor requires one — the staged binary's own
 *      `--requires-shim` probe decides, so legacy pre-shim executors install
 *      alone (the daemon fails closed at exec time without a shim it needs).
 *      With the console's `--token` the halves are downloaded
 *      (`GET /api/execd/download?token=…` and, when required,
 *      `/api/execd/download-shim?token=…`, each sha256-pinned by its
 *      `x-execd-sha256` header, each single-use per token); offline, they
 *      come from `--execd-file` + `--shim-file` (optionally pinned with
 *      `--execd-sha256` / `--shim-sha256`). A downgrade needs
 *      `--force-downgrade`. Everything is staged and verified (the shim must
 *      report the executor's exact version — the pair moves together) BEFORE
 *      the first rename, and the service restarts only after both are in
 *      place. With neither source flag, an already-installed executor whose
 *      SemVer sits inside this exclave's `execdVersionAllowed` range is
 *      reused (its shim must still match, when the probe says one is
 *      required), so a re-run that only updates host.json/unit needs no
 *      token;
 *   5. union this exclave and uid into `/var/lib/muzzle-execd/host.json`
 *      (immutable `hostId`, exclusive lock);
 *   6. write `/etc/muzzle/grant-keys.json` only when absent (`--grant-keys-file`,
 *      or fetched with the same token);
 *   7. ensure the `muzzle-sudo` group exists and the agent is in it;
 *   8. write the systemd unit, `daemon-reload`, then reload the running service
 *      (same/older binary) or `enable --now` / `restart` it (absent / upgrade);
 *   9. print the posture the operator should see in the Console — including a
 *      `probe` run *as the agent uid* (`sudo -n -u #<uid> -- … --probe`), since
 *      the daemon admits nobody else and a root probe would be a refused line
 *      in journald on every install.
 *
 * The token is the only remote credential: the Console mints it
 * (`POST /api/execd/download-token`) and prefills it into this command. It is
 * short-lived, so `--token-file` exists for shells that would otherwise keep it
 * in `~/.bash_history`.
 */

import { createHash, randomUUID } from "node:crypto";
import {
  chmodSync,
  chownSync,
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { execdSystemdUnit } from "@muzzle/protocol/daemon-unit";
import {
  compareSemVer,
  DEFAULT_EXECD_VERSION_ALLOWED,
  type ExecdProbeResult,
  execdVersionSatisfies,
  isExecdProbeResult,
  parseSemVer,
} from "@muzzle/protocol/execd";
import { type HostState, hostIdFromUuid } from "@muzzle/protocol/host-state";
import { type Config, getConfig } from "../config";
import { ensureHostState } from "./host-state";
import {
  EXECD_SOCKET_GROUP,
  RUNUSER_CANDIDATES,
  runtimeBinaryPath,
  runtimeDirPath,
  SUDO_CANDIDATES,
  SUDO_GATE_PATHS,
  type SudoGatePaths,
} from "./paths";
import { assertTrustedSource, checkRuntimeDir, RUNTIME_DIR_MODE } from "./self-install";
import { type AgentUser, resolveAgentUser } from "./user";

export const SUDO_GATE_USAGE = `muzzle-mcp --sudo-gate — one-command host setup for the Muzzle sudo gate

Usage: sudo ./muzzle-mcp --sudo-gate (--allow-uid <uid> | --agent-user <name>) [options]

  --allow-uid <uid>       admit this existing uid (the Console prefills it)
  --agent-user <name>     admit this existing account instead of a uid
  --token <token>         Console download token (fetches muzzle-execd, plus the
                          shim when the binary's --requires-shim probe demands it;
                          each half is single-use per token)
  --token-file <path>     read the token from a file (keeps it out of the shell history)
  --execd-file <path>     offline fallback: install this muzzle-execd binary
  --execd-sha256 <hex>    with --execd-file: require this sha256 of the file
  --shim-file <path>      the fd-exec shim (muzzle-execd-shim) to install with it;
                          required only when the executor's --requires-shim probe
                          says so — legacy pre-shim executors install alone
  --shim-sha256 <hex>     with --shim-file: require this sha256 of the file
  --grant-keys-file <p>   offline fallback: install this grant-keys.json
  --force-downgrade       allow installing an older muzzle-execd than the installed one
  --help                  this text

The agent's MCP binary is user-owned (~/.local/share/muzzle/<exclaveId>/muzzle-mcp) and is
never written by this installer; it installs execd/host.json/grant-keys/unit only.
Idempotent: re-running only appends this exclave/uid to /var/lib/muzzle-execd/host.json.
Without --token or --execd-file it keeps an installed muzzle-execd whose reported version
is a valid SemVer within this exclave's execdVersionAllowed range, so a host.json/unit
update needs no token. muzzle-execd has its own version (clients/execd/version.txt);
there is no protocol-version comparison here.
It never creates the agent user, never edits an existing grant-keys.json, and refuses
an account that is already root-equivalent (sudo/wheel/admin group or a sudoers rule).
`;

/** One command result; never throws (the caller decides what a failure means). */
export interface ExecResult {
  status: number;
  stdout: string;
  stderr: string;
}

/** The command seam: `Bun.spawnSync` without a shell, always. */
export type ExecFn = (argv: string[]) => ExecResult;

/** One HTTP response, reduced to what this installer needs. */
export interface FetchResponse {
  status: number;
  /** `x-execd-sha256` (or any header the download contract names). */
  header: (name: string) => string | null;
  bytes: () => Promise<Uint8Array>;
}

/** The HTTP seam; the production default pins the Hub's TLS certificate. */
export type FetchFn = (
  url: string,
  options: { ca: string[]; authorization?: string },
) => Promise<FetchResponse>;

/** Everything injectable; production passes nothing. */
export interface SudoGateDeps {
  paths?: Partial<SudoGatePaths>;
  config?: Config;
  getuid?: () => number | null;
  log?: (line: string) => void;
  exec?: ExecFn;
  fetch?: FetchFn;
  readFile?: (path: string) => string;
  /** `host_<uuidv7>` generator for a fresh `host.json`. */
  uuid?: () => string;
  sleep?: (ms: number) => void;
  /** The running binary; defaults to `process.execPath`. */
  binaryPath?: string;
  /** `statSync` seam for the install-path ownership checks. */
  stat?: (path: string) => { isDirectory(): boolean; isFile(): boolean; uid: number; mode: number };
  /**
   * `existsSync` seam for the two lookups that decide what *can* run: the
   * socket file and the `sudo`/`runuser` used for the posture probe.
   */
  exists?: (path: string) => boolean;
}

/** The parsed CLI of `--sudo-gate`. */
export interface SudoGateOptions {
  allowUid: number | null;
  agentUser: string | null;
  token: string | null;
  tokenFile: string | null;
  execdFile: string | null;
  /** Optional sha256 pin for `--execd-file` (the token path carries x-execd-sha256). */
  execdSha256: string | null;
  /** The fd-exec shim binary to install alongside the executor (only when the executor's --requires-shim probe demands it). */
  shimFile: string | null;
  /** Optional sha256 pin for `--shim-file`. */
  shimSha256: string | null;
  grantKeysFile: string | null;
  forceDowngrade: boolean;
  help: boolean;
}

/** True when this process was started as the installer. */
export function isSudoGateInvocation(argv: readonly string[]): boolean {
  return argv.includes("--sudo-gate");
}

/**
 * Parses `--sudo-gate`'s own flags. `--sudo-gate` and the `--flag=value` form
 * are both accepted; anything unknown is an error rather than ignored, so a
 * typo cannot silently install a half-configured host.
 */
export function parseSudoGateArgs(argv: readonly string[]): SudoGateOptions {
  const options: SudoGateOptions = {
    allowUid: null,
    agentUser: null,
    token: null,
    tokenFile: null,
    execdFile: null,
    execdSha256: null,
    shimFile: null,
    shimSha256: null,
    grantKeysFile: null,
    forceDowngrade: false,
    help: false,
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
      case "--sudo-gate":
        break;
      case "--help":
      case "-h":
        options.help = true;
        break;
      case "--force-downgrade":
        options.forceDowngrade = true;
        break;
      case "--allow-uid": {
        const [value, at] = takeValue(flag, inline, i);
        const uid = Number.parseInt(value, 10);
        if (!Number.isSafeInteger(uid) || uid < 1) {
          throw new Error("--allow-uid must be a whole number >= 1 (uid 0 is the executor)");
        }
        options.allowUid = uid;
        i = at;
        break;
      }
      case "--agent-user": {
        const [value, at] = takeValue(flag, inline, i);
        if (value.trim() === "") throw new Error("--agent-user must not be empty");
        options.agentUser = value.trim();
        i = at;
        break;
      }
      case "--token": {
        const [value, at] = takeValue(flag, inline, i);
        if (value.trim() === "") throw new Error("--token must not be empty");
        options.token = value.trim();
        i = at;
        break;
      }
      case "--token-file": {
        const [value, at] = takeValue(flag, inline, i);
        options.tokenFile = value;
        i = at;
        break;
      }
      case "--execd-file": {
        const [value, at] = takeValue(flag, inline, i);
        options.execdFile = value;
        i = at;
        break;
      }
      case "--execd-sha256": {
        const [value, at] = takeValue(flag, inline, i);
        const hex = value.trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(hex)) {
          throw new Error("--execd-sha256 must be a 64-char hex sha256");
        }
        options.execdSha256 = hex;
        i = at;
        break;
      }
      case "--shim-file": {
        const [value, at] = takeValue(flag, inline, i);
        options.shimFile = value;
        i = at;
        break;
      }
      case "--shim-sha256": {
        const [value, at] = takeValue(flag, inline, i);
        const hex = value.trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(hex)) {
          throw new Error("--shim-sha256 must be a 64-char hex sha256");
        }
        options.shimSha256 = hex;
        i = at;
        break;
      }
      case "--grant-keys-file": {
        const [value, at] = takeValue(flag, inline, i);
        options.grantKeysFile = value;
        i = at;
        break;
      }
      default:
        throw new Error(`unknown argument: ${raw}`);
    }
  }

  if (options.token !== null && options.tokenFile !== null) {
    throw new Error("pass --token or --token-file, not both");
  }
  if (options.execdSha256 !== null && options.execdFile === null) {
    throw new Error("--execd-sha256 only makes sense with --execd-file");
  }
  if (options.shimSha256 !== null && options.shimFile === null) {
    throw new Error("--shim-sha256 only makes sense with --shim-file");
  }
  return options;
}

// --- small pure helpers ---------------------------------------------------------------
//
// Version parsing/comparison is NOT hand-rolled here: `parseSemVer` /
// `compareSemVer` come from `@muzzle/protocol/execd` (the execd's own SemVer),
// so the installer, the posture and the Hub compare versions identically.

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** Writes `bytes` to `path` atomically as `mode root:root`. */
function writeRootOwned(path: string, bytes: string | Uint8Array, mode: number): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o755 });
  const temp = `${path}.tmp-${process.pid}`;
  const fd = openSync(temp, "w", mode);
  try {
    if (typeof bytes === "string") writeSync(fd, bytes);
    else writeSync(fd, bytes);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  chmodSync(temp, mode);
  try {
    chownSync(temp, 0, 0);
  } catch {
    // Non-root tests: the file is still written, ownership stays as-is.
  }
  renameSync(temp, path);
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

/** The production HTTP client: pinned to the Hub's certificate, no redirects. */
const defaultFetch: FetchFn = async (url, options) => {
  const response = await fetch(url, {
    method: "GET",
    redirect: "error",
    signal: AbortSignal.timeout(120_000),
    headers: options.authorization === undefined ? {} : { authorization: options.authorization },
    // The Hub is self-signed with a pinned certificate: trust exactly the PEMs
    // the binary was built with, never the system store.
    tls: { ca: options.ca },
  });
  return {
    status: response.status,
    header: (name) => response.headers.get(name),
    bytes: async () => new Uint8Array(await response.arrayBuffer()),
  };
};

// --- steps ---------------------------------------------------------------------------

/** The version the installed binary reports, or `null` when it is not installed. */
function installedExecdVersion(exec: ExecFn, binaryPath: string): string | null {
  if (!existsSync(binaryPath)) return null;
  const result = exec([binaryPath, "--version"]);
  if (result.status !== 0) return null;
  const version = result.stdout.trim();
  return version === "" ? null : version;
}

interface ExecdArtifact {
  bytes: Uint8Array;
  /** Where the bytes came from, for the summary line. */
  source: "download" | "file";
}

/**
 * Reads the executor binary from `--execd-file`, or downloads it with the
 * Console token. The download's `x-execd-sha256` is mandatory: without it there
 * is nothing to compare the streamed bytes against, and installing a truncated
 * ~50 MiB binary as root is exactly the failure this check exists for.
 */
async function resolveExecdArtifact(options: {
  paths: SudoGatePaths;
  token: string | null;
  execdFile: string | null;
  /** Optional sha256 pin for the `--execd-file` bytes (hex, lowercase). */
  execdSha256: string | null;
  fetch: FetchFn;
  config: Config;
}): Promise<ExecdArtifact> {
  if (options.execdFile !== null) {
    const bytes = new Uint8Array(readFileSync(options.execdFile));
    if (bytes.length === 0) throw new Error(`${options.execdFile} is empty`);
    // The offline path pins by an explicit `--execd-sha256` (the token path
    // carries `x-execd-sha256` instead): without either there is nothing to
    // compare the bytes against, and installing a truncated binary as root is
    // exactly the failure the check exists for.
    if (options.execdSha256 !== null) {
      const actual = sha256Hex(bytes);
      if (actual !== options.execdSha256) {
        throw new Error(
          `${options.execdFile} failed its sha256 check (expected ${options.execdSha256}, got ${actual})`,
        );
      }
    }
    return { bytes, source: "file" };
  }
  if (options.token === null) {
    throw new Error(
      "no muzzle-execd source: pass --token (from the Console) or --execd-file <path>",
    );
  }
  const base = options.config.baseUrl.replace(/\/+$/, "");
  const url = `${base}/api/execd/download?token=${encodeURIComponent(options.token)}`;
  const response = await options.fetch(url, { ca: options.config.serverCerts });
  if (response.status !== 200) {
    throw new Error(
      `the download token was refused (HTTP ${response.status}); mint a fresh one in the Console`,
    );
  }
  const expected = response.header("x-execd-sha256");
  if (expected === null || !/^[0-9a-fA-F]{64}$/.test(expected)) {
    throw new Error("the download response carried no x-execd-sha256 header; refusing to install");
  }
  const bytes = await response.bytes();
  const actual = sha256Hex(bytes);
  if (actual !== expected.toLowerCase()) {
    throw new Error(
      `muzzle-execd download failed its sha256 check (expected ${expected.toLowerCase()}, got ${actual})`,
    );
  }
  return { bytes, source: "download" };
}

/**
 * What the binary step settled on: the version the host now runs, and which
 * systemd verb that implies. `unchanged` covers both an equal-version reinstall
 * and the reuse path, where nothing was written at all.
 */
interface ExecdInstall {
  version: string;
  action: "installed" | "upgraded" | "unchanged";
}

/**
 * Answers whether an executor binary requires the fd-exec shim, by asking the
 * binary itself. Exactly three answers exist, and anything else is REFUSED:
 *
 * - exit 0 printing `true` — a shim-requiring build (every build from the
 *   fd-exec tree);
 * - the explicit legacy signature — exit 2 with `unknown argument:
 *   --requires-shim`, the old CLI parser rejecting a flag it does not know —
 *   a pre-shim build that never needed a shim;
 * - ANY other result (a crash, a wrong exit code, unexpected output) throws:
 *   a broken new binary must not be misclassified as legacy and installed
 *   without its shim. The install aborts with a clear error before anything
 *   is renamed — fail-closed, not fail-open.
 */
function executorRequiresShim(exec: ExecFn, binaryPath: string): boolean {
  const result = exec([binaryPath, "--requires-shim"]);
  if (result.status === 0 && result.stdout.trim() === "true") return true;
  if (isLegacyRequiresShimProbe(result)) return false;
  const seen = (result.stderr.trim() || result.stdout.trim() || "no output").slice(0, 200);
  throw new Error(
    `cannot determine whether ${binaryPath} requires the fd-exec shim: ` +
      `--requires-shim exited ${result.status} with unexpected output (${seen}); ` +
      "refusing to install an executor whose shim requirement is unknown " +
      '(expected exit 0 printing "true", or the legacy exit-2 unknown-flag answer)',
  );
}

/**
 * The explicit pre-shim signature: the legacy CLI parser rejecting the new
 * flag (exit 2, `unknown argument: --requires-shim` on stderr). Only this
 * shape reads as legacy — any other failure is a broken binary, not a legacy
 * one, and must not silently install without a shim.
 */
function isLegacyRequiresShimProbe(result: ExecResult): boolean {
  return result.status === 2 && result.stderr.includes("unknown argument: --requires-shim");
}

/**
 * Installs the executor, plus the fd-exec shim when the executor requires
 * one, and reports the version transition. A downgrade is refused unless
 * `--force-downgrade`: versions are compared by the execd's own SemVer, and
 * an older executor is a deliberate operator decision, not a default.
 *
 * The staged executor is probed (`--requires-shim`) to learn whether it needs
 * the shim — the binary is the authority, not the Hub and not a version
 * guess. Legacy (pre-shim) executors install alone; shim-requiring executors
 * install as a pair. Either way everything is staged and verified (the staged
 * `--version` of each artifact, and the shim's version must equal the
 * executor's — the pair moves together) BEFORE the first rename, so a corrupt
 * download or a mismatched shim never leaves a half-installed pair. The two
 * renames themselves are not atomic together; a failure between them still
 * leaves the daemon fail-closed (it refuses every exec until a matching shim
 * is in place), which is the safe direction.
 */
async function installExecdPair(options: {
  paths: SudoGatePaths;
  execd: ExecdArtifact;
  /**
   * Resolves the shim artifact (file or Hub download). Called only when the
   * staged executor probe says a shim is required, so a legacy executor never
   * spends a token half or demands a `--shim-file` it does not need.
   */
  resolveShim: () => Promise<ExecdArtifact>;
  exec: ExecFn;
  forceDowngrade: boolean;
  log: (line: string) => void;
}): Promise<ExecdInstall> {
  // A v1 binary has no `--version`, so `installedExecdVersion` returns null for
  // it exactly as for an absent file. The presence check keeps the two apart:
  // an installed binary with an unreadable version is a pre-2.0 executor and
  // must be replaced with a restart, not treated as a fresh install.
  const installed = existsSync(options.paths.execdBinary);
  const previous = installed
    ? installedExecdVersion(options.exec, options.paths.execdBinary)
    : null;

  const stagedExecd = `${options.paths.execdBinary}.new-${process.pid}`;
  const stagedShim = `${options.paths.execdShim}.new-${process.pid}`;
  mkdirSync(dirname(options.paths.execdBinary), { recursive: true, mode: 0o755 });
  mkdirSync(dirname(options.paths.execdShim), { recursive: true, mode: 0o755 });
  writeRootOwned(stagedExecd, options.execd.bytes, 0o755);
  const source = options.execd.source === "download" ? "downloaded" : "given";
  const cleanup = (): void => {
    // A refused staged pair must not litter the install directory.
    for (const staged of [stagedExecd, stagedShim]) {
      try {
        unlinkSync(staged);
      } catch {
        // Already renamed (the success path) or never written.
      }
    }
  };
  try {
    const reported = options.exec([stagedExecd, "--version"]);
    if (reported.status !== 0) {
      throw new Error(
        `the ${source} muzzle-execd does not run ` +
          `(${reported.stderr.trim() || `exit ${reported.status}`}); nothing was installed`,
      );
    }
    const version = reported.stdout.trim();

    if (previous !== null) {
      const order =
        parseSemVer(previous) !== null && parseSemVer(version) !== null
          ? compareSemVer(version, previous)
          : null;
      if (order !== null && order < 0 && !options.forceDowngrade) {
        throw new Error(
          `refusing to downgrade muzzle-execd ${previous} -> ${version} ` +
            "(pass --force-downgrade if that is really what you want)",
        );
      }
    }

    // The binary itself declares whether it needs the shim.
    const shimRequired = executorRequiresShim(options.exec, stagedExecd);
    let shimVersion: string | null = null;
    if (shimRequired) {
      // Resolve and stage the shim only now: a legacy executor never spends a
      // token half or demands a --shim-file it does not need, and a refusal
      // here still happens before anything is renamed.
      const shim = await options.resolveShim();
      // The shim's OWN source, not the executor's: `--token` + `--shim-file`
      // is a downloaded executor with a GIVEN shim, and the error must say
      // which artifact actually failed to run.
      const shimSource = shim.source === "download" ? "downloaded" : "given";
      writeRootOwned(stagedShim, shim.bytes, 0o755);
      const shimReported = options.exec([stagedShim, "--version"]);
      if (shimReported.status !== 0) {
        throw new Error(
          `the ${shimSource} muzzle-execd-shim does not run ` +
            `(${shimReported.stderr.trim() || `exit ${shimReported.status}`}); nothing was installed`,
        );
      }
      shimVersion = shimReported.stdout.trim();
      if (shimVersion !== version) {
        throw new Error(
          `the muzzle-execd-shim reports ${shimVersion === "" ? "no version" : shimVersion}, but the ` +
            `executor being installed is ${version}; the pair must come from the same release ` +
            "(rebuild both with clients/execd/build.sh); nothing was installed",
        );
      }
    }

    renameSync(stagedExecd, options.paths.execdBinary);
    if (shimVersion !== null) renameSync(stagedShim, options.paths.execdShim);
    for (const target of [
      options.paths.execdBinary,
      ...(shimVersion === null ? [] : [options.paths.execdShim]),
    ]) {
      chmodSync(target, 0o755);
      try {
        chownSync(target, 0, 0);
      } catch {
        // Non-root tests only.
      }
    }

    const action = !installed ? "installed" : previous === version ? "unchanged" : "upgraded";
    options.log(
      `muzzle-execd ${options.paths.execdBinary} — ${action}` +
        (installed ? ` ${previous ?? "no version"} -> ${version}` : ` ${version}`),
    );
    if (shimVersion !== null) {
      options.log(`muzzle-execd-shim ${options.paths.execdShim} — ${action} ${shimVersion}`);
    } else {
      options.log(
        `muzzle-execd-shim — not installed: muzzle-execd ${version} predates the fd-exec ` +
          "shim and does not require one (legacy executor)",
      );
    }
    return { version, action };
  } catch (error) {
    cleanup();
    throw error;
  }
}

/**
 * The no-source path: a re-run that only has to update `host.json`, the unit or
 * the group keeps the installed executor when it reports a valid SemVer that
 * satisfies this exclave's `execdVersionAllowed` range. Demanding a fresh
 * single-use Console token for that would be pointless — nothing about the
 * binary changed. There is no protocol-version constant to match anymore: the
 * installed execd's own version is compared against the configured range only.
 *
 * Anything else — no binary at all, a pre-2.0 build without `--version`, an
 * unparseable version, or a version outside the allowed range — is refused
 * instead of quietly kept, and the refusal names the installed version (or its
 * absence) plus the two update sources.
 */
function reuseInstalledExecd(options: {
  paths: SudoGatePaths;
  exec: ExecFn;
  log: (line: string) => void;
  execdVersionAllowed: string;
}): ExecdInstall {
  const installed = options.paths.execdBinary;
  const previous = installedExecdVersion(options.exec, installed);
  const allowed = options.execdVersionAllowed || DEFAULT_EXECD_VERSION_ALLOWED;
  if (
    previous !== null &&
    parseSemVer(previous) !== null &&
    execdVersionSatisfies(previous, allowed)
  ) {
    options.log(`muzzle-execd ${installed} — unchanged ${previous} (installed; no token needed)`);
    return { version: previous, action: "unchanged" };
  }

  const state = !existsSync(installed)
    ? `no muzzle-execd is installed at ${installed}`
    : previous === null
      ? `the muzzle-execd installed at ${installed} reports no version (a pre-2.0 build)`
      : !execdVersionSatisfies(previous, allowed)
        ? `the muzzle-execd installed at ${installed} is ${previous}, outside this exclave's ` +
          `execdVersionAllowed range ${allowed}`
        : `the muzzle-execd installed at ${installed} reports ${previous}, which is not a SemVer`;
  throw new Error(
    `${state}. Re-run with --token (from the Console) or --execd-file <path> to install a ` +
      "current muzzle-execd.",
  );
}

/**
 * Reads the fd-exec shim from `--shim-file` (offline) or from the Hub's
 * `GET /api/execd/download-shim?token=…` (the pair's second half, sha-pinned
 * by its `x-execd-sha256` header). Called only when the executor probe says
 * the shim is required — legacy executors never reach this. A Hub answer of
 * `x-execd-shim-status: not-required` means the release carries no shim asset
 * while the executor demands one: a broken release, refused with a precise
 * message rather than a guessed 401.
 */
async function resolveShimArtifact(options: {
  token: string | null;
  shimFile: string | null;
  /** Optional sha256 pin for the `--shim-file` bytes (hex, lowercase). */
  shimSha256: string | null;
  fetch: FetchFn;
  config: Config;
}): Promise<ExecdArtifact> {
  if (options.shimFile !== null) {
    const bytes = new Uint8Array(readFileSync(options.shimFile));
    if (bytes.length === 0) throw new Error(`${options.shimFile} is empty`);
    if (options.shimSha256 !== null) {
      const actual = sha256Hex(bytes);
      if (actual !== options.shimSha256) {
        throw new Error(
          `${options.shimFile} failed its sha256 check (expected ${options.shimSha256}, got ${actual})`,
        );
      }
    }
    return { bytes, source: "file" };
  }
  if (options.token === null) {
    throw new Error(
      "no muzzle-execd-shim source: pass --shim-file <path> (built alongside muzzle-execd by " +
        "clients/execd/build.sh) or --token <tok> (the Hub serves the shim as the second half " +
        "of the download pair). The daemon fails closed without its shim, so installing a new " +
        "executor without one would leave the host unable to exec.",
    );
  }
  // The token path: the Hub serves the shim as the pair's second half, each
  // half single-use per token (the executor download consumed the first).
  const base = options.config.baseUrl.replace(/\/+$/, "");
  const url = `${base}/api/execd/download-shim?token=${encodeURIComponent(options.token)}`;
  const response = await options.fetch(url, { ca: options.config.serverCerts });
  if (response.header("x-execd-shim-status") === "not-required") {
    // The Hub says the release carries no shim asset, but the executor probe
    // said one is required: the release is incomplete. Refuse precisely
    // instead of guessing from the status code.
    throw new Error(
      "the Hub reports this release carries no shim asset (shim_not_required), but the " +
        "executor being installed requires one — the release is incomplete; pass " +
        "--shim-file <path> (built by clients/execd/build.sh) or ask the Hub operator to " +
        "republish the release with its shim asset",
    );
  }
  if (response.status !== 200) {
    throw new Error(
      `the Hub refused the shim download (HTTP ${response.status}); pass --shim-file <path> ` +
        "(built by clients/execd/build.sh), or mint a fresh token from a Hub whose latest " +
        "execd release publishes the shim asset",
    );
  }
  const expected = response.header("x-execd-sha256");
  if (expected === null || !/^[0-9a-fA-F]{64}$/.test(expected)) {
    throw new Error(
      "the shim download response carried no x-execd-sha256 header; refusing to install",
    );
  }
  const bytes = await response.bytes();
  const actual = sha256Hex(bytes);
  if (actual !== expected.toLowerCase()) {
    throw new Error(
      `muzzle-execd-shim download failed its sha256 check (expected ${expected.toLowerCase()}, got ${actual})`,
    );
  }
  return { bytes, source: "download" };
}

/**
 * The reuse path keeps an installed executor, so it must also keep its shim:
 * the daemon fails closed without one. The installed shim has to report the
 * same version as the installed executor — the pair moves together — otherwise
 * the host is refused and the operator is told to install a matching pair.
 */
function verifyInstalledPair(options: {
  paths: SudoGatePaths;
  exec: ExecFn;
  execdVersion: string;
  log: (line: string) => void;
}): void {
  // The installed binary declares whether it needs the shim — a legacy
  // (pre-shim) executor re-runs fine with no shim installed.
  if (!executorRequiresShim(options.exec, options.paths.execdBinary)) {
    options.log(
      `muzzle-execd-shim — not required by the installed muzzle-execd ${options.execdVersion} ` +
        "(legacy pre-shim executor)",
    );
    return;
  }
  const shim = options.paths.execdShim;
  const pairHint =
    "Re-run with --execd-file <path> and --shim-file <path> to install a matching pair.";
  if (!existsSync(shim)) {
    throw new Error(
      `no muzzle-execd-shim is installed at ${shim}, but the executor at ` +
        `${options.paths.execdBinary} is ${options.execdVersion} and fails closed without its ` +
        `shim. ${pairHint}`,
    );
  }
  const version = installedExecdVersion(options.exec, shim);
  if (version !== options.execdVersion) {
    throw new Error(
      `the muzzle-execd-shim installed at ${shim} reports ` +
        `${version === null ? "no version" : version}, but the executor is ` +
        `${options.execdVersion}; the pair must match. ${pairHint}`,
    );
  }
  options.log(`muzzle-execd-shim ${shim} — unchanged ${version} (installed; matches the executor)`);
}

/**
 * `/etc/muzzle/grant-keys.json`, written only when absent: a rotation in
 * progress must not be flattened back to the Hub's current pair by a re-run.
 * The content comes from `--grant-keys-file`, or from the Hub's
 * `GET /api/sudo/signing-keys` using the same Console token as the download.
 */
async function ensureGrantKeys(options: {
  paths: SudoGatePaths;
  token: string | null;
  grantKeysFile: string | null;
  fetch: FetchFn;
  config: Config;
  log: (line: string) => void;
}): Promise<{ action: "kept" | "installed"; kids: string[] }> {
  if (existsSync(options.paths.grantKeys)) {
    const kids = readKids(options.paths.grantKeys);
    options.log(`grant-keys.json — kept ${options.paths.grantKeys} (${kids.length} key(s))`);
    return { action: "kept", kids };
  }

  let raw: string;
  if (options.grantKeysFile !== null) {
    raw = readFileSync(options.grantKeysFile, "utf8");
  } else if (options.token !== null) {
    const base = options.config.baseUrl.replace(/\/+$/, "");
    const response = await options.fetch(`${base}/api/sudo/signing-keys`, {
      ca: options.config.serverCerts,
      authorization: `Bearer ${options.token}`,
    });
    if (response.status !== 200) {
      throw new Error(
        `could not fetch the signing keys (HTTP ${response.status}). ` +
          "Copy the file from the Console and re-run with --grant-keys-file <path>.",
      );
    }
    const body = JSON.parse(new TextDecoder().decode(await response.bytes())) as {
      grantKeysJson?: unknown;
    };
    if (typeof body.grantKeysJson !== "string") {
      throw new Error(
        "the signing-keys response carried no grantKeysJson; re-run with --grant-keys-file <path>",
      );
    }
    raw = body.grantKeysJson;
  } else {
    throw new Error(
      "no grant-keys.json source: pass --token (from the Console) or --grant-keys-file <path>",
    );
  }

  const kids = readKidsJson(raw);
  if (kids.length === 0) {
    throw new Error(
      "the grant-keys.json content pins no keys; a keyless executor denies every grant. " +
        "Copy the file from the Console (Host setup) and retry.",
    );
  }
  writeRootOwned(options.paths.grantKeys, raw.endsWith("\n") ? raw : `${raw}\n`, 0o644);
  options.log(`grant-keys.json — installed ${options.paths.grantKeys} (${kids.length} key(s))`);
  return { action: "installed", kids };
}

function readKids(path: string): string[] {
  try {
    return readKidsJson(readFileSync(path, "utf8"));
  } catch {
    return [];
  }
}

function readKidsJson(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw) as { keys?: unknown };
    if (!Array.isArray(parsed.keys)) return [];
    const kids: string[] = [];
    for (const entry of parsed.keys as unknown[]) {
      if (typeof entry === "object" && entry !== null) {
        const kid = (entry as Record<string, unknown>).kid;
        if (typeof kid === "string") kids.push(kid);
      }
    }
    return kids;
  } catch {
    return [];
  }
}

/** Ensures the socket group exists and the agent account is a member of it. */
function ensureSocketGroup(options: {
  paths: SudoGatePaths;
  user: AgentUser;
  exec: ExecFn;
  log: (line: string) => void;
}): void {
  const read = () => {
    try {
      return readFileSync(options.paths.group, "utf8");
    } catch {
      return "";
    }
  };
  const groupLine = (text: string): { members: string[] } | null => {
    for (const line of text.split("\n")) {
      const fields = line.split(":");
      if (fields[0] === EXECD_SOCKET_GROUP) {
        return {
          members: (fields[3] ?? "")
            .split(",")
            .map((member) => member.trim())
            .filter((member) => member.length > 0),
        };
      }
    }
    return null;
  };

  let current = groupLine(read());
  if (current === null) {
    const created = options.exec(["groupadd", "--system", EXECD_SOCKET_GROUP]);
    if (created.status !== 0) {
      throw new Error(
        `cannot create the ${EXECD_SOCKET_GROUP} group: ${created.stderr.trim() || `exit ${created.status}`}`,
      );
    }
    options.log(`group — created ${EXECD_SOCKET_GROUP}`);
    current = groupLine(read()) ?? { members: [] };
  }
  if (current.members.includes(options.user.name)) return;

  const added = options.exec(["usermod", "-aG", EXECD_SOCKET_GROUP, options.user.name]);
  if (added.status !== 0) {
    throw new Error(
      `cannot add ${options.user.name} to ${EXECD_SOCKET_GROUP}: ` +
        `${added.stderr.trim() || `exit ${added.status}`}`,
    );
  }
  options.log(`group — added ${options.user.name} to ${EXECD_SOCKET_GROUP}`);
}

/** Writes the unit, reloads systemd and applies the right verb to the service. */
/**
 * A v1 host leaves `/etc/muzzle/executor.json` and `sudo-policy.json` behind.
 * v2 never reads them; renaming keeps them for inspection without implying
 * they are active configuration.
 */
function archiveV1Config(options: { paths: SudoGatePaths; log: (line: string) => void }): void {
  for (const name of ["executor.json", "sudo-policy.json"]) {
    const path = join(options.paths.configDir, name);
    if (!existsSync(path)) continue;
    const archived = `${path}.migrated`;
    try {
      renameSync(path, archived);
      try {
        chmodSync(archived, 0o644);
      } catch {
        // Best effort: the file is inert either way.
      }
      try {
        chownSync(archived, 0, 0);
      } catch {
        // Non-root tests only.
      }
      options.log(`archived v1 config — ${archived}`);
    } catch (error) {
      options.log(
        `warning — could not archive ${path}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }
}

function applyService(options: {
  paths: SudoGatePaths;
  execdAction: "installed" | "upgraded" | "unchanged";
  exec: ExecFn;
  log: (line: string) => void;
}): string {
  const unit = execdSystemdUnit({
    binaryPath: options.paths.execdBinary,
    configDir: options.paths.configDir,
  });
  // A v1 unit differs in its flags (`--config/--policy` vs `--host/--keys`).
  // The running process keeps the old command line until a restart, so a unit
  // change is a restart trigger even when the binary version did not change.
  const previousUnit = existsSync(options.paths.unit)
    ? readFileSync(options.paths.unit, "utf8")
    : null;
  const unitChanged = previousUnit !== unit;
  writeRootOwned(options.paths.unit, unit, 0o644);
  options.log(`unit — wrote ${options.paths.unit}`);

  const reload = options.exec(["systemctl", "daemon-reload"]);
  if (reload.status !== 0) {
    throw new Error(`systemctl daemon-reload failed: ${reload.stderr.trim()}`);
  }

  const active = options.exec(["systemctl", "is-active", "--quiet", "muzzle-execd"]).status === 0;
  if (!active) {
    const started = options.exec(["systemctl", "enable", "--now", "muzzle-execd"]);
    if (started.status !== 0) {
      throw new Error(
        `systemctl enable --now muzzle-execd failed: ${started.stderr.trim() || `exit ${started.status}`}`,
      );
    }
    return "enabled + started";
  }
  if (options.execdAction === "upgraded" || unitChanged) {
    const restarted = options.exec(["systemctl", "restart", "muzzle-execd"]);
    if (restarted.status !== 0) {
      throw new Error(`systemctl restart muzzle-execd failed: ${restarted.stderr.trim()}`);
    }
    const reasons = [
      options.execdAction === "upgraded" ? "binary upgraded" : null,
      unitChanged ? "unit changed" : null,
    ].filter((reason): reason is string => reason !== null);
    return `restarted (${reasons.join(" + ")})`;
  }
  // Same binary (or an equal-version reinstall): a SIGHUP re-reads host.json and
  // grant-keys.json, which is exactly what changed.
  const signalled = options.exec(["systemctl", "reload", "muzzle-execd"]);
  if (signalled.status !== 0) {
    throw new Error(`systemctl reload muzzle-execd failed: ${signalled.stderr.trim()}`);
  }
  return "reloaded (SIGHUP: host.json + grant-keys.json)";
}

/** What the posture probe settled on: an answer, a refusal, or no way to ask. */
type PostureProbe =
  | { kind: "ok"; result: ExecdProbeResult }
  | { kind: "failed"; reason: string }
  | { kind: "skipped" };

/**
 * `--probe` prints one JSON `ProbeOutcome` line and exits `0`/`1`. The line is
 * re-checked rather than trusted: the child runs as a different uid, and a
 * truncated or foreign line must read as a reason, never as a crash in the
 * summary.
 */
function readProbeOutcome(result: ExecResult): PostureProbe {
  const line = result.stdout.trim().split("\n").pop() ?? "";
  try {
    const parsed: unknown = JSON.parse(line);
    if (typeof parsed === "object" && parsed !== null) {
      const record = parsed as Record<string, unknown>;
      if (record.ok === true && isExecdProbeResult(record.result)) {
        return { kind: "ok", result: record.result };
      }
      if (record.ok === false && typeof record.reason === "string") {
        return { kind: "failed", reason: record.reason };
      }
    }
  } catch {
    // Fall through to the spawn-failure reading below.
  }
  return {
    kind: "failed",
    reason: result.stderr.trim() || result.stdout.trim() || `exit ${result.status}`,
  };
}

/**
 * The honest reachability check: the daemon admits only the uids in `host.json`
 * (`SO_PEERCRED`), so root can never prove the gate works by connecting itself —
 * it would be refused, and that refusal would land in journald as a uid-0 audit
 * line on every install. Instead this becomes the agent uid for exactly one
 * probe, the way `muzzle-execd status` does it:
 *
 *     sudo -n -u #<uid> -- <execdBinary> --probe --socket <socket>
 *
 * with `runuser -u <account> -- …` where sudo is absent. Both are argv arrays,
 * never a shell. With neither installed the probe is skipped: falling back to a
 * root probe would only manufacture the refusal this replaces.
 */
function probeAsAgentUid(options: {
  paths: SudoGatePaths;
  uid: number;
  account: string;
  exec: ExecFn;
  exists: (path: string) => boolean;
}): PostureProbe {
  const probeArgv = [options.paths.execdBinary, "--probe", "--socket", options.paths.socket];
  const sudo = SUDO_CANDIDATES.find((candidate) => options.exists(candidate));
  if (sudo !== undefined) {
    return readProbeOutcome(
      options.exec([sudo, "-n", "-u", `#${options.uid}`, "--", ...probeArgv]),
    );
  }
  const runuser = RUNUSER_CANDIDATES.find((candidate) => options.exists(candidate));
  if (runuser === undefined) return { kind: "skipped" };
  return readProbeOutcome(options.exec([runuser, "-u", options.account, "--", ...probeArgv]));
}

/**
 * Prints what the operator should see in the Console afterwards. It reads the
 * files it just wrote instead of trusting the in-memory values, so a mismatch
 * (someone edited `host.json` between the write and the print) is visible.
 */
function reportPosture(options: {
  paths: SudoGatePaths;
  host: HostState;
  user: AgentUser;
  exclaveId: string;
  execdVersion: string;
  kids: string[];
  service: string;
  exec: ExecFn;
  exists: (path: string) => boolean;
  stat: (path: string) => { isDirectory(): boolean; isFile(): boolean; uid: number; mode: number };
  log: (line: string) => void;
}): void {
  const host = options.host;
  options.log("");
  options.log("sudo gate posture");
  options.log(`  agent account     ${options.user.name} (uid ${options.user.uid})`);
  options.log(`  exclave           ${options.exclaveId}`);
  options.log(`  muzzle-execd      ${options.paths.execdBinary} (${options.execdVersion})`);
  options.log(`  service           muzzle-execd ${options.service}`);
  options.log(`  socket            ${options.paths.socket}`);
  options.log(
    `  host.json         host ${host.hostId} · uids [${host.allowedUids.join(", ")}] · ` +
      `exclaves [${host.allowedExclaves.join(", ")}]`,
  );
  options.log(`  grant keys        ${options.kids.length} key(s): ${options.kids.join(", ")}`);
  const runtimeDir = runtimeDirPath(options.user.home, options.exclaveId);
  options.log(
    `  runtime           ${runtimeBinaryPath(options.user.home, options.exclaveId)} ` +
      `(agent-owned, mode 0${RUNTIME_DIR_MODE.toString(8)})`,
  );
  for (const problem of checkRuntimeDir(runtimeDir, options.user.uid, options.stat)) {
    options.log(
      `  warning           ${problem.path} ${problem.reason}; fix it before the agent runs`,
    );
  }

  if (!options.exists(options.paths.socket)) {
    options.log(
      `  warning           ${options.paths.socket} is missing; check ` +
        "`journalctl -u muzzle-execd` for the startup error",
    );
  }

  const probe = probeAsAgentUid({
    paths: options.paths,
    uid: options.user.uid,
    account: options.user.name,
    exec: options.exec,
    exists: options.exists,
  });
  switch (probe.kind) {
    case "ok":
      options.log(`  probe             v${probe.result.version} · hostId ${probe.result.hostId}`);
      break;
    // An unanswerable probe is information, not a failure: the install itself
    // succeeded, and the probe now carries the admitted uid, so nothing was
    // refused (and nothing was written to journald).
    case "failed":
      options.log(`  probe             not answerable as uid ${options.user.uid}: ${probe.reason}`);
      break;
    case "skipped":
      options.log("  probe             skipped (no sudo/runuser)");
      break;
  }

  options.log("");
  options.log(
    `next: point the agent's MCP config at ` +
      `${runtimeBinaryPath(options.user.home, options.exclaveId)}`,
  );
  options.log("next: restart the agent process, then toggle «Allow sudo» in the Console");
}

// --- the entry point -----------------------------------------------------------------

/**
 * Runs the installer. Returns the process exit code; every failure is reported
 * as one actionable line instead of a stack trace, because the operator is
 * reading this in a root shell.
 */
export async function runSudoGate(
  argv: readonly string[],
  deps: SudoGateDeps = {},
): Promise<number> {
  const log =
    deps.log ??
    ((line: string) => {
      process.stderr.write(`[sudo-gate] ${line}\n`);
    });
  const exec = deps.exec ?? defaultExec;
  const fetchFn = deps.fetch ?? defaultFetch;
  const exists = deps.exists ?? ((path: string) => existsSync(path));
  const getuid =
    deps.getuid ?? (() => (typeof process.getuid === "function" ? process.getuid() : null));
  const paths: SudoGatePaths = { ...SUDO_GATE_PATHS, ...deps.paths };

  let options: SudoGateOptions;
  try {
    options = parseSudoGateArgs(argv);
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.stderr.write(SUDO_GATE_USAGE);
    return 2;
  }
  if (options.help) {
    process.stdout.write(SUDO_GATE_USAGE);
    return 0;
  }

  try {
    if (getuid() !== 0) {
      throw new Error("--sudo-gate installs a root executor; run it with sudo");
    }
    if (!existsSync(paths.systemdDir)) {
      throw new Error(
        `no systemd on this host (${paths.systemdDir} is missing). The executor runs every ` +
          "command in a systemd scope; there is nothing to install without it.",
      );
    }

    const cfg = deps.config ?? getConfig();

    if (cfg.exclaveId === "") {
      throw new Error(
        "this binary was built without MUZZLE_EMBED_EXCLAVE_ID, so it cannot name itself " +
          "in host.json. Rebuild it with the exclave id embedded.",
      );
    }

    // 1. The source first: everything below runs as root from this path, so a
    //    location an unprivileged user can write is a hard stop. Nothing is
    //    copied — the agent's own runtime binary is not this installer's file.
    const sourcePath = assertTrustedSource({
      binaryPath: deps.binaryPath ?? process.execPath,
      check: {
        passwdPath: paths.passwd,
        groupPath: paths.group,
        ...(deps.readFile === undefined ? {} : { read: deps.readFile }),
      },
      ...(deps.stat === undefined ? {} : { stat: deps.stat }),
    });
    log(`source — ${sourcePath} (not writable by the agent)`);

    // 2. The agent account.
    const user = resolveAgentUser({
      allowUid: options.allowUid,
      agentUser: options.agentUser,
      passwd: paths.passwd,
      group: paths.group,
      sudoers: paths.sudoers,
      sudoersDir: paths.sudoersDir,
    });
    log(`agent user — ${user.name} (uid ${user.uid}); checked ${user.checked.join(", ")}`);

    // 3. The executor binary.
    const token =
      options.token ??
      (options.tokenFile === null
        ? null
        : (deps.readFile ?? ((path: string) => readFileSync(path, "utf8")))(
            options.tokenFile,
          ).trim());
    // 3. Pinned grant keys, only when absent. This runs before the binary
    //    download because the Console token is single-use: the binary endpoint
    //    consumes it, while the keys endpoint only validates it.
    const keys = await ensureGrantKeys({
      paths,
      token,
      grantKeysFile: options.grantKeysFile,
      fetch: fetchFn,
      config: cfg,
      log,
    });

    // 4. The executor binary, plus the fd-exec shim when the executor
    //    requires one (the staged binary's own --requires-shim probe decides —
    //    legacy pre-shim executors install alone). Only an explicit source
    //    installs bytes: with neither `--token` nor `--execd-file` this keeps
    //    an installed executor whose SemVer satisfies execdVersionAllowed
    //    (and whose shim still matches, when required), so a re-run that only
    //    updates host.json/unit needs no token at all.
    //
    //    Token consumption, stated accurately: the executor download spends
    //    the token's executor half first; the shim half is spent only when
    //    the probe says a shim is required. A shim download failure therefore
    //    can consume the executor half — nothing is installed or renamed in
    //    that case, and the error says to re-mint or pass --shim-file. Offline
    //    (--execd-file), a missing --shim-file for a shim-requiring executor
    //    refuses before anything is staged or renamed.
    const installing = options.execdFile !== null || token !== null;
    const install = installing
      ? await installExecdPair({
          paths,
          execd: await resolveExecdArtifact({
            paths,
            token,
            execdFile: options.execdFile,
            execdSha256: options.execdSha256,
            fetch: fetchFn,
            config: cfg,
          }),
          resolveShim: () =>
            resolveShimArtifact({
              token,
              shimFile: options.shimFile,
              shimSha256: options.shimSha256,
              fetch: fetchFn,
              config: cfg,
            }),
          exec,
          forceDowngrade: options.forceDowngrade,
          log,
        })
      : reuseInstalledExecd({
          paths,
          exec,
          log,
          execdVersionAllowed: cfg.execdVersionAllowed,
        });
    if (!installing) {
      verifyInstalledPair({ paths, exec, execdVersion: install.version, log });
    }

    // 5. The host state: union this exclave + uid, keep the hostId.
    const hostOutcome = ensureHostState({
      path: paths.hostState,
      uid: user.uid,
      exclaveId: cfg.exclaveId,
      newHostId: () => hostIdFromUuid(deps.uuid?.() ?? randomUUID()),
      ...(deps.readFile === undefined ? {} : { readFile: deps.readFile }),
      ...(deps.sleep === undefined ? {} : { sleep: deps.sleep }),
    });
    log(
      `host.json — ${hostOutcome.created ? "created" : hostOutcome.changed ? "updated" : "unchanged"} ` +
        `${paths.hostState} (host ${hostOutcome.state.hostId})`,
    );

    // 6. Socket group membership.
    ensureSocketGroup({ paths, user, exec, log });

    // 7. Unit + service.
    const service = applyService({ paths, execdAction: install.action, exec, log });
    // 8. A v1 host's policy files are inert under v2; archive them so nobody
    //    mistakes them for active configuration.
    archiveV1Config({ paths, log });

    // 9. Posture.
    reportPosture({
      paths,
      host: hostOutcome.state,
      user,
      exclaveId: cfg.exclaveId,
      execdVersion: install.version,
      kids: keys.kids,
      service,
      exec,
      exists,
      stat: deps.stat ?? statSync,
      log,
    });
    return 0;
  } catch (error) {
    log(`error — ${error instanceof Error ? error.message : String(error)}`);
    return 1;
  }
}
