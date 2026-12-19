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
 *   4. install `muzzle-execd` — downloaded with a single-use token the
 *      installer mints ITSELF over the binary's embedded mTLS credentials
 *      (one ephemeral op on the Hub's exclave TCP port, then
 *      `GET /api/execd/download` with the token in the Authorization header,
 *      sha256 from `x-execd-sha256`) or copied from `--execd-file`
 *      (optionally pinned with `--execd-sha256`); a downgrade needs
 *      `--force-downgrade`. With no `--execd-file`, an already-installed
 *      binary that reports a valid SemVer inside this exclave's
 *      `execdVersionAllowed` range is reused, so a re-run that only updates
 *      host.json/unit needs no network;
 *   5. union this exclave and uid into `/var/lib/muzzle-execd/host.json`
 *      (immutable `hostId`, exclusive lock);
 *   6. write `/etc/muzzle/grant-keys.json` only when absent (`--grant-keys-file`,
 *      or fetched from `GET /api/sudo/signing-keys` with the same minted
 *      token — the keys endpoint only validates it, the download consumes
 *      it, so keys are fetched first);
 *   7. ensure the `muzzle-sudo` group exists and the agent is in it;
 *   8. write the systemd unit, `daemon-reload`, then reload the running service
 *      (same/older binary) or `enable --now` / `restart` it (absent / upgrade);
 *   9. print the posture the operator should see in the Console — including a
 *      `probe` run *as the agent uid* (`sudo -n -u #<uid> -- … --probe`), since
 *      the daemon admits nobody else and a root probe would be a refused line
 *      in journald on every install.
 *
 * The installer never handles a user token: the Console shows a secret-free
 * command, and the download token is minted on the host over the embedded
 * mTLS client certificate (`sudo.execdDownloadToken`, see
 * `mtls-mint.ts` and docs/design/sudo-gate.md). It is short-lived and
 * single-use, travels only in the `Authorization: Bearer` header, and never
 * appears in argv, a URL or a log line.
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
import type { SudoExecdDownloadTokenResult } from "@muzzle/protocol/sudo";
import { type Config, getConfig } from "../config";
import { ensureHostState } from "./host-state";
import { mintExecdDownloadTokenOverMtls } from "./mtls-mint";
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
  --execd-file <path>     offline fallback: install this muzzle-execd binary
  --execd-sha256 <hex>    with --execd-file: require this sha256 of the file
  --grant-keys-file <p>   offline fallback: install this grant-keys.json
  --force-downgrade       allow installing an older muzzle-execd than the installed one
  --help                  this text

The agent's MCP binary is user-owned (~/.local/share/muzzle/<exclaveId>/muzzle-mcp) and is
never written by this installer; it installs execd/host.json/grant-keys/unit only.
Idempotent: re-running only appends this exclave/uid to /var/lib/muzzle-execd/host.json.
Without --execd-file the installer downloads muzzle-execd itself: it mints a single-use
download token over the binary's embedded mTLS credentials (no Console token, nothing in
argv or URLs) and fetches the binary with that token in the Authorization header. An
installed muzzle-execd whose reported version is a valid SemVer within this exclave's
execdVersionAllowed range is reused, so a host.json/unit update needs no network.
muzzle-execd has its own version (clients/execd/version.txt);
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
  /**
   * The one-shot mTLS token mint seam. Production defaults to
   * `mintExecdDownloadTokenOverMtls` (the embedded client certificate against
   * the Hub's exclave TCP port); tests inject a fake. Called at most once per
   * run, and only when a remote fetch is actually needed.
   */
  mintDownloadToken?: (config: Config) => Promise<SudoExecdDownloadTokenResult>;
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
  execdFile: string | null;
  /** Optional sha256 pin for `--execd-file` (the download path carries x-execd-sha256). */
  execdSha256: string | null;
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
    execdFile: null,
    execdSha256: null,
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
      case "--token":
      case "--token-file": {
        // Removed from the flow: the installer mints its own download token
        // over the embedded mTLS credentials. Refuse loudly (with the value
        // NEVER stored or echoed) so an old Console command cannot silently
        // install a half-configured host.
        throw new Error(
          `${flag} is no longer accepted: the installer mints its own download token over ` +
            "the binary's embedded mTLS credentials. Re-copy the secret-free command from " +
            "the Console, or use --execd-file <path> for an offline install.",
        );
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
      case "--grant-keys-file": {
        const [value, at] = takeValue(flag, inline, i);
        options.grantKeysFile = value;
        i = at;
        break;
      }
      default:
        // Echo the flag only, never the raw argument: an inline value
        // (`--typo=<secret>`) must not reach stderr or a shell history.
        throw new Error(`unknown argument: ${flag}`);
    }
  }

  if (options.execdSha256 !== null && options.execdFile === null) {
    throw new Error("--execd-sha256 only makes sense with --execd-file");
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

/**
 * Defense in depth: a download token must never reach a log line or stderr,
 * even if a future message interpolates one (tokens look like exd_<64 hex>).
 * Exported so the redaction itself is unit-testable.
 */
export function redactToken(line: string): string {
  return line.replace(/exd_[0-9a-f]{16,}/g, "exd_<redacted>");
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
 * token the installer minted itself over mTLS. The download's
 * `x-execd-sha256` is mandatory: without it there is nothing to compare the
 * streamed bytes against, and installing a truncated ~50 MiB binary as root
 * is exactly the failure this check exists for. The header is additionally
 * cross-checked against the sha256 the mTLS mint promised, so the HTTPS
 * artifact is pinned to the exact digest resolved over the authenticated
 * channel. The URL is token-free — the token rides only the Authorization
 * header.
 */
async function resolveExecdArtifact(options: {
  paths: SudoGatePaths;
  execdFile: string | null;
  /** Optional sha256 pin for the `--execd-file` bytes (hex, lowercase). */
  execdSha256: string | null;
  /** The cached mTLS mint (once per run): token + the promised sha256. */
  getMint: () => Promise<SudoExecdDownloadTokenResult>;
  fetch: FetchFn;
  config: Config;
}): Promise<ExecdArtifact> {
  if (options.execdFile !== null) {
    const bytes = new Uint8Array(readFileSync(options.execdFile));
    if (bytes.length === 0) throw new Error(`${options.execdFile} is empty`);
    // The offline path pins by an explicit `--execd-sha256` (the download
    // path carries `x-execd-sha256` instead): without either there is nothing
    // to compare the bytes against, and installing a truncated binary as
    // root is exactly the failure the check exists for.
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
  const mint = await options.getMint();
  const base = options.config.baseUrl.replace(/\/+$/, "");
  const response = await options.fetch(`${base}/api/execd/download`, {
    ca: options.config.serverCerts,
    authorization: `Bearer ${mint.token}`,
  });
  if (response.status !== 200) {
    throw new Error(
      `the download token was refused (HTTP ${response.status}); re-run to mint a fresh one, ` +
        "or use --execd-file <path> for an offline install",
    );
  }
  const expected = response.header("x-execd-sha256");
  if (expected === null || !/^[0-9a-fA-F]{64}$/.test(expected)) {
    throw new Error("the download response carried no x-execd-sha256 header; refusing to install");
  }
  const pinned = expected.toLowerCase();
  // Pin the HTTPS artifact to the digest the mTLS mint promised: a header
  // that disagrees means the bytes did not come from the artifact the Hub
  // resolved over the authenticated channel.
  if (pinned !== mint.sha256.toLowerCase()) {
    throw new Error(
      `the download's x-execd-sha256 (${pinned}) does not match the sha256 the mTLS mint ` +
        `promised (${mint.sha256.toLowerCase()}); refusing to install`,
    );
  }
  const bytes = await response.bytes();
  const actual = sha256Hex(bytes);
  if (actual !== pinned) {
    throw new Error(
      `muzzle-execd download failed its sha256 check (expected ${pinned}, got ${actual})`,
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
 * Installs the artifact and reports the version transition. A downgrade is
 * refused unless `--force-downgrade`: versions are compared by the execd's own
 * SemVer, and an older executor is a deliberate operator decision, not a default.
 */
function installExecd(options: {
  paths: SudoGatePaths;
  artifact: ExecdArtifact;
  exec: ExecFn;
  forceDowngrade: boolean;
  log: (line: string) => void;
}): ExecdInstall {
  // A v1 binary has no `--version`, so `installedExecdVersion` returns null for
  // it exactly as for an absent file. The presence check keeps the two apart:
  // an installed binary with an unreadable version is a pre-2.0 executor and
  // must be replaced with a restart, not treated as a fresh install.
  const installed = existsSync(options.paths.execdBinary);
  const previous = installed
    ? installedExecdVersion(options.exec, options.paths.execdBinary)
    : null;

  // Stage the new binary next to the target and read its version before it
  // replaces anything, so a corrupt download never overwrites a working host.
  const staged = `${options.paths.execdBinary}.new-${process.pid}`;
  mkdirSync(dirname(options.paths.execdBinary), { recursive: true, mode: 0o755 });
  writeRootOwned(staged, options.artifact.bytes, 0o755);
  try {
    const reported = options.exec([staged, "--version"]);
    if (reported.status !== 0) {
      throw new Error(
        `the ${options.artifact.source === "download" ? "downloaded" : "given"} muzzle-execd does not run ` +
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

    renameSync(staged, options.paths.execdBinary);
    chmodSync(options.paths.execdBinary, 0o755);
    try {
      chownSync(options.paths.execdBinary, 0, 0);
    } catch {
      // Non-root tests only.
    }

    const action = !installed ? "installed" : previous === version ? "unchanged" : "upgraded";
    options.log(
      `muzzle-execd ${options.paths.execdBinary} — ${action}` +
        (installed ? ` ${previous ?? "no version"} -> ${version}` : ` ${version}`),
    );
    return { version, action };
  } catch (error) {
    // A refused staged binary must not litter the install directory.
    try {
      unlinkSync(staged);
    } catch {
      // Already renamed (the success path) or never written.
    }
    throw error;
  }
}

/**
 * The no-download path: an installed executor is kept when it reports a valid
 * SemVer that satisfies this exclave's `execdVersionAllowed` range. Demanding
 * a fresh download for that would be pointless — nothing about the binary
 * changed. Returns the reusable version, or null when anything is off (no
 * binary, a pre-2.0 build without `--version`, an unparseable version, or a
 * version outside the range) — any of those means the installer downloads a
 * current execd with its own mTLS-minted token.
 */
function reusableInstalledExecdVersion(options: {
  paths: SudoGatePaths;
  exec: ExecFn;
  execdVersionAllowed: string;
}): string | null {
  const installed = options.paths.execdBinary;
  if (!existsSync(installed)) return null;
  const previous = installedExecdVersion(options.exec, installed);
  const allowed = options.execdVersionAllowed || DEFAULT_EXECD_VERSION_ALLOWED;
  if (
    previous !== null &&
    parseSemVer(previous) !== null &&
    execdVersionSatisfies(previous, allowed)
  ) {
    return previous;
  }
  return null;
}

/**
 * `/etc/muzzle/grant-keys.json`, written only when absent: a rotation in
 * progress must not be flattened back to the Hub's current pair by a re-run.
 * The content comes from `--grant-keys-file`, or from the Hub's
 * `GET /api/sudo/signing-keys` using the same installer-minted token as the
 * download (the keys endpoint only validates the token, so the single-use
 * download still works afterwards — which is why keys are fetched first).
 */
async function ensureGrantKeys(options: {
  paths: SudoGatePaths;
  grantKeysFile: string | null;
  /** Mints (once per run) the single-use token over the embedded mTLS credentials. */
  getToken: () => Promise<string>;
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
  } else {
    let token: string;
    try {
      token = await options.getToken();
    } catch (error) {
      throw new Error(
        `could not mint a download token over mTLS (${
          error instanceof Error ? error.message : String(error)
        }). Copy grant-keys.json from the Console and re-run with --grant-keys-file <path>.`,
      );
    }
    const base = options.config.baseUrl.replace(/\/+$/, "");
    const response = await options.fetch(`${base}/api/sudo/signing-keys`, {
      ca: options.config.serverCerts,
      authorization: `Bearer ${token}`,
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
  options.log(
    "next: enable «Allow sudo» in the Console (if not already on), then restart the agent process",
  );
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
  const rawLog =
    deps.log ??
    ((line: string) => {
      process.stderr.write(`[sudo-gate] ${line}\n`);
    });
  // Defense in depth: a download token must never reach a log line, even if
  // a future message interpolates one (tokens look like exd_<64 hex>).
  const log = (line: string) => rawLog(redactToken(line));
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
    // Redacted on the way out: a parse error must never echo a token-shaped
    // argument (defense in depth behind the flag-only unknown-argument message).
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`${redactToken(message)}\n`);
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

    // 3. Pinned grant keys, only when absent. This runs before the binary
    //    download because the minted token is single-use: the keys endpoint
    //    only validates it, while the download consumes it — one token serves
    //    both, keys first. The mint itself happens lazily over the embedded
    //    mTLS credentials, at most once per run, and only when a remote fetch
    //    is actually needed (a run with present keys and a reusable installed
    //    execd — or two offline files — never opens a connection). The cached
    //    result serves both the keys fetch (its token) and the download (its
    //    token and promised sha256).
    let minted: Promise<SudoExecdDownloadTokenResult> | null = null;
    const getMint = (): Promise<SudoExecdDownloadTokenResult> => {
      minted ??= (deps.mintDownloadToken ?? mintExecdDownloadTokenOverMtls)(cfg);
      return minted;
    };
    const getToken = async (): Promise<string> => (await getMint()).token;
    const keys = await ensureGrantKeys({
      paths,
      grantKeysFile: options.grantKeysFile,
      getToken,
      fetch: fetchFn,
      config: cfg,
      log,
    });

    // 4. The executor binary. An explicit --execd-file never opens the mTLS
    //    channel; with no file, an installed binary whose own SemVer satisfies
    //    execdVersionAllowed is reused; anything else (missing, pre-2.0,
    //    out-of-range) downloads with the installer-minted token.
    const reusableVersion =
      options.execdFile === null
        ? reusableInstalledExecdVersion({
            paths,
            exec,
            execdVersionAllowed: cfg.execdVersionAllowed,
          })
        : null;
    let install: ExecdInstall;
    if (options.execdFile !== null || reusableVersion === null) {
      install = installExecd({
        paths,
        artifact: await resolveExecdArtifact({
          paths,
          execdFile: options.execdFile,
          execdSha256: options.execdSha256,
          getMint,
          fetch: fetchFn,
          config: cfg,
        }),
        exec,
        forceDowngrade: options.forceDowngrade,
        log,
      });
    } else {
      log(
        `muzzle-execd ${paths.execdBinary} — unchanged ${reusableVersion} (installed; no download needed)`,
      );
      install = { version: reusableVersion, action: "unchanged" };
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
