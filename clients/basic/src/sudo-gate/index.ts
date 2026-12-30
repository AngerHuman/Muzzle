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
 *      installer mints itself over the embedded mTLS credentials (one
 *      ephemeral Hub op, then `GET /api/execd/download` with the token in the
 *      Authorization header, sha256 from `x-execd-sha256` and the Ed25519
 *      release signature from `x-execd-signature`, verified against the
 *      pinned release public key BEFORE anything is written), or copied from
 *      `--execd-file` (pinned with `--execd-sha256`); a downgrade needs
 *      `--force-downgrade`. An installed binary with a valid SemVer inside
 *      `execdVersionAllowed` is reused — a host.json/unit update needs no
 *      network;
 *   5. union this exclave and uid into `/var/lib/muzzle-execd/host.json`
 *      (immutable `hostId`, exclusive lock);
 *   6. write `/etc/muzzle/grant-keys.json` only when absent (`--grant-keys-file`,
 *      or fetched from `GET /api/sudo/signing-keys` with the same minted token);
 *      the candidate key set is validated with the same shared validator the
 *      daemon runs at startup BEFORE anything is written, and a
 *      `--grant-keys-file` source must pass the same trusted-source check as
 *      `--execd-file`;
 *   7. ensure the `muzzle-sudo` group exists and the agent is in it;
 *   8. write the systemd unit, `daemon-reload`, then reload the running service
 *      (same binary, byte-identical) or `enable --now` / `restart` it (absent /
 *      upgrade / same-version byte change — the SHA-256 of the installed binary
 *      is compared against the new artifact, a bare version-string match is not
 *      enough);
 *   9. print the posture the operator should see in the Console — including a
 *      `probe` run *as the agent uid* (`sudo -n -u #<uid> -- … --probe`), since
 *      the daemon admits nobody else and a root probe would be a refused line
 *      in journald on every install.
 *
 * No user token: the download token is minted on the host over the embedded
 * mTLS client certificate (`sudo.execdDownloadToken`, see `mtls-mint.ts`),
 * travels only in the `Authorization: Bearer` header, never in argv/URLs/logs.
 */

import { createHash, randomUUID } from "node:crypto";
import {
  chmodSync,
  chownSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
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
import { EXECD_SIGNATURE_B64_RE, EXECD_SIGNATURE_HEADER } from "@muzzle/protocol/execd-signing";
import { type HostState, hostIdFromUuid } from "@muzzle/protocol/host-state";
import type { SudoExecdDownloadTokenResult } from "@muzzle/protocol/sudo";
import { validateGrantKeysRecord } from "@muzzle/protocol/x509";
import { resolveStoredIdentity } from "../channel/enroll";
import { type Config, getConfig } from "../config";
import { writeAtomicRootOwned } from "./atomic-write";
import { type ExecdSignatureVerifyFn, verifyExecdReleaseSignature } from "./execd-signing";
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
import {
  assertTrustedSource,
  type CheckPathOptions,
  checkRuntimeDir,
  RUNTIME_DIR_MODE,
} from "./self-install";
import { type AgentUser, parseGroup, resolveAgentUser } from "./user";

export const SUDO_GATE_USAGE = `muzzle-mcp --sudo-gate — one-command host setup for the Muzzle sudo gate

Usage: sudo ./muzzle-mcp --sudo-gate (--allow-uid <uid> | --agent-user <name>) [options]

  --allow-uid <uid>       admit this existing uid (the Console prefills it)
  --agent-user <name>     admit this existing account instead of a uid
  --execd-file <path>     offline fallback: install this muzzle-execd binary
                           (requires --execd-sha256, or the explicit
                           --allow-unverified-execd-file opt-in)
  --execd-sha256 <hex>    with --execd-file: require this sha256 of the file
  --allow-unverified-execd-file
                           explicit opt-in: install --execd-file WITHOUT a digest
  --allow-unsigned-execd   TEMPORARY migration opt-in (0.10.8 T24a): accept a
                           Hub download WITHOUT an Ed25519 release signature
                           (default: refuse). Remove once every release is signed.
  --grant-keys-file <p>   offline fallback: install this grant-keys.json
                           (trusted source only, validated before install)
  --force-downgrade       allow installing an older muzzle-execd than the installed one
  --help                  this text

The agent's MCP binary is user-owned (~/.local/share/muzzle/<exclaveId>/muzzle-mcp) and is
never written by this installer; it installs execd/host.json/grant-keys/unit only.
Idempotent: re-running only appends this exclave/uid to /var/lib/muzzle-execd/host.json.
Without --execd-file the installer downloads muzzle-execd itself: it mints a single-use
download token over the binary's embedded mTLS credentials (no Console token, nothing in
argv or URLs) and fetches the binary with that token in the Authorization header. The
downloaded bytes must carry the Hub's Ed25519 release signature (x-execd-signature header,
cross-checked against the mint result) and verify against the release public key pinned
into this binary (@muzzle/protocol/execd-signing) BEFORE anything is written; a missing or
invalid signature refuses the install unless --allow-unsigned-execd is passed explicitly.
An installed muzzle-execd whose reported version is a valid SemVer within this exclave's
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
  /** One-shot mTLS token mint seam (tests inject a fake); at most once per run. */
  mintDownloadToken?: (config: Config) => Promise<SudoExecdDownloadTokenResult>;
  /**
   * Ed25519 release-signature verification seam (T24a). Production verifies
   * against the pinned release public key (@muzzle/protocol/execd-signing);
   * tests inject a verifier built on their own generated test keypair.
   */
  verifyExecdSignature?: ExecdSignatureVerifyFn;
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
  execdSha256: string | null;
  allowUnverifiedExecdFile: boolean;
  /** TEMPORARY migration opt-in (T24a): accept a download without a release signature. */
  allowUnsignedExecd: boolean;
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
    allowUnverifiedExecdFile: false,
    allowUnsignedExecd: false,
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
        // Legacy flags: the installer mints its own token over mTLS; refuse without echoing the value.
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
      case "--allow-unverified-execd-file":
        options.allowUnverifiedExecdFile = true;
        break;
      case "--allow-unsigned-execd":
        options.allowUnsignedExecd = true;
        break;
      case "--grant-keys-file": {
        const [value, at] = takeValue(flag, inline, i);
        options.grantKeysFile = value;
        i = at;
        break;
      }
      default:
        // Echo the flag only, never the raw argument (`--typo=<secret>` must not reach stderr).
        throw new Error(`unknown argument: ${flag}`);
    }
  }

  if (options.execdSha256 !== null && options.execdFile === null) {
    throw new Error("--execd-sha256 only makes sense with --execd-file");
  }
  if (options.allowUnverifiedExecdFile && options.execdFile === null) {
    throw new Error("--allow-unverified-execd-file only makes sense with --execd-file");
  }
  if (options.allowUnsignedExecd && options.execdFile !== null) {
    throw new Error(
      "--allow-unsigned-execd only makes sense for the Hub download path, not with --execd-file",
    );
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

/** Defense in depth: a token (exd_<hex>) must never reach a log line or stderr. Exported for tests. */
export function redactToken(line: string): string {
  return line.replace(/exd_[0-9a-f]{16,}/g, "exd_<redacted>");
}

/**
 * The `PATH` every root command of this installer runs with. System
 * directories come FIRST: a binary dropped into `/usr/local/sbin` (or
 * `/usr/local/bin`) must never shadow the system `/usr/sbin` / `/usr/bin`
 * one for a root command, so the `/usr/local` entries come last, after
 * `/sbin:/bin` (T5).
 */
export const SUDO_GATE_ROOT_PATH = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin";

/** The production command runner: no shell, fixed `PATH`, captured output. */
const defaultExec: ExecFn = (argv) => {
  const proc = Bun.spawnSync(argv, {
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
    env: { PATH: SUDO_GATE_ROOT_PATH, LC_ALL: "C" },
  });
  return {
    status: proc.exitCode ?? 1,
    stdout: proc.stdout.toString(),
    stderr: proc.stderr.toString(),
  };
};

/**
 * T14: the scheme gate of the Hub's shared outbound-HTTP policy, as a local
 * equivalent. This package CANNOT import the server helper (workspace
 * boundary: clients/basic depends only on @muzzle/protocol|wire|tunnel|
 * validator — server is an app, not a dependency), and its fetch is already
 * pinned (CA anchor, redirect:"error", sha256 cross-check), so the missing
 * piece is the scheme rule: https only, with loopback as the explicit local
 * dev opt-in. Exported for tests.
 */
export function assertSudoGateHubScheme(url: string): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`refusing to fetch a hub address that is not an absolute URL: ${url}`);
  }
  if (parsed.protocol === "https:") return;
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/gu, "");
  const loopback =
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "::1" ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/u.test(host);
  if (parsed.protocol === "http:" && loopback) return;
  throw new Error(
    `refusing to fetch ${parsed.origin}: the hub URL must be https ` +
      "(plain http is only allowed for loopback dev setups)",
  );
}

/** The production HTTP client: pinned to the Hub's certificate, no redirects. */
const defaultFetch: FetchFn = async (url, options) => {
  assertSudoGateHubScheme(url);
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
 * `--execd-file` bytes, or a download with the installer-minted token.
 * `x-execd-sha256` is mandatory (truncated-binary guard) and cross-checked
 * against the sha256 the mTLS mint promised; the URL is token-free — the
 * token rides only the Authorization header. T24a: the download must also
 * carry the Ed25519 release signature (`x-execd-signature`, cross-checked
 * against the mint result's `signatureB64`), verified over the downloaded
 * bytes against the pinned release public key BEFORE anything is written;
 * a missing/invalid signature refuses the install unless the explicit
 * temporary `--allow-unsigned-execd` opt-in is on.
 */
async function resolveExecdArtifact(options: {
  paths: SudoGatePaths;
  execdFile: string | null;
  /** Optional sha256 pin for the `--execd-file` bytes (hex, lowercase). */
  execdSha256: string | null;
  /** Explicit opt-in to install `--execd-file` without a digest. */
  allowUnverifiedExecdFile: boolean;
  /** Explicit temporary opt-in to accept a download without a release signature. */
  allowUnsignedExecd: boolean;
  /** Ownership inputs for the `--execd-file` trusted-source check. */
  check: CheckPathOptions;
  /** `statSync` seam for the trusted-source check. */
  stat?: (path: string) => { isDirectory(): boolean; isFile(): boolean; uid: number; mode: number };
  /** The cached mTLS mint (once per run): token + the promised sha256. */
  getMint: () => Promise<SudoExecdDownloadTokenResult>;
  fetch: FetchFn;
  /** Ed25519 release-signature verifier (pinned key in production, test seam in tests). */
  verifySignature: ExecdSignatureVerifyFn;
  config: Config;
  log: (line: string) => void;
}): Promise<ExecdArtifact> {
  if (options.execdFile !== null) {
    // 0.10.4 T12: the file is installed and then executed as root, so it is
    // verified BEFORE anything is written — a sha256 pin (or the explicit
    // opt-in) AND a trusted source path. Nothing the agent user could have
    // written is ever installed as the root executor.
    if (options.execdSha256 === null && !options.allowUnverifiedExecdFile) {
      throw new Error(
        "refusing to install an unverified --execd-file: pass --execd-sha256 <hex> " +
          "(the sha256sum of the file), or --allow-unverified-execd-file to accept " +
          "the risk explicitly",
      );
    }
    assertTrustedSource({
      binaryPath: options.execdFile,
      check: options.check,
      ...(options.stat === undefined ? {} : { stat: options.stat }),
    });
    const bytes = new Uint8Array(readFileSync(options.execdFile));
    if (bytes.length === 0) throw new Error(`${options.execdFile} is empty`);
    if (options.execdSha256 !== null) {
      const actual = sha256Hex(bytes);
      if (actual !== options.execdSha256) {
        throw new Error(
          `${options.execdFile} failed its sha256 check (expected ${options.execdSha256}, got ${actual})`,
        );
      }
    } else {
      options.log(
        "warning — installing --execd-file WITHOUT a sha256 pin " +
          "(explicit --allow-unverified-execd-file)",
      );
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
  // Cross-check: the header must match the digest the mTLS mint promised.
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
  // T24a: the installer verifies the release signature itself — it does not
  // just trust the Hub. Fail-closed: missing, malformed, mismatched or
  // wrong-key signatures all refuse the install before anything is written.
  const signatureHeader = response.header(EXECD_SIGNATURE_HEADER)?.trim() ?? "";
  const mintedSignature = mint.signatureB64 ?? null;
  if (signatureHeader === "") {
    if (mintedSignature !== null) {
      throw new Error(
        "the mTLS mint promised an Ed25519 release signature but the download carried no " +
          `${EXECD_SIGNATURE_HEADER} header; refusing to install`,
      );
    }
    if (!options.allowUnsignedExecd) {
      throw new Error(
        `the download carried no ${EXECD_SIGNATURE_HEADER} header; refusing to install an ` +
          "unsigned muzzle-execd (--allow-unsigned-execd is the documented temporary " +
          "migration opt-in)",
      );
    }
    options.log(
      "warning — installing a download WITHOUT an Ed25519 release signature " +
        "(explicit --allow-unsigned-execd)",
    );
  } else {
    if (!EXECD_SIGNATURE_B64_RE.test(signatureHeader)) {
      throw new Error(
        `the ${EXECD_SIGNATURE_HEADER} header is not a base64 Ed25519 signature; refusing to install`,
      );
    }
    if (mintedSignature !== null && mintedSignature !== signatureHeader) {
      throw new Error(
        `the download's ${EXECD_SIGNATURE_HEADER} does not match the signature the mTLS mint ` +
          "promised; refusing to install",
      );
    }
    if (!options.verifySignature(bytes, signatureHeader)) {
      throw new Error(
        "muzzle-execd download failed its Ed25519 release-signature check against the pinned " +
          "public key; refusing to install",
      );
    }
  }
  return { bytes, source: "download" };
}

/**
 * What the binary step settled on: the version the host now runs, and which
 * systemd verb that implies. `unchanged` covers both an equal-version
 * reinstall with IDENTICAL bytes and the reuse path, where nothing was
 * written at all; `replaced` is an equal-version reinstall whose bytes
 * differ — the daemon must be restarted, because the running process keeps
 * the old image until then.
 */
interface ExecdInstall {
  version: string;
  action: "installed" | "upgraded" | "replaced" | "unchanged";
}

/**
 * Installs the artifact and reports the version transition. A downgrade is
 * refused unless `--force-downgrade`: versions are compared by the execd's own
 * SemVer, and an older executor is a deliberate operator decision, not a default.
 *
 * T5: an equal reported version is NOT automatically "unchanged" — the
 * SHA-256 of the installed binary is compared against the SHA-256 of the new
 * artifact bytes. A same-version binary with different bytes is installed and
 * the daemon restarted (the version string alone cannot detect a rebuilt or
 * patched binary); identical bytes are genuinely unchanged.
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
  writeAtomicRootOwned(staged, options.artifact.bytes, { mode: 0o755 });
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

    // Classify the transition BEFORE the rename: the byte comparison must read
    // the installed file while it is still the old one.
    let action: ExecdInstall["action"];
    if (!installed) {
      action = "installed";
    } else if (previous !== null && previous === version) {
      // Same reported version: only the bytes decide. A rebuilt/patched
      // binary carries the same --version string, so comparing versions
      // alone would report "unchanged" and never restart the daemon while
      // the on-disk image changed under it.
      const installedSha256 = sha256Hex(new Uint8Array(readFileSync(options.paths.execdBinary)));
      action = installedSha256 === sha256Hex(options.artifact.bytes) ? "unchanged" : "replaced";
    } else {
      action = "upgraded";
    }

    renameSync(staged, options.paths.execdBinary);
    chmodSync(options.paths.execdBinary, 0o755);
    try {
      chownSync(options.paths.execdBinary, 0, 0);
    } catch {
      // Non-root tests only.
    }

    options.log(
      `muzzle-execd ${options.paths.execdBinary} — ${action}` +
        (installed ? ` ${previous ?? "no version"} -> ${version}` : ` ${version}`) +
        (action === "replaced" ? " (same version, different bytes)" : ""),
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
 * The no-download path: keep an installed executor whose reported SemVer
 * satisfies `execdVersionAllowed`; null (missing, pre-2.0, unparseable or
 * out-of-range) means download a current execd with the minted token.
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
 * `GET /api/sudo/signing-keys` with the same minted token (keys only validate
 * it, so keys are fetched before the single-use download).
 *
 * T5: the candidate key set is validated with the SHARED
 * `@muzzle/protocol/x509` validator — the same one the daemon runs at
 * startup — BEFORE anything is written, so a malformed set is refused here in
 * the operator's terminal instead of as a journald startup failure after the
 * next reload. The `--grant-keys-file` source goes through the same
 * `assertTrustedSource` check as `--execd-file`: the file becomes root-owned
 * configuration, so a location the agent user could write is refused before a
 * single byte is read.
 */
async function ensureGrantKeys(options: {
  paths: SudoGatePaths;
  grantKeysFile: string | null;
  /** Ownership inputs for the `--grant-keys-file` trusted-source check. */
  check: CheckPathOptions;
  /** `statSync` seam for the trusted-source check. */
  stat?: (path: string) => { isDirectory(): boolean; isFile(): boolean; uid: number; mode: number };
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
  let source: string;
  if (options.grantKeysFile !== null) {
    assertTrustedSource({
      binaryPath: options.grantKeysFile,
      check: options.check,
      ...(options.stat === undefined ? {} : { stat: options.stat }),
    });
    raw = readFileSync(options.grantKeysFile, "utf8");
    source = options.grantKeysFile;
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
    source = "the Hub signing-keys response";
  }

  const kids = validateGrantKeysContent(raw, source);
  if (kids.length === 0) {
    throw new Error(
      "the grant-keys.json content pins no keys; a keyless executor denies every grant. " +
        "Copy the file from the Console (Host setup) and retry.",
    );
  }
  writeAtomicRootOwned(options.paths.grantKeys, raw.endsWith("\n") ? raw : `${raw}\n`, {
    mode: 0o644,
  });
  options.log(`grant-keys.json — installed ${options.paths.grantKeys} (${kids.length} key(s))`);
  return { action: "installed", kids };
}

/**
 * The kids of a candidate key set, validated with the same shared validator
 * the daemon runs at startup (`validateGrantKeysRecord`,
 * `@muzzle/protocol/x509`) — writer and reader cannot drift. Throws a clear
 * error naming the source and the broken field; the caller turns it into the
 * run's refusal, before anything is written.
 */
function validateGrantKeysContent(raw: string, source: string): string[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(
      `refusing to install grant-keys.json from ${source}: the content is not valid JSON.`,
    );
  }
  const validation = validateGrantKeysRecord(parsed);
  if (!validation.ok) {
    throw new Error(`refusing to install grant-keys.json from ${source}: ${validation.message}`);
  }
  return validation.keys.map((key) => key.kid);
}

/** The kids of an already-installed file, for the posture line; lenient. */
function readKids(path: string): string[] {
  try {
    return validateGrantKeysContent(readFileSync(path, "utf8"), path);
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
  // The shared parseGroup (./user.ts, itself the @muzzle/protocol/os-accounts
  // parser) instead of a hand-rolled line scan: a malformed group row is
  // skipped, so a corrupt /etc/group fails loudly at groupadd below instead of
  // being read as a healthy membership list.
  const groupLine = (text: string): { members: string[] } | null => {
    const row = parseGroup(text).find((group) => group.name === EXECD_SOCKET_GROUP);
    return row === undefined ? null : { members: row.members };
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
  execdAction: "installed" | "upgraded" | "replaced" | "unchanged";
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
  writeAtomicRootOwned(options.paths.unit, unit, { mode: 0o644 });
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
  if (options.execdAction === "upgraded" || options.execdAction === "replaced" || unitChanged) {
    const restarted = options.exec(["systemctl", "restart", "muzzle-execd"]);
    if (restarted.status !== 0) {
      throw new Error(`systemctl restart muzzle-execd failed: ${restarted.stderr.trim()}`);
    }
    const reasons = [
      options.execdAction === "upgraded" ? "binary upgraded" : null,
      options.execdAction === "replaced" ? "binary replaced (same version, different bytes)" : null,
      unitChanged ? "unit changed" : null,
    ].filter((reason): reason is string => reason !== null);
    return `restarted (${reasons.join(" + ")})`;
  }
  // Same binary, byte-identical (or an in-range reuse): a SIGHUP re-reads
  // host.json and grant-keys.json, which is exactly what changed.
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
  // Defense in depth: a token (exd_<hex>) must never reach a log line.
  const log = (line: string) => rawLog(redactToken(line));
  const exec = deps.exec ?? defaultExec;
  const fetchFn = deps.fetch ?? defaultFetch;
  // T24a: the release-signature verifier; production pins the release public
  // key, tests inject their own keypair's verifier.
  const verifySignature = deps.verifyExecdSignature ?? verifyExecdReleaseSignature;
  const exists = deps.exists ?? ((path: string) => existsSync(path));
  const getuid =
    deps.getuid ?? (() => (typeof process.getuid === "function" ? process.getuid() : null));
  const paths: SudoGatePaths = { ...SUDO_GATE_PATHS, ...deps.paths };

  let options: SudoGateOptions;
  try {
    options = parseSudoGateArgs(argv);
  } catch (error) {
    // Redacted on the way out: a parse error must never echo a token-shaped argument.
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

    // 3. Pinned grant keys, only when absent — fetched before the binary
    //    download because the minted token is single-use (keys only validate
    //    it, the download consumes it). The mint is lazy and cached: a run
    //    needing no remote fetch never opens a connection.
    //
    // 0.10.10: the mint needs an mTLS identity, and an enrollment-era binary
    // carries no embedded key. The identity is resolved READ-ONLY here —
    // embedded legacy credentials, else the identity the agent enrolled on
    // its first run and stored in its own runtime dir. The installer runs as
    // root via sudo, where process.env.HOME may be /root, so the agent
    // runtime dir is resolved with the AGENT user's home (MUZZLE_RUNTIME_DIR
    // still wins when set). Root never writes that dir: an operator who never
    // started the agent gets an actionable error, not a confusing mTLS
    // failure. The resolution stays inside the lazy mint so an offline
    // install (--execd-file/--grant-keys-file) never needs an identity.
    const mintConfig = (): Config => {
      const identity = resolveStoredIdentity(cfg, {
        env: { ...process.env, HOME: user.home },
      });
      if (identity === null) {
        throw new Error(
          "no mTLS identity available: this binary carries no embedded client certificate " +
            "and no enrolled identity was found in the agent's runtime directory. Start the " +
            "agent once first — it enrolls with its embedded enrollment token and stores the " +
            "identity 0600 agent-owned — then re-run the installer.",
        );
      }
      return { ...cfg, clientCert: identity.clientCert, clientKey: identity.clientKey };
    };
    let minted: Promise<SudoExecdDownloadTokenResult> | null = null;
    const getMint = (): Promise<SudoExecdDownloadTokenResult> => {
      minted ??=
        deps.mintDownloadToken !== undefined
          ? deps.mintDownloadToken(cfg)
          : mintExecdDownloadTokenOverMtls(mintConfig());
      return minted;
    };
    const getToken = async (): Promise<string> => (await getMint()).token;
    const keys = await ensureGrantKeys({
      paths,
      grantKeysFile: options.grantKeysFile,
      check: {
        passwdPath: paths.passwd,
        groupPath: paths.group,
        ...(deps.readFile === undefined ? {} : { read: deps.readFile }),
      },
      ...(deps.stat === undefined ? {} : { stat: deps.stat }),
      getToken,
      fetch: fetchFn,
      config: cfg,
      log,
    });

    // 4. The executor binary: --execd-file never opens mTLS; an installed
    //    binary satisfying execdVersionAllowed is reused, else download.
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
          allowUnverifiedExecdFile: options.allowUnverifiedExecdFile,
          allowUnsignedExecd: options.allowUnsignedExecd,
          check: {
            passwdPath: paths.passwd,
            groupPath: paths.group,
            ...(deps.readFile === undefined ? {} : { read: deps.readFile }),
          },
          ...(deps.stat === undefined ? {} : { stat: deps.stat }),
          getMint,
          fetch: fetchFn,
          verifySignature,
          config: cfg,
          log,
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
